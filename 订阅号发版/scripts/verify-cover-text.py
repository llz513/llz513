#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""封面文字严格校验：RapidOCR 识别 → 与文档标题逐字比对（含错字/增减/多出文字检查）

用法:
  python verify-cover-text.py --image cover.png --expect "亚信安全规则研发组-DS漏洞扫描规则库更新通告（Y2026 第42期）" [--json out.json]

退出码: 0 通过 / 2 不通过（措辞不一致、多字少字、标题区出现额外文字）/ 3 OCR 未识别到标题

标题区判定：先按文字块竖向位置分行，再把相邻行合并成「块」，取字符数最多的块当标题
（长标题会折成 2~3 行；这样不会被背景里字号更大的乱码块拉高字高阈值，导致标题某一段被漏掉）。
"""
import argparse
import json
import re
import statistics
import sys

FULL2HALF = str.maketrans({
    '（': '(', '）': ')', '［': '[', '］': ']', '｛': '{', '｝': '}',
    '：': ':', '；': ';', '，': ',', '。': '.', '、': ',',
    '－': '-', '—': '-', '–': '-', '―': '-', '‐': '-', '−': '-',
    '　': '', ' ': '', '\u00a0': '',
})


def norm(s: str) -> str:
    s = s.translate(FULL2HALF)
    s = re.sub(r'\s+', '', s)
    # 常见 OCR 混淆：数字/字母形近，统一大小写
    return s.upper()


def diff(expected: str, got: str):
    """返回 (缺字, 多字) —— 简单 LCS 差异，便于人读"""
    e, g = expected, got
    n, m = len(e), len(g)
    # LCS 表
    dp = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        for j in range(m - 1, -1, -1):
            dp[i][j] = dp[i + 1][j + 1] + 1 if e[i] == g[j] else max(dp[i + 1][j], dp[i][j + 1])
    i = j = 0
    missing, extra = [], []
    while i < n and j < m:
        if e[i] == g[j]:
            i += 1
            j += 1
        elif dp[i + 1][j] >= dp[i][j + 1]:
            missing.append(e[i]); i += 1
        else:
            extra.append(g[j]); j += 1
    missing.extend(e[i:])
    extra.extend(g[j:])
    return ''.join(missing), ''.join(extra)


def pick_title_boxes(boxes, strong_score=0.82):
    """按文字块竖向聚类挑标题块：分行 → 合并相邻行 → 取字符数最多的块

    返回 (标题块列表, 其余块列表, 有效字高基准)
    """
    strong = [b for b in boxes if b['score'] >= strong_score] or boxes
    strong = sorted(strong, key=lambda b: (b['top'], b['left']))
    med_h = statistics.median(b['h'] for b in strong) or 1.0

    # 1) 分行
    rows = []
    for b in strong:
        if rows and abs(b['top'] - rows[-1]['top']) <= med_h * 0.45:
            r = rows[-1]
            r['items'].append(b)
            r['top'] = min(r['top'], b['top'])
            r['bot'] = max(r['bot'], b['top'] + b['h'])
        else:
            rows.append({'top': b['top'], 'bot': b['top'] + b['h'], 'items': [b]})

    # 2) 相邻行合并成块（行距小于 1.15 字高视为同一标题块）
    blocks = []
    for r in rows:
        if blocks and r['top'] - blocks[-1]['bot'] <= med_h * 1.15:
            blocks[-1]['items'].extend(r['items'])
            blocks[-1]['bot'] = max(blocks[-1]['bot'], r['bot'])
        else:
            blocks.append({'top': r['top'], 'bot': r['bot'], 'items': list(r['items'])})

    best = max(blocks, key=lambda bk: (sum(len(x['text']) for x in bk['items']),
                                       bk['bot'] - bk['top']))
    ids = {id(x) for x in best['items']}
    title = sorted(best['items'], key=lambda b: (round(b['top'] / (med_h * 0.5)), b['left']))
    others = [b for b in boxes if id(b) not in ids]
    ref_h = max(b['h'] for b in strong if b['score'] >= strong_score) if any(
        b['score'] >= strong_score for b in strong) else med_h
    return title, others, ref_h


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--image', required=True)
    ap.add_argument('--expect', required=True)
    ap.add_argument('--json', default=None)
    ap.add_argument('--min-score', type=float, default=0.55)
    args = ap.parse_args()

    try:
        from rapidocr_onnxruntime import RapidOCR
    except Exception as exc:  # pragma: no cover
        print(json.dumps({'ok': None, 'error': f'OCR 引擎不可用: {exc}'}, ensure_ascii=False))
        sys.exit(1)

    engine = RapidOCR()
    import cv2
    import numpy as np
    # Windows 下 cv2.imread 不支持中文路径，改用 imdecode
    img = cv2.imdecode(np.fromfile(args.image, dtype=np.uint8), cv2.IMREAD_COLOR)
    if img is None:
        print(json.dumps({'ok': False, 'error': f'无法读取图片 {args.image}'}, ensure_ascii=False))
        sys.exit(2)
    H, W = img.shape[:2]

    res, _ = engine(args.image)
    boxes = []
    for box, txt, score in (res or []):
        ys = [p[1] for p in box]
        xs = [p[0] for p in box]
        h = max(ys) - min(ys)
        boxes.append({'text': txt, 'score': float(score), 'top': min(ys), 'left': min(xs), 'h': h})

    if not boxes:
        out = {'ok': False, 'reason': '未识别到任何文字', 'boxes': []}
        print(json.dumps(out, ensure_ascii=False))
        sys.exit(3)

    title_boxes, others, ref_h = pick_title_boxes(boxes)
    got_raw = ''.join(b['text'] for b in title_boxes)

    # 额外可读文字：不属于标题块、字号仍达标题 35% 以上、置信度较高的中文文本
    CJK = re.compile(r'[\u4e00-\u9fff]')
    extra_readable = [
        {'text': b['text'], 'score': round(b['score'], 3), 'h': round(b['h'], 1)}
        for b in others
        if b['h'] >= ref_h * 0.35 and b['score'] >= 0.80 and CJK.search(b['text'])
    ]

    exp_n, got_n = norm(args.expect), norm(got_raw)
    ok = exp_n == got_n
    missing, extra = diff(exp_n, got_n) if not ok else ('', '')

    out = {
        'ok': ok,
        'expect': args.expect,
        'expect_norm': exp_n,
        'got_raw': got_raw,
        'got_norm': got_n,
        'missing_chars': missing,
        'extra_chars': extra,
        'extra_readable': extra_readable,
        'title_boxes': [b['text'] for b in title_boxes],
        'all_boxes': boxes,
        'image': args.image,
        'size': [W, H],
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    if args.json:
        with open(args.json, 'w', encoding='utf-8') as f:
            json.dump(out, f, ensure_ascii=False, indent=2)
    if not ok:
        sys.exit(2)          # 标题与文档不一致（错字/多字/少字）——硬失败
    if extra_readable:
        out['reason'] = '标题外出现额外可读文字'
        with open(args.json if args.json else (args.image + '.verify.json'), 'w', encoding='utf-8') as f:
            json.dump(out, f, ensure_ascii=False, indent=2)
        sys.exit(3)          # 标题正确但画面出现额外可读文字——软告警
    sys.exit(0)


if __name__ == '__main__':
    main()
