#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""背景图「无文字」检查：RapidOCR 检测文字块，池子只收纯图形背景。

用法:
  python check-no-text.py --image pool/backgrounds/release/bg01.png [--json out.json] [--min-score 0.6]

退出码: 0 未检出文字（可入池）/ 2 检出文字（拒绝入池）/ 4 OCR 不可用
"""
import argparse
import json
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--image', required=True)
    ap.add_argument('--json', default=None)
    ap.add_argument('--min-score', type=float, default=0.6, help='低于该置信度的块视为噪音')
    ap.add_argument('--min-len', type=int, default=2, help='少于该字符数的块视为噪音')
    args = ap.parse_args()

    try:
        from rapidocr_onnxruntime import RapidOCR
    except Exception as e:
        print(f'[错误] RapidOCR 不可用: {e}', file=sys.stderr)
        sys.exit(4)

    engine = RapidOCR()
    res, _ = engine(args.image)
    blocks = []
    for item in (res or []):
        box, txt, score = item[0], str(item[1] or ''), float(item[2])
        if score < args.min_score:
            continue
        if len(txt.strip()) < args.min_len:
            continue
        xs = [p[0] for p in box]
        ys = [p[1] for p in box]
        blocks.append({
            'text': txt,
            'score': round(score, 3),
            'left': int(min(xs)), 'top': int(min(ys)),
            'w': int(max(xs) - min(xs)), 'h': int(max(ys) - min(ys)),
        })

    out = {'ok': len(blocks) == 0, 'count': len(blocks), 'blocks': blocks}
    if args.json:
        with open(args.json, 'w', encoding='utf-8') as f:
            json.dump(out, f, ensure_ascii=False, indent=2)

    if blocks:
        print(f'[拒绝] 检出 {len(blocks)} 个文字块：' + ' / '.join(b["text"][:16] for b in blocks[:5]))
        sys.exit(2)
    print('[通过] 未检出文字，可作为纯图形背景入池')
    sys.exit(0)


if __name__ == '__main__':
    main()
