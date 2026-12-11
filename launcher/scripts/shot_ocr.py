#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""截图 OCR 取证（2026-12-03）
把真实终端截图读成文本，供引擎做「提示符 / 命令回显 / 判定字串」断言。

用法：
  python shot_ocr.py --images a.png b.png [--json]
输出（--json）：
  {"ok": true, "engine": "rapidocr", "results": [{"file": "...", "text": "...", "chars": 123}]}
不可用时：
  {"ok": false, "err": "no ocr engine", "results": []}
退出码：0 有结果；2 引擎不可用；3 全部读图失败
"""
from __future__ import annotations

import argparse
import json
import os
import sys
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[2]


# RapidOCR 装在 OCR_LIBS（默认 <项目根>/_tools/ocr-libs，独立目录，不污染系统 python）
_LIBS = str(ROOT / 'ocr' / 'libs')
if os.path.isdir(_LIBS) and _LIBS not in sys.path:
    sys.path.append(_LIBS)

# Windows 控制台默认 GBK，OCR 文本里的生僻字会让 print 直接抛异常 → 统一 UTF-8 输出
try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass


def _engine():
    """按可用性挑引擎：rapidocr-onnxruntime → pytesseract"""
    try:
        from rapidocr_onnxruntime import RapidOCR   # type: ignore
        return 'rapidocr', RapidOCR()
    except Exception:
        pass
    try:
        import pytesseract                            # type: ignore
        from PIL import Image                         # type: ignore
        pytesseract.get_tesseract_version()
        return 'pytesseract', (pytesseract, Image)
    except Exception:
        pass
    return None, None


def _padded_copy(name):
    """2026-12-07：给图片补一圈与背景同色的边再 OCR。

    原因：RapidOCR 对「紧贴画面边缘」的文本行检测不稳——终端截图首行提示符
    （root@host:~# …）贴顶时会被漏掉，同一张图两次跑可能一次认到一次认不到，
    直接导致「未识别到终端提示符」的假失败（CVE-2026-75650 复盘）。
    返回临时文件路径；PIL 不可用时返回 None（退回原图）。
    """
    try:
        from PIL import Image, ImageOps            # type: ignore
        import tempfile
        im = Image.open(name).convert('RGB')
        bg = im.getpixel((0, 0))
        pad = max(16, im.width // 150)
        im2 = ImageOps.expand(im, border=pad, fill=bg)
        fd, tmp = tempfile.mkstemp(suffix='.png', prefix='ocrpad_')
        os.close(fd)
        im2.save(tmp)
        return tmp
    except Exception:
        return None


def read_text(name, eng):
    kind, obj = eng
    if kind == 'rapidocr':
        tmp = _padded_copy(name)
        try:
            res, _elapse = obj(tmp or name)
        finally:
            if tmp:
                try:
                    os.unlink(tmp)
                except Exception:
                    pass
        if not res:
            return ''
        # res: [[box, text, score], ...] → 按行拼接（终端截图一行一条）
        return '\n'.join(str(item[1]) for item in res if item and len(item) > 1)
    pytesseract, Image = obj
    im = Image.open(name).convert('L')
    im = im.resize((im.width * 2, im.height * 2))
    return pytesseract.image_to_string(im, lang='eng')


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--images', nargs='+', required=True)
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    names = [p for p in args.images if p and os.path.isfile(p)]
    kind, obj = _engine()
    if not kind:
        out = {'ok': False, 'err': 'no ocr engine（rapidocr/pytesseract 都不可用）', 'results': []}
        print(json.dumps(out, ensure_ascii=True) if args.json else out['err'])
        return 2

    results, failed = [], 0
    for p in names:
        try:
            txt = read_text(p, (kind, obj))
            results.append({'file': os.path.basename(p), 'path': p, 'text': txt, 'chars': len(txt)})
            if not args.json:
                print('===== %s (%d chars)' % (os.path.basename(p), len(txt)))
                print(txt[:2000])
        except Exception as e:                     # 单图失败不影响其它图
            failed += 1
            results.append({'file': os.path.basename(p), 'path': p, 'text': '', 'chars': 0, 'err': str(e)})

    out = {'ok': bool(results), 'engine': kind, 'count': len(results), 'results': results}
    if args.json:
        # ensure_ascii=True：即使调用方控制台不是 UTF-8 也能安全传输，node 侧 JSON.parse 还原中文
        print(json.dumps(out, ensure_ascii=True))
    return 0 if results else 3


if __name__ == '__main__':
    sys.exit(main())
