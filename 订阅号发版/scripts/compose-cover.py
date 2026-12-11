# -*- coding: utf-8 -*-
"""封面本地叠字：读无字背景图 + 标题，按固定版式排版输出最终封面。

用法:
  python compose-cover.py --bg pool/backgrounds/release/bg01.png --title "标题文字" --out output/cover_final.png
  python compose-cover.py --bg bg.png --title "标题" --out out.png --eyebrow "亚信安全规则研发组" --badge "Y2026 第43期"

版式（16:9，2848x1600）：
  - 底部 42% 区域叠加暗色渐变，保证文字对比度
  - 眉题（eyebrow，可选，小字）+ 主标题（自动换行，最多 3 行，字号自适应）
  - 白色粗体 + 深色描边 + 投影，适配任意科技感背景
"""
import argparse
import os
from PIL import Image, ImageDraw, ImageFont, ImageFilter

W, H = 2848, 1600
FONT_BOLD = r"C:\Windows\Fonts\msyhbd.ttc"
FONT_REG = r"C:\Windows\Fonts\msyh.ttc"
MARGIN_X = int(W * 0.055)
BOTTOM = int(H * 0.93)


def wrap_text(draw, text, font, max_w):
    """按像素宽度换行：英文/数字/连字符串不拆开，中文按字，行首不出现标点或数字"""
    import re
    # 「第 18 期」「第44期」这类期数短语整块不可拆（原来会被拆成「…· 第」+「18 期」）
    tokens = re.findall(r"第\s*\d+\s*期|[A-Za-z0-9][A-Za-z0-9\-\.:/_]*|[\u4e00-\u9fff]|\s+|[^\s]", text)
    lines, cur = [], ""
    for tok in tokens:
        trial = cur + tok
        if draw.textlength(trial, font=font) <= max_w:
            cur = trial
        else:
            if cur:
                lines.append(cur)
            cur = tok
    if cur:
        lines.append(cur)
    # 行首禁止标点/数字：把行首这个字符挪回上一行行尾
    PUNCT = "，。、；：）」』】》！？%·"
    merged = []
    for line in lines:
        if merged and line and (line[0] in PUNCT or line[0].isdigit()):
            merged[-1] += line[0]
            line = line[1:]
        if line:
            merged.append(line)
    # 行尾禁则（2026-12-01 修）：左括号不许落行尾。
    # 落在行尾的全角「（」只有一条细笔画，RapidOCR 检测不到 → verify-cover-text.py 判
    # missing_chars="("，而画面上文字其实是对的（AVE-2026-120741 这类「…漏洞（编号）」标题必踩）。
    # 挪到下一行行首后 OCR 可稳定识别（实测 (AVE-2026-120741) 单行读取 score 0.99）。
    OPEN = "（(「『【《〔["
    for i in range(len(merged) - 1):
        if merged[i] and merged[i][-1] in OPEN:
            ch = merged[i][-1]
            merged[i] = merged[i][:-1]
            merged[i + 1] = ch + merged[i + 1]
    merged = [ln for ln in merged if ln]
    return merged


def fit_font(draw, text, max_w, max_lines=3, start=132, floor=56, step=6):
    size = start
    while size >= floor:
        font = ImageFont.truetype(FONT_BOLD, size, index=0)
        lines = wrap_text(draw, text, font, max_w)
        line_h = int(size * 1.28)
        total_h = line_h * len(lines)
        if len(lines) <= max_lines and total_h <= int(H * 0.30):
            return font, lines, line_h
        size -= step
    font = ImageFont.truetype(FONT_BOLD, floor, index=0)
    lines = wrap_text(draw, text, font, max_w)
    return font, lines, int(floor * 1.28)


def darken_band(img, from_bottom=True, top_ratio=0.52):
    """文字所在区域叠暗色渐变，保证可读；from_bottom 控制渐变方向"""
    band = Image.new("L", (1, H), 0)
    px = band.load()
    edge = int(H * top_ratio)
    for y in range(H):
        if from_bottom:
            v = 0 if y < edge else int(200 * (((y - edge) / (H - edge)) ** 1.25))
        else:
            v = 0 if y > H - edge else int(200 * (((H - edge - y) / edge) ** 1.25))
        px[0, y] = v
    mask = band.resize((W, H))
    overlay = Image.new("RGB", (W, H), (6, 10, 18))
    img.paste(overlay, (0, 0), mask)
    return img


def draw_text_shadow(draw, xy, text, font, fill=(255, 255, 255)):
    """描边 + 投影，保证任意背景上可读"""
    x, y = xy
    draw.text((x + 3, y + 4), text, font=font, fill=(0, 0, 0), stroke_width=0)
    draw.text((x, y), text, font=font, fill=fill, stroke_width=7, stroke_fill=(8, 14, 24))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bg", required=True, help="无字背景图")
    ap.add_argument("--title", required=True, help="主标题（逐字叠加，不做任何改写）")
    ap.add_argument("--out", required=True, help="输出路径")
    ap.add_argument("--eyebrow", default="", help="眉题小字（可选）")
    ap.add_argument("--badge", default="", help="右下角期数徽标（可选）")
    ap.add_argument("--layout", default="random", choices=["top", "bottom", "random"],
                    help="文字位置：top/bottom/random（默认随机）")
    ap.add_argument("--seed", default=None, help="指定随机种子（复现某次排版时用）")
    args = ap.parse_args()

    import random
    if args.seed is not None:
        random.seed(args.seed)
    layout = args.layout
    if layout == "random":
        layout = random.choice(["top", "bottom"])

    bg = Image.open(args.bg).convert("RGB")
    # 统一到 2848x1600（cover 裁切，不拉伸）
    scale = max(W / bg.width, H / bg.height)
    nw, nh = int(bg.width * scale + 0.5), int(bg.height * scale + 0.5)
    bg = bg.resize((nw, nh), Image.LANCZOS)
    left, top = (nw - W) // 2, (nh - H) // 2
    img = bg.crop((left, top, left + W, top + H))

    img = darken_band(img, from_bottom=(layout == "bottom"))
    draw = ImageDraw.Draw(img)
    max_w = W - MARGIN_X * 2

    font, lines, line_h = fit_font(draw, args.title, max_w)
    block_h = line_h * len(lines)

    if layout == "bottom":
        title_y = BOTTOM - block_h
        eyebrow_y = title_y - 96
        badge_y = BOTTOM - 70
    else:  # top
        eyebrow_y = int(H * 0.10)
        title_y = eyebrow_y + 110
        badge_y = int(H * 0.10)

    # 眉题
    if args.eyebrow:
        ef = ImageFont.truetype(FONT_REG, 54, index=0)
        draw_text_shadow(draw, (MARGIN_X, eyebrow_y), args.eyebrow, ef, fill=(150, 200, 255))

    y = title_y
    for line in lines:
        draw_text_shadow(draw, (MARGIN_X, y), line, font)
        y += line_h

    # 期数徽标：底部布局在右下，顶部布局在右上（避开文字区）
    if args.badge:
        bf = ImageFont.truetype(FONT_REG, 46, index=0)
        bw = draw.textlength(args.badge, font=bf)
        bx = W - MARGIN_X - bw
        draw.rounded_rectangle([bx - 28, badge_y - 16, bx + bw + 28, badge_y + 62], radius=16,
                               fill=(20, 32, 52), outline=(90, 160, 240), width=2)
        draw.text((bx, badge_y), args.badge, font=bf, fill=(180, 220, 255))

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    img.save(args.out, quality=95)
    print(f"[完成] {args.out}  {img.width}x{img.height}  布局={layout} 行数={len(lines)} 字号={font.size}")


if __name__ == "__main__":
    main()
