# -*- coding: utf-8 -*-
"""程序化生成科技感背景（零登录、秒级）：pool/backgrounds/<track>/

用法:
  python gen-backgrounds-local.py --track release|weekly|detect [--count 3] [--seed 42]

三轨道风格：
  release  深蓝科技：线性渐变 + 盾牌光晕 + 网格 + 数据光线 + 粒子
  weekly   紫蓝高级：星云渐变 + 柔光团 + 玻璃薄片 + 星尘
  detect   橙红警示：暗底 + 雷达同心环 + 扫描光带 + 火星粒子
"""
import argparse
import math
import os
import random

import numpy as np
from PIL import Image, ImageDraw, ImageFilter

W, H = 2848, 1600


# ---------- 基础元素 ----------
def gradient(stops, angle_deg=135):
    """多段线性渐变：stops=[((r,g,b), pos0..1), ...]"""
    xs = np.linspace(0, 1, W)[None, :]
    ys = np.linspace(0, 1, H)[:, None]
    a = math.radians(angle_deg)
    t = xs * math.cos(a) + ys * math.sin(a)
    t = (t - t.min()) / (t.max() - t.min())
    arr = np.zeros((H, W, 3), dtype=np.float32)
    stops = sorted(stops, key=lambda s: s[1])
    for i in range(len(stops) - 1):
        c1, p1 = stops[i]
        c2, p2 = stops[i + 1]
        mask = (t >= p1) & (t <= p2)
        local = np.where(mask, (t - p1) / max(p2 - p1, 1e-6), 0)
        for ch in range(3):
            arr[..., ch] = np.where(mask, c1[ch] + (c2[ch] - c1[ch]) * local, arr[..., ch])
    arr[t < stops[0][1]] = stops[0][0]
    arr[t > stops[-1][1]] = stops[-1][0]
    return Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8))


def glow(img, cx, cy, radius, color, strength=1.0, squash=1.0):
    small = 10
    gw, gh = W // small, H // small
    g = Image.new('RGB', (gw, gh), (0, 0, 0))
    d = ImageDraw.Draw(g)
    x, y, r = cx / small, cy / small, radius / small
    d.ellipse([x - r, y - r / squash, x + r, y + r / squash], fill=color)
    g = g.filter(ImageFilter.GaussianBlur(max(1, int(r * 0.55))))
    g = g.resize((W, H), Image.LANCZOS)
    arr = np.asarray(img).astype(np.float32) + np.asarray(g).astype(np.float32) * strength
    return Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8))


def noise(img, amount=5.0):
    arr = np.asarray(img).astype(np.float32)
    n = np.random.normal(0, amount, (H, W, 1)).astype(np.float32)
    return Image.fromarray(np.clip(arr + n, 0, 255).astype(np.uint8))


def vignette(img, strength=0.5):
    yy, xx = np.mgrid[0:H, 0:W]
    r = np.sqrt(((xx - W / 2) / (W * 0.62)) ** 2 + ((yy - H / 2) / (H * 0.62)) ** 2)
    v = np.clip(1 - strength * np.clip(r - 0.30, 0, 1) ** 1.6, 0, 1)[..., None]
    arr = np.asarray(img).astype(np.float32) * v
    return Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8))


def overlay_layer(img, draw_fn):
    layer = Image.new('RGBA', (W, H), (0, 0, 0, 0))
    draw_fn(ImageDraw.Draw(layer))
    return Image.alpha_composite(img.convert('RGBA'), layer).convert('RGB')


def lines(img, n, color, seed, blur=1.0, span=(200, 900), width_choices=(1, 1, 2)):
    rng = random.Random(seed)

    def fn(d):
        for _ in range(n):
            x1, y1 = rng.randint(0, W), rng.randint(0, H)
            ang = rng.uniform(-0.32, 0.32)
            L = rng.randint(*span)
            d.line([(x1, y1), (x1 + L * math.cos(ang), y1 + L * math.sin(ang))],
                   fill=color + (rng.randint(35, 120),), width=rng.choice(width_choices))
    img = overlay_layer(img, fn)
    return img.filter(ImageFilter.GaussianBlur(blur)) if blur else img


def particles(img, n, color, seed, rmax=2.6):
    rng = random.Random(seed)

    def fn(d):
        for _ in range(n):
            x, y = rng.randint(0, W), rng.randint(0, H)
            r = rng.uniform(0.7, rmax)
            d.ellipse([x - r, y - r, x + r, y + r], fill=color + (rng.randint(28, 150),))
    return overlay_layer(img, fn)


def grid(img, spacing, color, alpha):
    def fn(d):
        for x in range(0, W, spacing):
            d.line([(x, 0), (x, H)], fill=color + (alpha,))
        for y in range(0, H, spacing):
            d.line([(0, y), (W, y)], fill=color + (alpha,))
    return overlay_layer(img, fn)


def rings(img, cx, cy, r0, count, color, seed, wid=2):
    def fn(d):
        for i in range(count):
            r = r0 + i * (r0 * 0.28)
            a = max(28, 120 - i * 12)
            d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=color + (a,), width=wid)
    return overlay_layer(img, fn)


def scan_band(img, y0, height, color, alpha=80):
    layer = Image.new('RGBA', (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    for i in range(height):
        a = int(alpha * (1 - i / height) ** 2)
        d.line([(0, y0 + i), (W, y0 + i)], fill=color + (a,))
    layer = layer.filter(ImageFilter.GaussianBlur(6))
    return Image.alpha_composite(img.convert('RGBA'), layer).convert('RGB')


def glass_shards(img, n, seed, color=(180, 200, 255)):
    rng = random.Random(seed)

    def fn(d):
        for _ in range(n):
            cx, cy = rng.randint(0, W), rng.randint(0, H)
            w, h = rng.randint(180, 520), rng.randint(120, 380)
            skew = rng.randint(-80, 80)
            pts = [(cx, cy), (cx + w, cy + skew), (cx + w - 60, cy + h), (cx - 40, cy + h - skew)]
            d.polygon(pts, fill=color + (rng.randint(8, 22),), outline=color + (rng.randint(20, 45),))
    return overlay_layer(img, fn)


# ---------- 三轨道 ----------
def make_release(seed):
    img = gradient([((6, 10, 22), 0.0), ((14, 34, 72), 0.45), ((5, 9, 18), 1.0)], 130)
    img = glow(img, W * 0.78, H * 0.26, 1150, (22, 84, 176), 0.62, squash=0.8)
    img = glow(img, W * 0.20, H * 0.80, 900, (14, 52, 118), 0.5)
    img = grid(img, 72, (70, 130, 210), 20)
    img = lines(img, 46, (90, 170, 255), seed, blur=1.2)
    img = particles(img, 900, (150, 200, 255), seed + 1)
    img = noise(img, 4.5)
    return vignette(img, 0.62)


def make_weekly(seed):
    img = gradient([((12, 12, 32), 0.0), ((42, 30, 84), 0.40), ((60, 44, 110), 0.62), ((9, 10, 26), 1.0)], 115)
    img = glow(img, W * 0.72, H * 0.30, 1200, (96, 74, 205), 0.5, squash=0.85)
    img = glow(img, W * 0.24, H * 0.72, 900, (54, 82, 172), 0.42)
    img = glass_shards(img, 5, seed)
    img = particles(img, 1300, (200, 190, 255), seed + 1, rmax=2.0)
    img = noise(img, 4.0)
    return vignette(img, 0.64)


def make_detect(seed):
    img = gradient([((10, 9, 13), 0.0), ((52, 24, 18), 0.45), ((8, 8, 12), 1.0)], 145)
    img = glow(img, W * 0.76, H * 0.42, 1000, (196, 74, 28), 0.62, squash=0.9)
    img = glow(img, W * 0.20, H * 0.24, 600, (110, 36, 18), 0.4)
    img = rings(img, W * 0.75, H * 0.40, 220, 5, (255, 140, 60), seed)
    img = scan_band(img, int(H * 0.30), 260, (255, 160, 80), 46)
    img = lines(img, 26, (255, 150, 90), seed, blur=1.4, span=(150, 600))
    img = particles(img, 700, (255, 180, 130), seed + 1)
    img = noise(img, 5.0)
    return vignette(img, 0.64)


MAKERS = {'release': make_release, 'weekly': make_weekly, 'detect': make_detect}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--track', default='release', choices=list(MAKERS))
    ap.add_argument('--count', type=int, default=1)
    ap.add_argument('--seed', type=int, default=None)
    args = ap.parse_args()

    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'pool', 'backgrounds', args.track)
    out_dir = os.path.normpath(out_dir)
    os.makedirs(out_dir, exist_ok=True)

    base_seed = args.seed if args.seed is not None else random.randint(1, 10 ** 6)
    for i in range(args.count):
        seed = base_seed + i * 17
        random.seed(seed)
        np.random.seed(seed % (2 ** 31))
        img = MAKERS[args.track](seed)
        stamp = __import__('time').strftime('%Y%m%d%H%M%S')
        out = os.path.join(out_dir, f'bg_{args.track}_{stamp}_{i}.png')
        img.save(out)
        print(f'[生成] {out}  {img.width}x{img.height}  seed={seed}')


if __name__ == '__main__':
    main()

