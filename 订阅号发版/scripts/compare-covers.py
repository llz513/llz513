# 封面去重比对：计算候选图与历史目录中最近 N 张图的感知哈希(dHash)最小汉明距离
# 用法: python scripts/compare-covers.py candidate.png history_dir [n]
# 输出: 最小距离（整数）。>=8 视为不重复
import sys, os
from PIL import Image

def dhash(path, size=8):
    img = Image.open(path).convert("L").resize((size + 1, size), Image.LANCZOS)
    px = list(img.getdata())
    bits = 0
    for y in range(size):
        for x in range(size):
            bits = (bits << 1) | (1 if px[y * (size + 1) + x] > px[y * (size + 1) + x + 1] else 0)
    return bits

def hamming(a, b):
    return bin(a ^ b).count("1")

def main():
    cand, hist_dir, n = sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 3
    if not os.path.isdir(hist_dir):
        print(64); return
    files = sorted(
        [os.path.join(hist_dir, f) for f in os.listdir(hist_dir) if f.lower().endswith((".png", ".jpg", ".jpeg"))],
        key=os.path.getmtime, reverse=True
    )[:n]
    if not files:
        print(64); return
    c = dhash(cand)
    print(min(hamming(c, dhash(f)) for f in files))

if __name__ == "__main__":
    main()
