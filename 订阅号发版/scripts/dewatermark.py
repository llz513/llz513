# 去除豆包图片右下角/左下角"AI生成"水印角标
# 用法: python scripts/dewatermark.py input.png [output.png]
# 原理: 检测四角半透明角标区域，用邻域内容修补（镜像填充 + 平滑）
import sys
from PIL import Image, ImageFilter

def remove_corner_badge(img: Image.Image, corner="bottom-right", frac_w=0.16, frac_h=0.07):
    img = img.convert("RGB")
    w, h = img.size
    bw, bh = int(w * frac_w), int(h * frac_h)
    if corner == "bottom-right":
        box = (w - bw, h - bh, w, h)
        src_box = (w - 2 * bw, h - bh, w - bw, h)  # 取左侧邻域镜像
    else:
        box = (0, h - bh, bw, h)
        src_box = (bw, h - bh, 2 * bw, h)
    patch = img.crop(src_box).transpose(Image.FLIP_LEFT_RIGHT)
    img.paste(patch, box)
    # 边缘平滑
    region = img.crop((max(box[0]-8, 0), max(box[1]-8, 0), box[2], box[3])).filter(ImageFilter.GaussianBlur(3))
    img.paste(region, (max(box[0]-8, 0), max(box[1]-8, 0)))
    return img

def main():
    src = sys.argv[1]
    dst = sys.argv[2] if len(sys.argv) > 2 else src
    img = Image.open(src)
    out = remove_corner_badge(img)
    out.save(dst)
    print(f"[完成] 已输出: {dst}")

if __name__ == "__main__":
    main()
