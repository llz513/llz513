#!/bin/bash
# capture-terminal.sh — 真实终端截图（Xvfb + xterm + ImageMagick，同事复现包同款流水线）
# 在靶机上执行：真实运行命令并截取 X 屏幕，不是文本渲染。
# 用法: bash capture-terminal.sh <输出png> <要执行的命令...>
# 例: bash capture-terminal.sh /tmp/rce.png "python3 /root/vuln-env/v968/poc_cve_2026_133968.py --host 10.22.16.81 --port 19100"
set -e
OUT="$1"; shift
CMD="$*"
if ! command -v Xvfb >/dev/null 2>&1; then
  echo "[install] 装 Xvfb/xterm/imagemagick/tesseract（一次性）"
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q xvfb xterm imagemagick tesseract-ocr >/dev/null 2>&1 || true
fi
export DISPLAY=:99
Xvfb :99 -screen 0 1600x1000x24 >/dev/null 2>&1 &
XPID=$!
sleep 1
# 真实终端里跑命令（保留输出供 OCR 复核）
xterm -geometry 150x45 -e bash -c "$CMD 2>&1 | tee /tmp/_cap_out.txt; echo; echo '===== 执行完毕，5 秒后自动关屏 ====='; sleep 5" &
XTERM_PID=$!
sleep 3
import -window root "$OUT"
sleep 5
kill $XTERM_PID 2>/dev/null || true
kill $XPID 2>/dev/null || true
# OCR 复核：截图里必须能认出真实输出
if command -v tesseract >/dev/null 2>&1; then
  tesseract "$OUT" stdout -l eng 2>/dev/null | grep -iE "RCE|VULN|uid=|error|PASS" | head -5 || true
fi
echo "[saved] $OUT ($(stat -c%s "$OUT" 2>/dev/null) bytes)"
