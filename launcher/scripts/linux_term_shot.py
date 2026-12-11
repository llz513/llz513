#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Linux 终端验证截图（Xvfb + xterm + ImageMagick import）。

用途：在 Linux 靶机本机执行命令并截真实终端窗口，避免 Windows Session 0
CopyFromScreen 白屏。产物：PNG（非空白校验）+ 可选原始文本。

用法：
  python linux_term_shot.py --host 10.22.16.81 --cmd "sdpython /root/x/vuls.py" \
      --out <项目根>/tmp/verify.png --title "CVE-XXXX SCAN" [--wait 20]
"""
from __future__ import annotations

import argparse
import base64
import os
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

from PIL import Image, ImageStat


def sh_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--user", default="root")
    ap.add_argument("--cmd", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--title", default="VERIFY SCAN")
    ap.add_argument("--display", default=":97")
    ap.add_argument("--wait", type=int, default=20)
    ap.add_argument("--workdir", default="/root")
    ap.add_argument("--no-cmd-line", action="store_true", help="不打印提示符+命令行（默认打印，取证标准要求可见）")
    args = ap.parse_args()

    cmd_b64 = base64.b64encode(args.cmd.encode("utf-8")).decode("ascii")
    echo_flag = "" if args.no_cmd_line else "1"
    remote = f'''set -e
export DISPLAY={sh_quote(args.display)}
pkill -f "Xvfb {args.display}" 2>/dev/null || true
pkill -f "xterm.*{args.title}" 2>/dev/null || true
sleep 1
Xvfb {args.display} -screen 0 1400x950x24 >/tmp/xvfb_shot.log 2>&1 &
sleep 3
CMD=$(printf %s {sh_quote(cmd_b64)} | base64 -d)
cat >/tmp/term_runner.sh <<'EOS'
#!/bin/bash
cd "$WORKDIR" 2>/dev/null || cd /root
if [ "$SHOW_CMD" = "1" ]; then printf '%s@%s:%s# %s\\n' "$(whoami)" "$(hostname)" "$PWD" "$CMD"; fi
eval "$CMD"
echo
echo '[verify done]'
sleep 300
EOS
chmod +x /tmp/term_runner.sh
WORKDIR={sh_quote(args.workdir)} CMD="$CMD" SHOW_CMD={sh_quote(echo_flag)} \
xterm -geometry 130x42 -fa Monospace -fs 11 -bg black -fg '#00ff66' \
  -T {sh_quote(args.title)} -e /tmp/term_runner.sh \
  >/tmp/xterm_shot.log 2>&1 &
sleep {args.wait}
WID=$(xwininfo -root -tree | grep -F {sh_quote(args.title)} | head -1 | awk '{{print $1}}')
if [ -n "$WID" ]; then import -window "$WID" /tmp/verify_shot.png; else import -window root /tmp/verify_shot.png; fi
ls -l /tmp/verify_shot.png
pkill -f "xterm.*{args.title}" 2>/dev/null || true
pkill -f "Xvfb {args.display}" 2>/dev/null || true
'''

    p = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", f"{args.user}@{args.host}", "bash -s"],
        input=remote.encode("utf-8"), capture_output=True, timeout=180,
    )
    if p.returncode != 0:
        print((p.stdout or b"").decode("utf-8", "replace"))
        print((p.stderr or b"").decode("utf-8", "replace"), file=sys.stderr)
        return p.returncode or 1

    out = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    scp = subprocess.run(
        ["scp", "-q", f"{args.user}@{args.host}:/tmp/verify_shot.png", out],
        capture_output=True, timeout=120,
    )
    if scp.returncode != 0:
        print((scp.stderr or b"").decode("utf-8", "replace"), file=sys.stderr)
        return 1

    im = Image.open(out).convert("L")
    stat = ImageStat.Stat(im)
    stddev = stat.stddev[0] if stat.stddev else 0
    size = os.path.getsize(out)
    print(f"PNG {out} {im.width}x{im.height} {size} bytes stddev={stddev:.2f}")
    if size < 8 * 1024 or stddev < 2.0:
        print("BLANK_SCREENSHOT: 尺寸过小或像素几乎一致，判定截图无效", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
