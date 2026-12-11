#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""终端实况记录（terminal transcript）——在真实靶机上跑命令，按终端形态记录：

    root@vuln-scan-env:~# sdpython /root/cve116779-scan/vuls.py
    freeswitch CVE-2026-116779 vuls.py {'app_path': '/usr/lib/freeswitch', 'version': '1.10.12'}

    C:\\Windows\\system32>python C:\\vuln-scan\\scripts\\vuls_120741_win.py
    rabbitmq AVE-2026-120741 vuls_120741_win.py {'app_path': 'C:\\\\RabbitMQ\\\\rabbitmq_server-4.4.0', 'version': '4.4.0'}

两种后端：
  Linux  : ssh root@HOST 'bash -s'（与 linux_term_shot.py 同通道）
  Windows: launcher/scripts/win_channel.py --run（NTLM WinRM 现成通道）

典型用法（验证脚本输入输出）：
  python term_transcript.py --host 10.22.16.81 --title "CVE-2026-116779 扫描脚本验证" \
      --out <本步目录>/终端实况记录.md --script /root/cve116779-scan/vuls.py --interp sdpython

  python term_transcript.py --win --host 10.22.16.83 --title "AVE-2026-120741 Windows 验证" \
      --out <本步目录>/终端实况记录.md --script C:\\vuln-scan\\scripts\\vuls_120741_win.py --interp python

（--cmd 也可直接给完整命令行；--cmd-file 一行一条）
"""
from __future__ import annotations

import argparse
import base64
import datetime as _dt
import re
import os
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
WIN_CHANNEL = os.path.join(HERE, "win_channel.py")


def now_iso() -> str:
    return _dt.datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S%z")


def shq(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def ssh_run(host: str, user: str, script: str, timeout: int) -> str:
    p = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", f"{user}@{host}", "bash -s"],
        input=script.encode("utf-8"), capture_output=True, timeout=timeout,
    )
    out = (p.stdout or b"").decode("utf-8", "replace")
    err = (p.stderr or b"").decode("utf-8", "replace")
    if p.returncode != 0 and not out:
        raise RuntimeError(f"ssh 失败(rc={p.returncode}): {err.strip()[:400]}")
    return out


def linux_prompt(host: str, user: str, workdir: str) -> tuple[str, str]:
    """返回 (prompt, 实际 cwd)。prompt 形如 root@vuln-scan-env:~#"""
    script = f'cd {shq(workdir)} 2>/dev/null || cd /; echo "$(whoami)@$(hostname -s):$(pwd)"'
    raw = ssh_run(host, user, script, 30).strip().splitlines()
    who = raw[-1] if raw else f"{user}@{host}:/"
    who, cwd = (who.split(":", 1) + [""])[:2] if ":" in who else (who, "")
    home = "/root" if user == "root" else f"/home/{user}"
    shown = cwd.replace(home, "~", 1) if cwd.startswith(home) else (cwd or "~")
    return f"{who}:{shown}#", cwd or workdir


def linux_body(host: str, user: str, workdir: str, cmds: list[str], timeout: int,
               with_exit: bool, with_ts: bool) -> str:
    prompt, cwd = linux_prompt(host, user, workdir)
    blocks = []
    for c in cmds:
        b64 = base64.b64encode(c.encode("utf-8")).decode("ascii")
        script = "\n".join([
            f"cd {shq(cwd)} 2>/dev/null || cd /",
            f'CMD=$(printf %s {shq(b64)} | base64 -d)',
            'echo "___CMD___"',
            'printf "%s\\n" "$CMD"',
            'echo "___OUT___"',
            'OUT=$(bash -c "$CMD" 2>&1); RC=$?',
            'printf "%s\\n" "$OUT"',
            'echo "___RC___$RC"',
        ]) + "\n"
        raw = ssh_run(host, user, script, timeout).replace("\r\n", "\n")
        cmd_line, out, rc = "", "", ""
        if "___CMD___" in raw and "___OUT___" in raw:
            cmd_line = raw.split("___CMD___", 1)[1].split("___OUT___", 1)[0].strip("\n")
            rest = raw.split("___OUT___", 1)[1]
            if "___RC___" in rest:
                out, rc = rest.rsplit("___RC___", 1)
                rc = rc.strip().splitlines()[0] if rc.strip() else ""
            else:
                out = rest
        else:
            out, cmd_line = raw, c
        ts = f"   # {now_iso()}" if with_ts else ""
        blocks.append(f"{prompt} {cmd_line}{ts}\n{out.strip(chr(10))}")
        if with_exit:
            blocks.append(f"[exit {rc}]")
    return "\n".join(blocks).rstrip() + "\n"


def win_run(host: str, cmd: str, timeout: int) -> tuple[str, str]:
    # win_channel.py 只接受 --run / --python / --selftest / --upload；主机在其内部配置里
    r = subprocess.run(
        [sys.executable, WIN_CHANNEL, "--run", cmd],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    return (r.stdout or "").strip(), (r.stderr or "").strip()


def win_cwd(host: str) -> str:
    try:
        out, _ = win_run(host, "cmd /c cd", 30)
        for line in reversed(out.splitlines()):
            line = line.strip()
            if len(line) > 2 and line[1] == ":" and "\\" in line:
                return line
    except Exception:
        pass
    return r"C:\Windows\system32"


def win_body(host: str, cmds: list[str], timeout: int, with_exit: bool, with_ts: bool) -> str:
    cwd = win_cwd(host)
    blocks = []
    for c in cmds:
        out, err = win_run(host, c, timeout)
        text = (out or err or "").strip()
        # 去掉 win_channel 包装噪声（rc= 0 之类），只留脚本真实输出
        kept = [ln for ln in text.splitlines() if not re.match(r"^\s*rc=\s*-?\d+\s*$", ln)]
        text = "\n".join(kept).strip()
        ts = f"   # {now_iso()}" if with_ts else ""
        blocks.append(f"{cwd}>{c}{ts}\n{text}")
        if with_exit:
            blocks.append(f"[exit {'0' if out and not err else '1'}]")
    return "\n".join(blocks).rstrip() + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--user", default="root")
    ap.add_argument("--workdir", default="/root")
    ap.add_argument("--title", default="终端实况记录")
    ap.add_argument("--out", required=True)
    ap.add_argument("--cmd", action="append", default=[], help="完整命令行（可重复）")
    ap.add_argument("--cmd-file", default="", help="一行一条命令")
    ap.add_argument("--script", default="", help="验证脚本路径（自动拼 <interp> <script>）")
    ap.add_argument("--interp", default="", help="解释器：sdpython / python / python3")
    ap.add_argument("--win", action="store_true", help="Windows 靶机（win_channel.py）")
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--with-exit", action="store_true", help="附退出码（默认不显示，保持终端原貌）")
    ap.add_argument("--with-ts", action="store_true", help="命令后附时间戳")
    args = ap.parse_args()

    cmds = list(args.cmd)
    if args.cmd_file:
        with open(args.cmd_file, "r", encoding="utf-8") as f:
            cmds += [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    if args.script:
        interp = args.interp or ("python" if args.win else "sdpython")
        cmds.insert(0, f"{interp} {args.script}")
    if not cmds:
        print("没有命令：用 --script 或 --cmd / --cmd-file", file=sys.stderr)
        return 2

    body = (win_body(args.host, cmds, args.timeout, args.with_exit, args.with_ts) if args.win
            else linux_body(args.host, args.user, args.workdir, cmds, args.timeout,
                            args.with_exit, args.with_ts))

    head = (
        f"# {args.title}\n\n"
        f"- 主机：{args.host}（{'Windows' if args.win else 'Linux'}，user={'Administrator' if args.win else args.user}）\n"
        f"- 采集时间：{now_iso()}\n"
        f"- 采集方式：{'win_channel.py --run（WinRM，真实执行）' if args.win else 'ssh（真实执行，提示符与命令为实际会话）'}\n\n"
        "```text\n"
    )
    out = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        f.write(head + body + "```\n")
    size = os.path.getsize(out)
    print(f"TRANSCRIPT {out} {len(cmds)} cmds {size} bytes")
    if size < 160:
        print("SUSPICIOUS: 记录过短，可能命令全部失败", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
