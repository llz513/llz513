#!/usr/bin/env python3
"""Run aistip with redaction, optional rate-limit sleep, logs under ./tmp/logs."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from resolve_aistip import resolve_aistip  # noqa: E402

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)

HELP = """
run_aistip.py - run aistip with redaction and safe logging

Usage:
  python scripts/run_aistip.py [--bin PATH] [--sleep-ms N] [--log-dir DIR] [--no-log] [--print-argv] -- <aistip args>

Examples:
  python scripts/run_aistip.py -- help version
  python scripts/run_aistip.py --sleep-ms 700 -- report -t pe -q size=100-200 -hc -r=false -o tmp/reports

Notes:
  - Requires a working Python 3. If missing, use scripts/run_aistip.ps1 or call the binary directly.
  - Set AISTIP_BIN if binary is not under ./bin/<platform>/ or PATH.
  - API rate limit is 100 req/min; use --sleep-ms 700 between bulk calls.
""".strip()


def redact(text: str, secrets: list[str]) -> str:
    out = text
    for s in secrets:
        if s:
            out = out.replace(s, "***REDACTED***")
    return UUID_RE.sub("***REDACTED***", out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run aistip CLI with redaction and optional sleep",
        allow_abbrev=False,
        add_help=True,
    )
    parser.add_argument("--bin", default=None, help="Explicit aistip binary path")
    parser.add_argument("--log-dir", default=None, help="Log directory (default: ./tmp/logs)")
    parser.add_argument("--no-log", action="store_true")
    parser.add_argument("--print-argv", action="store_true")
    parser.add_argument(
        "--sleep-ms",
        type=int,
        default=0,
        help="Sleep N milliseconds before invoke (rate-limit helper, e.g. 700)",
    )
    parser.add_argument(
        "cli_args",
        nargs=argparse.REMAINDER,
        help="Arguments passed to aistip after --",
    )
    args = parser.parse_args(argv)

    if args.sleep_ms < 0:
        print("Error: --sleep-ms must be >= 0", file=sys.stderr)
        return 2

    secrets = [
        s
        for s in (
            os.environ.get("AISTIP_API_KEY"),
            os.environ.get("TIP_API_KEY"),
        )
        if s
    ]

    cli_args = list(args.cli_args)
    if cli_args and cli_args[0] == "--":
        cli_args = cli_args[1:]

    if not cli_args:
        print(HELP, file=sys.stderr)
        print("\nError: no aistip arguments. Example: -- help version", file=sys.stderr)
        return 2

    if args.sleep_ms:
        time.sleep(args.sleep_ms / 1000.0)

    try:
        binary = resolve_aistip(explicit=args.bin)
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        print(
            "Fix:\n"
            "  1) export AISTIP_BIN=/full/path/to/aistip\n"
            "  2) or place binary at ./bin/<platform>/aistip\n"
            "  3) or use PowerShell scripts/run_aistip.ps1 if Python env is broken",
            file=sys.stderr,
        )
        return 127

    cmd = [str(binary), *cli_args]
    shown = redact(
        subprocess.list2cmdline(cmd) if os.name == "nt" else " ".join(cmd),
        secrets,
    )
    if args.print_argv:
        print(shown)

    started = datetime.now().astimezone()
    t0 = time.time()
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed = time.time() - t0
    stdout = redact(proc.stdout or "", secrets)
    stderr = redact(proc.stderr or "", secrets)
    sys.stdout.write(stdout)
    if stderr:
        sys.stderr.write(stderr)

    combined = stdout + "\n" + stderr
    if "Config file not found" in combined:
        print(
            "Hint: init after key is set: aistip init -k <key> "
            "-u https://api.tip.asiainfo-sec.com:443",
            file=sys.stderr,
        )
    if "unsupported type webshell" in combined:
        print(
            "Hint: skill command shape is valid; this env rejected webshell. "
            "Do not retry-loop (rate limit). Try another type or ask user to enable module.",
            file=sys.stderr,
        )
    if "Type value invalid" in combined:
        print(
            "Hint: check -t token (android not andro) and upgrade CLI if build is old.",
            file=sys.stderr,
        )

    if not args.no_log:
        log_dir = Path(args.log_dir) if args.log_dir else (Path.cwd() / "tmp" / "logs")
        if str(log_dir).startswith("-"):
            log_dir = Path.cwd() / "tmp" / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        stamp = started.strftime("%Y%m%d_%H%M%S")
        log_path = log_dir / f"aistip_{stamp}_{proc.returncode}.log"
        log_path.write_text(
            f"time: {started.isoformat()}\n"
            f"elapsed_sec: {elapsed:.3f}\n"
            f"returncode: {proc.returncode}\n"
            f"argv: {shown}\n"
            f"--- stdout ---\n{stdout}\n"
            f"--- stderr ---\n{stderr}\n",
            encoding="utf-8",
        )

    return int(proc.returncode)


if __name__ == "__main__":
    raise SystemExit(main())
