#!/usr/bin/env python3
"""Resolve aistip CLI path. cwd-scoped by default (no parent-tree walk)."""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import sys
from pathlib import Path


def platform_key(system: str | None = None, machine: str | None = None) -> str:
    sys_name = (system or platform.system()).lower()
    mach = (machine or platform.machine()).lower()
    if sys_name.startswith("win"):
        return "windows"
    if sys_name == "darwin":
        return "mac"
    if sys_name == "linux":
        if mach in ("aarch64", "arm64") or mach.startswith("arm"):
            return "arm"
        return "linux"
    return sys_name or "unknown"


def is_aistip_file(path: Path) -> bool:
    try:
        if not path.is_file():
            return False
    except OSError:
        return False
    name = path.name.lower()
    return name in ("aistip", "aistip.exe")


def resolve_aistip(explicit: str | None = None, env: dict[str, str] | None = None) -> Path:
    env = env if env is not None else os.environ
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if not is_aistip_file(p):
            raise FileNotFoundError(f"explicit path is not an aistip file: {p}")
        return p

    for key in ("AISTIP_BIN", "AISTIP_PATH"):
        val = env.get(key)
        if val:
            p = Path(val).expanduser().resolve()
            if not is_aistip_file(p):
                raise FileNotFoundError(f"{key} is not an aistip file: {p}")
            return p

    # PATH before local bin (matches runtime-environment.md)
    which = shutil.which("aistip") or shutil.which("aistip.exe")
    if which:
        p = Path(which).resolve()
        if is_aistip_file(p):
            return p

    cwd = Path.cwd().resolve()
    plat = platform_key()
    local = [
        cwd / "bin" / plat / ("aistip.exe" if plat == "windows" else "aistip"),
        cwd / "bin" / "windows" / "aistip.exe",
        cwd / "bin" / "linux" / "aistip",
        cwd / "bin" / "mac" / "aistip",
        cwd / "bin" / "arm" / "aistip",
    ]
    for cand in local:
        if is_aistip_file(cand):
            return cand.resolve()

    # Opt-in parent walk
    if env.get("AISTIP_ALLOW_PARENT_BIN") == "1":
        cur = cwd
        for _ in range(4):
            for pl in ("windows", "linux", "mac", "arm"):
                for name in ("aistip.exe", "aistip"):
                    cand = cur / "bin" / pl / name
                    if is_aistip_file(cand):
                        return cand.resolve()
            if cur.parent == cur:
                break
            cur = cur.parent

    raise FileNotFoundError(
        "aistip binary not found. Set AISTIP_BIN, add to PATH, or place "
        f"./bin/{plat}/aistip(.exe). Do not search HOME/Desktop for binaries."
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Print absolute path to aistip CLI (cwd-scoped resolve)",
        epilog="Order: AISTIP_BIN → PATH → ./bin/<platform>/  |  opt-in parent: AISTIP_ALLOW_PARENT_BIN=1",
    )
    parser.add_argument("--bin", dest="explicit", default=None, help="Explicit binary path")
    parser.add_argument("--print-platform", action="store_true")
    args = parser.parse_args(argv)
    if args.print_platform:
        print(platform_key())
        return 0
    try:
        print(resolve_aistip(explicit=args.explicit))
        return 0
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        print(
            "Fix: set AISTIP_BIN to full path of aistip.exe, or place ./bin/<platform>/aistip\n"
            "Never Recurse HOME/Desktop/sibling repos for aistip.exe.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
