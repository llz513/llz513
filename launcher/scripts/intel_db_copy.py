#!/usr/bin/env python3
"""把 DPI 的本地情报库（nvd_poc_sync/data/cve_poc.db）复制一份到本项目。

为什么需要：`launcher/scripts/intel_query.py` 默认会去 D:\\test\\DPI 找库；
把库搬进本项目 `data/intel/` 后，项目自身就能离线研判，不再依赖外部目录。

实现：用 SQLite backup API 做一致性快照（源库正在被 DPI 写入也安全），
不会拷贝 -wal/-shm，复制完的目标库可直接只读打开。

用法：
  python launcher/scripts/intel_db_copy.py                 # 默认 src/dst
  python launcher/scripts/intel_db_copy.py --force          # 覆盖已存在的目标
  python launcher/scripts/intel_db_copy.py --src X --dst Y

注意：目标库约 5 GB，**不要提交进 git**（data/intel/ 已在 .gitignore）。
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_DST = PROJECT_ROOT / "data" / "intel" / "nvd_poc_sync" / "data" / "cve_poc.db"


def default_src() -> Path | None:
    cands = []
    if os.environ.get("DPI_HOME"):
        cands.append(Path(os.environ["DPI_HOME"]) / "nvd_poc_sync" / "data" / "cve_poc.db")
    if os.environ.get("LOCAL_INTEL_DB"):
        cands.append(Path(os.environ["LOCAL_INTEL_DB"]))
    root = PROJECT_ROOT
    cands += [
        root / "data" / "intel" / "nvd_poc_sync" / "data" / "cve_poc.db",
        root.parent / "DPI" / "nvd_poc_sync" / "data" / "cve_poc.db",
        root.parent.parent / "DPI" / "nvd_poc_sync" / "data" / "cve_poc.db",
    ]
    for c in cands:
        if c.is_file():
            return c
    return None


def human(n: int) -> str:
    return f"{n / 1024 ** 3:.2f} GB" if n >= 1024 ** 3 else f"{n / 1024 ** 2:.1f} MB"


def copy_db(src: Path, dst: Path, force: bool) -> int:
    if dst.exists():
        if not force:
            print(f"[skip] 目标已存在：{dst}（要覆盖加 --force）")
            return 0
        print(f"[overwrite] {dst}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(dst.name + ".tmp")
    for p in (tmp, tmp.with_name(tmp.name + "-wal"), tmp.with_name(tmp.name + "-shm")):
        try:
            p.unlink()
        except FileNotFoundError:
            pass

    t0 = time.time()
    src_con = sqlite3.connect(f"file:{src.as_posix()}?mode=ro", uri=True, timeout=30)
    dst_con = sqlite3.connect(str(tmp))
    try:
        # backup 是分页拷贝，支持源库并发读写；progress 用于打印进度
        def progress(status, remaining, total):
            done = total - remaining
            if total:
                print(f"\r  {done}/{total} 页 ({done * 100 // total}%)  {human(done * 4096)}", end="", flush=True)

        src_con.backup(dst_con, pages=4096, progress=progress)
        print()
        dst_con.execute("PRAGMA journal_mode=WAL")
        dst_con.commit()
    finally:
        dst_con.close()
        src_con.close()

    os.replace(tmp, dst)
    for p in (tmp.with_name(tmp.name + "-wal"), tmp.with_name(tmp.name + "-shm")):
        try:
            p.unlink()
        except FileNotFoundError:
            pass
    print(f"[done] {dst}  {human(dst.stat().st_size)}  用时 {time.time() - t0:.1f}s")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="复制本地情报库到本项目 data/intel/")
    ap.add_argument("--src", default="")
    ap.add_argument("--dst", default=str(DEFAULT_DST))
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    src = Path(args.src) if args.src else default_src()
    if not src or not src.is_file():
        print(f"[error] 找不到源库 cve_poc.db（用 --src 指定）", file=sys.stderr)
        return 3
    print(f"[src] {src}  {human(src.stat().st_size)}")
    return copy_db(src, Path(args.dst), args.force)


if __name__ == "__main__":
    if sys.platform == "win32":
        for s in (sys.stdout, sys.stderr):
            try:
                s.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    raise SystemExit(main())
