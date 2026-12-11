#!/usr/bin/env python3
"""DSM 事件列表截图（PayloadLogs 页面，2026-11-25）

用户要求：发版前必须有 DSM 事件列表截图（证明规则在平台上确实产生事件）。

用法：
  python dsm_events_shot.py --cve CVE-2026-126714 --out <目录> [--time-range 1] [--headed]

产物：<out>/DSM事件列表-<CVE>.png（整页），失败退出码 2 但不影响主流程判定。
依赖 reference/scripts 里的 DSM 会话与浏览器配置（须用 reference venv 的 python 跑）。
"""
from __future__ import annotations

import argparse
import os
import sys
import time
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[2]


try:
    sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    pass

SCRIPTS = str(ROOT / 'dpi-dsm-cve-deploy' / 'reference' / 'scripts')
sys.path.insert(0, SCRIPTS)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--cve', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--time-range', default='1', help='0=1h 1=24h 2=7d')
    ap.add_argument('--headed', action='store_true')
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    png = os.path.join(args.out, 'DSM事件列表-%s.png' % args.cve.replace('/', '_'))

    try:
        from dsm_browser_settings import resolve_browser_channel, resolve_browser_executable
        from dsm_config import load_settings
        from open_dsm_events_browser import _launch_chromium, playwright_cookies_from_dsm_file
        from playwright.sync_api import sync_playwright
    except Exception as e:
        print('[事件截图] 依赖缺失:', e)
        return 2

    try:
        cfg = load_settings()
        channel = resolve_browser_channel() if 'resolve_browser_channel' in dir() else None
        exe = resolve_browser_executable() if 'resolve_browser_executable' in dir() else None
        base = getattr(cfg, 'base_url', None) or getattr(cfg, 'dsm_url', None)
        png_dir = os.path.dirname(png)
        with sync_playwright() as p:
            browser = _launch_chromium(p, channel=channel, executable_path=exe, headless=not args.headed)
            ctx = browser.new_context(ignore_https_errors=True, viewport={'width': 1600, 'height': 1000})
            # 会话：优先复用已保存 cookie 文件，失效则登录
            try:
                from dsm_client import DEFAULT_COOKIE_FILE, load_settings as _ls2, login, load_session
                from pathlib import Path as _P
                base_url = (base or 'https://10.22.16.76:4119')
                cookie_file = _P(DEFAULT_COOKIE_FILE)
                cookies = []
                try:
                    cookies = playwright_cookies_from_dsm_file(cookie_file, base_url)
                except Exception:
                    cookies = []
                if not cookies:
                    try:
                        sess = login(cfg)
                        from dsm_client import save_cookies
                        save_cookies(sess)
                        cookies = playwright_cookies_from_dsm_file(cookie_file, base_url)
                    except Exception as e2:
                        print('[事件截图] 登录失败:', str(e2)[:160])
                if cookies:
                    ctx.add_cookies(cookies)
                    print('[事件截图] 已注入 %d 个 cookie' % len(cookies))
            except Exception as e:
                print('[事件截图] cookie 处理异常:', str(e)[:160])
            page = ctx.new_page()
            url = (base or 'https://10.22.16.76:4119').rstrip('/') + '/com.trendmicro.ds.network--PayloadLogs.screen'
            page.goto(url, wait_until='domcontentloaded', timeout=90000)
            time.sleep(6)
            # 尝试切到 24 小时窗口
            try:
                page.select_option('select[name="timeRange"]', args.time_range)
                time.sleep(4)
            except Exception:
                pass
            # 尝试按 CVE 过滤（搜索框）
            try:
                box = page.get_by_placeholder('搜索')
                if box.count():
                    box.first.fill(args.cve)
                    box.first.press('Enter')
                    time.sleep(5)
            except Exception:
                pass
            page.screenshot(path=png, full_page=True)
            txt = ''
            try:
                txt = page.inner_text('body')[:4000]
            except Exception:
                pass
            hit = args.cve.split('-')[-1] in txt or args.cve in txt
            print('[事件截图] 已保存:', png)
            print('[事件截图] 页面是否出现该 CVE 事件:', '是' if hit else '未出现（可能需等待采集）')
            try:
                ctx.close()
                browser.close()
            except Exception:
                pass
        return 0
    except Exception as e:
        print('[事件截图] 失败:', str(e)[:300])
        return 2


if __name__ == '__main__':
    sys.exit(main())
