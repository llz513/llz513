import json, sys, io, datetime
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

cache = json.load(open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'kev-cache.json'), encoding='utf-8'))
print('cache keys:', list(cache.keys())[:5] if isinstance(cache, dict) else type(cache))
if isinstance(cache, dict):
    print('title:', cache.get('title'))
    print('catalogVersion:', cache.get('catalogVersion'))
    print('count:', cache.get('count'))
    print('kev_fetched metadata?')
