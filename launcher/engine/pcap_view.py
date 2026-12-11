#!/usr/bin/env python3
"""pcap 浏览器内查看器的服务端解析（2026-11-25）

选型依据（实测 74 包攻击流量）：
  pcap_summary.py（纯 python 摘要）  80 ms / 2.7 KB      → 只够做概览
  tshark -T fields（精简字段）      1761 ms / 7.6 KB      → 105 B/包，适合列表分页
  tshark -T json（全树）             312 KB / 50 包         → 6 KB/包，前端不可用
  tshark http 过滤                   430 ms / 12 条         → 适合「HTTP 请求」视图
结论：列表走 -T fields 分页（-Y frame.number 过滤 + -c 限条），HTTP 视图走 -Y http，
      流重组按需走 -z follow,tcp,ascii，tshark 缺失时回落 pcap_summary.py。

用法：
  python pcap_view.py --path <pcap> --mode list --offset 0 --limit 200
  python pcap_view.py --path <pcap> --mode http
  python pcap_view.py --path <pcap> --mode streams
  python pcap_view.py --path <pcap> --mode follow --stream 0
输出：JSON 到 stdout
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')
except Exception:
    pass

TSHARK_CANDIDATES = [
    r'D:\Wireshark\tshark.exe',
    r'C:\Program Files\Wireshark\tshark.exe',
    r'C:\Program Files (x86)\Wireshark\tshark.exe',
]
CAPINFOS_CANDIDATES = [c.replace('tshark', 'capinfos') for c in TSHARK_CANDIDATES]

FIELDS = ['frame.number', 'frame.time_relative', 'ip.src', 'ip.dst', 'tcp.srcport', 'tcp.dstport',
          'udp.srcport', 'udp.dstport', '_ws.col.Protocol', 'frame.len', '_ws.col.Info']


def find_tool(cands):
    for c in cands:
        if os.path.exists(c):
            return c
    return None


def run(cmd, timeout=120):
    """tshark 在 Windows 控制台按本地代码页输出（含 "→" 会变乱码），
    先按 utf-8 解，失败/含替换符再按 gbk 解。"""
    p = subprocess.run(cmd, capture_output=True, timeout=timeout)
    out = p.stdout or b''
    err = p.stderr or b''
    def dec(b):
        for enc in ('utf-8', 'gbk', 'latin-1'):
            try:
                t = b.decode(enc)
                if '\ufffd' not in t:
                    return t
            except Exception:
                continue
        return b.decode('utf-8', errors='replace')
    return p.returncode, dec(out), dec(err)


def packet_count(pcap, capinfos):
    if capinfos:
        rc, out, _ = run([capinfos, '-c', '-M', pcap], timeout=90)
        if rc == 0:
            for line in out.splitlines():
                if line.lower().startswith('number of packets'):
                    try:
                        return int(line.split(':')[1].strip())
                    except Exception:
                        pass
    return None


def list_packets(pcap, tshark, offset, limit):
    flt = f'frame.number>{offset}' if offset else None
    cmd = [tshark, '-r', pcap, '-T', 'fields', '-E', 'separator=\t', '-E', 'occurrence=f', '-c', str(limit)]
    for f in FIELDS:
        cmd += ['-e', f]
    if flt:
        cmd += ['-Y', flt]
    rc, out, err = run(cmd)
    if rc != 0:
        return {'error': (err or 'tshark 失败').strip()[:300]}
    rows = []
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = line.split('\t')
        parts += [''] * (len(FIELDS) - len(parts))
        no, t, sip, dip, sp, dp, usp, udp, proto, ln, info = parts[:11]
        sport = sp or usp
        dport = dp or udp
        rows.append({
            'no': int(no) if no.isdigit() else no,
            't': round(float(t), 6) if t else None,
            'src': f'{sip}:{sport}' if sport else sip,
            'dst': f'{dip}:{dport}' if dport else dip,
            'proto': proto,
            'len': int(ln) if ln.isdigit() else ln,
            'info': info[:300],
        })
    return {'packets': rows, 'offset': offset, 'limit': limit, 'nextOffset': (offset + len(rows)) if len(rows) == limit else None}


def http_view(pcap, tshark):
    cmd = [tshark, '-r', pcap, '-Y', 'http', '-T', 'fields', '-E', 'separator=|', '-E', 'occurrence=f',
           '-e', 'frame.number', '-e', 'http.request.method', '-e', 'http.request.uri',
           '-e', 'http.response.code', '-e', 'http.host', '-e', 'http.content_length',
           '-e', 'http.user_agent', '-e', 'http.request.full_uri']
    rc, out, _err = run(cmd)
    items = []
    for line in out.splitlines():
        if not line.strip():
            continue
        p = line.split('|') + [''] * 8
        items.append({'no': p[0], 'method': p[1], 'uri': p[2], 'code': p[3], 'host': p[4],
                      'len': p[5], 'ua': p[6], 'full': p[7]})
    return {'http': items}


def streams(pcap, tshark):
    """TCP 流列表（按 stream 去重，双向合并：客户端→服务端 + 总包数）"""
    cmd = [tshark, '-r', pcap, '-T', 'fields', '-E', 'separator=|', '-E', 'occurrence=f',
           '-e', 'tcp.stream', '-e', 'ip.src', '-e', 'ip.dst', '-e', 'tcp.srcport', '-e', 'tcp.dstport']
    rc, out, _err = run(cmd)
    agg = {}
    for line in out.splitlines():
        if not line.strip():
            continue
        p = line.split('|') + [''] * 5
        sid = p[0]
        if not sid.isdigit():
            continue
        key = (int(sid), p[1], p[2], p[3], p[4])
        agg[key] = agg.get(key, 0) + 1
    merged = {}
    for (sid, sip, dip, sp, dp), cnt in agg.items():
        m = merged.setdefault(sid, {'stream': sid, 'a': None, 'b': None, 'packets': 0})
        m['packets'] += cnt
        if m['a'] is None:
            m['a'] = f'{sip}:{sp}'
            m['b'] = f'{dip}:{dp}'
    out_list = [merged[k] for k in sorted(merged)]
    for m in out_list:
        m['src'], m['dst'] = m.pop('a'), m.pop('b')
    return {'streams': out_list}


def follow(pcap, tshark, sid):
    """取单条 TCP 流的完整载荷（tshark -z follow,tcp,ascii）

    2026-11-25 修：旧实现按 '====' 分隔线截断，但该分隔线在正文之前，
    导致只剩下头一行（用户反馈"看不到载荷"）。现改为：去首行空行与首条分隔线、
    去尾部统计段，正文全保留。
    """
    cmd = [tshark, '-r', pcap, '-q', '-z', f'follow,tcp,ascii,{sid}']
    rc, out, err = run(cmd, timeout=180)
    txt = (out or '').replace('\r\n', '\n').replace('\r', '\n')
    lines = txt.split('\n')
    is_sep = lambda ln: bool(ln.strip()) and set(ln.strip()) == {'='}
    # 去掉开头空行/分隔线
    while lines and (not lines[0].strip() or is_sep(lines[0])):
        lines.pop(0)
    # 去掉尾部：从最后一个分隔线（统计段之前）截断
    for i in range(len(lines) - 1, -1, -1):
        if is_sep(lines[i]):
            lines = lines[:i]
            break
    body = '\n'.join(lines).strip('\n')
    return {
        'stream': sid,
        'text': body[:400000],
        'truncated': len(body) > 400000,
        'chars': len(body),
        'error': None if body else (err or '该流无 ASCII 载荷（可能为二进制/加密）')[:300],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--path', required=True)
    ap.add_argument('--mode', default='list', choices=['list', 'http', 'streams', 'follow'])
    ap.add_argument('--offset', type=int, default=0)
    ap.add_argument('--limit', type=int, default=200)
    ap.add_argument('--stream', type=int, default=0)
    args = ap.parse_args()

    tshark = find_tool(TSHARK_CANDIDATES)
    capinfos = find_tool(CAPINFOS_CANDIDATES)
    if not tshark:
        print(json.dumps({'error': 'tshark 未安装（需 Wireshark）', 'fallback': 'summary'}, ensure_ascii=False))
        return 0

    res = {'mode': args.mode, 'path': args.path}
    if args.mode == 'list':
        res['total'] = packet_count(args.path, capinfos)
        res.update(list_packets(args.path, tshark, args.offset, args.limit))
    elif args.mode == 'http':
        res.update(http_view(args.path, tshark))
    elif args.mode == 'streams':
        res.update(streams(args.path, tshark))
    else:
        res.update(follow(args.path, tshark, args.stream))
    print(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())
