#!/usr/bin/env python3
"""实测流量包整理（0 LLM，确定性脚本，2026-11-25）

替代 traffic 步里的模型手工整理：从上游复现证据里取 pcap，产出
  - attack.pcap（正本拷贝）
  - pcap-summary.md（包数/会话数/HTTP 明文性校验/关键请求行）
  - DPI-特征.md（供规则编写直接引用的特征骨架）
  - SHA256SUMS.txt / traffic-manifest.json

用法：
  python traffic_pack.py --src <复现步 artifacts 目录> --out <本步 artifacts 目录> [--role attack|benign]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys

# ---------- 极简 pcap 解析（不依赖 scapy） ----------
PCAP_MAGIC = {b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>',
              b'\x4d\x3c\xb2\xa1': '<', b'\xa1\xb2\x3c\x4d': '>'}


def l3_offset(data, linktype):
    """按 pcap 全局头 linktype 定位 IPv4 报文起点，返回 (ip_off, ip_proto_hint)。

    修正 2026-11-25：原实现硬按以太网 14 字节 offset，遇到 lo 回环抓包
    （linktype=276 LINKTYPE_LINUX_SLL2 / 113 SLL / 0 null）时 ethertype 取不到，
    表现为「包数正常但请求数=0、明文=NO」的假阴性。
    """
    try:
        if linktype == 1:                       # Ethernet
            eth_proto = struct.unpack('!H', data[12:14])[0]
            off = 14
            if eth_proto == 0x8100:             # VLAN 802.1Q
                eth_proto = struct.unpack('!H', data[16:18])[0]
                off = 18
            elif eth_proto == 0x88a8:           # QinQ
                eth_proto = struct.unpack('!H', data[20:22])[0]
                off = 22
            return (off, 0x0800) if eth_proto == 0x0800 else (None, eth_proto)
        if linktype == 276:                     # LINKTYPE_LINUX_SLL2：2 字节 protocol 打头
            proto = struct.unpack('!H', data[0:2])[0]
            return (20, proto) if proto == 0x0800 else (None, proto)
        if linktype == 113:                     # LINKTYPE_LINUX_SLL：protocol 在 14:16
            proto = struct.unpack('!H', data[14:16])[0]
            return (16, proto) if proto == 0x0800 else (None, proto)
        if linktype in (0, 108):                # DLT_NULL / LOOPBACK：4 字节 AF 值（主机序）
            return (4, 0x0800)
        if linktype in (101, 228, 229):         # RAW IP / IPV4 / IPV6
            return (0, 0x0800 if (data[0] >> 4) == 4 else 0x86dd)
    except Exception:
        return (None, None)
    return (None, None)


def read_pcap(path):
    """返回 [(ts, payload_bytes)]，payload = TCP 段负载（尽力而为）。"""
    out = []
    with open(path, 'rb') as f:
        head = f.read(24)
        if len(head) < 24 or head[:4] not in PCAP_MAGIC:
            return None
        endian = PCAP_MAGIC[head[:4]]
        linktype = struct.unpack(endian + 'I', head[20:24])[0]
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                break
            ts_sec, ts_usec, incl, _orig = struct.unpack(endian + 'IIII', rec)
            data = f.read(incl)
            if len(data) < incl:
                break
            # 按 linktype 定位 IPv4 起点后剥 IPv4/TCP
            payload = b''
            try:
                off, _proto = l3_offset(data, linktype)
                if off is not None:
                    ihl = (data[off] & 0x0f) * 4
                    proto = data[off + 9]
                    if proto == 6:
                        tcp_off = ((data[off + ihl + 12] >> 4) & 0x0f) * 4
                        payload = data[off + ihl + tcp_off:]
            except Exception:
                payload = b''
            out.append((ts_sec + ts_usec / 1e6, payload))
    return out


HTTP_RE = re.compile(rb'^(GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS) (\S+) HTTP/1\.[01]\r\n', re.M)


def summarize(pkts):
    total = len(pkts)
    psize = sum(len(p) for _, p in pkts)
    reqs = []
    for _, p in pkts:
        for m in HTTP_RE.finditer(p or b''):
            reqs.append(m.group(1).decode() + ' ' + m.group(2).decode(errors='replace'))
    # 去重保序
    seen, uniq = set(), []
    for r in reqs:
        if r not in seen:
            seen.add(r)
            uniq.append(r)
    methods = {}
    for r in uniq:
        methods[r.split(' ')[0]] = methods.get(r.split(' ')[0], 0) + 1
    return {
        'packets': total,
        'bytes': psize,
        'http_requests': len(reqs),
        'unique_requests': len(uniq),
        'plaintext_ok': len(reqs) > 0,
        'methods': methods,
        'request_lines': uniq[:40],
    }


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def find_pcaps(src: str):
    found = []
    for root, _dirs, files in os.walk(src):
        for fn in files:
            if fn.lower().endswith(('.pcap', '.pcapng')):
                found.append(os.path.join(root, fn))
    return found


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--src', required=True, help='复现步 artifacts 目录（含 04-evidence）')
    ap.add_argument('--out', required=True)
    ap.add_argument('--role', default='attack')
    ap.add_argument('--cve', default='')
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    pcaps = find_pcaps(args.src)
    if not pcaps:
        print('[fail] 上游没有 pcap，需先回靶机补抓（tcpdump）'); return 2
    # 优先取含 attack 的
    pcaps.sort(key=lambda p: (0 if 'attack' in os.path.basename(p).lower() else 1, -os.path.getsize(p)))
    chosen = pcaps[0]
    dst = os.path.join(args.out, 'attack.pcap')
    with open(chosen, 'rb') as f, open(dst, 'wb') as g:
        g.write(f.read())
    print('[copy]', chosen, '->', dst)

    pkts = read_pcap(dst)
    if pkts is None:
        print('[warn] 非常规 pcap 头，跳过摘要'); return 0
    s = summarize(pkts)

    md = [f'# pcap 摘要 — {os.path.basename(dst)}', '',
          '## 基本统计',
          f'- 帧数：{s["packets"]}',
          f'- 字节数：{s["bytes"]}',
          f'- HTTP 请求行：{s["http_requests"]}（去重 {s["unique_requests"]}）',
          f'- 明文 HTTP 命中：{"是" if s["plaintext_ok"] else "否（需确认是否 TLS）"}',
          f'- 方法分布：{s["methods"]}', '',
          '## 关键请求行（去重，时序）']
    md += ['- `' + r + '`' for r in s['request_lines']] or ['- （无）']
    open(os.path.join(args.out, 'pcap-summary.md'), 'w', encoding='utf-8', newline='').write('\n'.join(md) + '\n')

    feat = [f'# DPI 特征提取骨架（{args.cve or os.path.basename(dst)}）', '',
            '> 由 traffic_pack.py 自动生成，供规则编写直接引用；机制说明仍需人/模型补充。', '',
            '| 项 | 值 |', '|---|---|',
            f'| 协议 | HTTP/1.x 明文（{"已验证" if s["plaintext_ok"] else "待确认"}） |',
            f'| 方法 | {", ".join(s["methods"].keys()) or "—"} |',
            f'| 请求行样本 | `{(s["request_lines"][0] if s["request_lines"] else "—")}` |',
            f'| 会话/包数 | {s["unique_requests"]} 请求 / {s["packets"]} 包 |', '',
            '## 攻击链请求（逐条）']
    feat += ['1. `' + r + '`' for r in s['request_lines'][:20]] or ['1. （无）']
    open(os.path.join(args.out, 'DPI-特征.md'), 'w', encoding='utf-8', newline='').write('\n'.join(feat) + '\n')

    sums = os.path.join(args.out, 'SHA256SUMS.txt')
    with open(sums, 'w', encoding='utf-8', newline='') as f:
        for fn in ('attack.pcap', 'pcap-summary.md', 'DPI-特征.md'):
            p = os.path.join(args.out, fn)
            if os.path.exists(p):
                f.write(f'{sha256(p)}  {fn}\n')

    json.dump({'role': args.role, 'source': chosen, 'output': dst, 'stats': s},
              open(os.path.join(args.out, 'traffic-manifest.json'), 'w', encoding='utf-8'),
              ensure_ascii=False, indent=2)
    print('[done] 摘要/特征/校验/manifest 已生成 ->', args.out)
    print(f'  包数={s["packets"]} 请求={s["http_requests"]} 明文={"OK" if s["plaintext_ok"] else "NO"}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
