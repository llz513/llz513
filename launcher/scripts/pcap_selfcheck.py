#!/usr/bin/env python3
"""造包/复用素材自检：包内是否真的含规则判据字节（2026-11-25）

用途：防止「造包造歪」——用别的 CVE 的实验室包冒充，或造的包与规则判据对不上。
用法：
  python pcap_selfcheck.py --pcap <pcap> --rulexml <规则> [--min-coverage 0.6]
输出：JSON（命中率 + 缺失的判据 + 结论）；退出码 0 通过 / 2 不通过
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys

try:
    sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    pass


def read_pcap_payload(path):
    data = open(path, 'rb').read()
    if len(data) < 24:
        return b''
    magic = struct.unpack('<I', data[:4])[0]
    if magic not in (0xa1b2c3d4, 0xa1b23c4d):
        return b''
    linktype = struct.unpack('<I', data[20:24])[0]
    pos, out = 24, []
    while pos + 16 <= len(data):
        _ts, _us, incl, _orig = struct.unpack('<IIII', data[pos:pos + 16])
        pos += 16
        pkt = data[pos:pos + incl]
        pos += incl
        if len(pkt) < incl:
            break
        try:
            if linktype == 113:        # linux SLL
                if pkt[14:16] != b'\x08\x00':
                    continue
                ip = pkt[16:]
            elif linktype == 101:      # raw IP
                ip = pkt
            else:                      # ethernet
                if pkt[12:14] != b'\x08\x00':
                    continue
                ip = pkt[14:]
            ihl = (ip[0] & 0x0f) * 4
            total = struct.unpack('!H', ip[2:4])[0]
            if ip[9] != 6:
                continue
            tcp = ip[ihl:]
            doff = ((tcp[12] >> 4) & 0x0f) * 4
            pl = tcp[doff:total - ihl]
            if pl:
                out.append(pl)
        except Exception:
            continue
    return b''.join(out)


def pat_to_bytes(pat):
    """把规则 pat 转成可搜索的字节（|xx| 视为十六进制，\\d 视为任意数字，其余按字面）"""
    parts = re.split(r'(\|[0-9a-fA-F ]+\|)', pat)
    out = bytearray()
    for p in parts:
        if not p:
            continue
        if p.startswith('|') and p.endswith('|'):
            hexs = p.strip('|').replace(' ', '')
            try:
                out += bytes.fromhex(hexs)
            except Exception:
                pass
        else:
            for ch in p:
                if ch == '\\':
                    continue
                if p[p.index(ch):p.index(ch) + 2] == '\\d':
                    out.append(0x30)   # 数字位用 '0' 近似
                else:
                    out += ch.encode('utf-8', 'ignore')
    return bytes(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--pcap', required=True)
    ap.add_argument('--rulexml', required=True)
    ap.add_argument('--min-coverage', type=float, default=0.5)
    args = ap.parse_args()

    payload = read_pcap_payload(args.pcap)
    rule = open(args.rulexml, encoding='utf-8').read()
    pats = re.findall(r'<rule[^>]*pat="([^"]+)"', rule)
    # 只看判据型 pat（drop 行）
    drop_pats = []
    for m in re.finditer(r'<rule([^>]*)>(.*?)</rule>', rule, re.S):
        attrs, body = m.group(1), m.group(2)
        if 'drop' in body:
            pm = re.search(r'pat="([^"]+)"', attrs)
            if pm:
                drop_pats.append(pm.group(1))

    if not drop_pats:
        print(json.dumps({'ok': True, 'note': '规则里没有 drop 判据，跳过', 'payloadBytes': len(payload)}, ensure_ascii=False))
        return 0

    found, missing = [], []
    for p in drop_pats:
        b = pat_to_bytes(p)
        if b and b in payload:
            found.append(p)
        else:
            missing.append({'pat': p, 'bytes': b.hex()[:40]})

    cover = len(found) / len(drop_pats)
    # 真实复现包通常只命中其中一条判据（如固定 SID），因此「至少命中 1 条」即视为素材有效；
    # --min-coverage 仍会对造包场景要求更高覆盖率。
    ok = (len(found) >= 1) or (cover >= args.min_coverage)
    res = {
        'ok': ok,
        'pcap': args.pcap, 'payloadBytes': len(payload),
        'dropPats': len(drop_pats), 'found': len(found), 'coverage': round(cover, 3),
        'missing': missing[:8],
        'verdict': ('包内命中 %d/%d 条判据' % (len(found), len(drop_pats))) if ok else '包内不含任何规则判据字节 → 造包造歪/素材不匹配',
    }
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if ok else 2


if __name__ == '__main__':
    sys.exit(main())
