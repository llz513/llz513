# -*- coding: utf-8 -*-
"""pcap 摘要解析：包数/协议分布/TCP 流/关键帧，输出 JSON"""
import struct, sys, json, collections

def parse(path):
    data = open(path, 'rb').read()
    if len(data) < 24:
        return {'error': 'file too small', 'size': len(data)}
    magic = struct.unpack('<I', data[:4])[0]
    if magic not in (0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d):
        return {'error': 'not pcap (magic %s)' % hex(magic), 'size': len(data)}
    pos = 24
    packets = 0
    protos = collections.Counter()
    sessions = {}
    frames = []
    while pos + 16 <= len(data) and packets < 100000:
        ts, us, incl, orig = struct.unpack('<IIII', data[pos:pos+16])
        pos += 16
        pkt = data[pos:pos+incl]
        pos += incl
        packets += 1
        # 链路层探测（SLL2 20B / Ethernet 14B）
        ip_start = None
        if len(pkt) >= 20 and pkt[0:2] == b'\x08\x00' and pkt[2:4] == b'\x00\x00':
            ip_start = 20
        elif len(pkt) >= 16 and pkt[14:16] == b'\x08\x00':
            ip_start = 14
        else:
            for off in range(0, min(40, len(pkt)-20)):
                if pkt[off] == 0x45:
                    ip_start = off
                    break
        if ip_start is None:
            protos['non-ip'] += 1
            continue
        ip = pkt[ip_start:]
        if len(ip) < 20 or (ip[0] >> 4) != 4:
            protos['non-ipv4'] += 1
            continue
        ihl = (ip[0] & 0x0f) * 4
        proto = ip[9]
        pname = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}.get(proto, str(proto))
        protos[pname] += 1
        if proto == 6 and len(ip) >= ihl + 20:
            tcp = ip[ihl:]
            doff = (tcp[12] >> 4) * 4
            sp, dp = struct.unpack('>HH', tcp[0:4])
            payload = tcp[doff:] if len(tcp) > doff else b''
            key = tuple(sorted([(sp, dp)]))
            sess = sessions.setdefault(key, {'pkts': 0, 'bytes': 0, 'ports': (sp, dp)})
            sess['pkts'] += 1
            sess['bytes'] += len(payload)
            if payload and len(frames) < 20:
                txt = payload[:80].decode('utf-8', 'replace')
                frames.append({'ts': ts, 'dir': f'{sp}->{dp}', 'preview': txt})
    return {
        'packets': packets,
        'size': len(data),
        'protocols': dict(protos),
        'sessions': [{'ports': list(s['ports']), 'pkts': s['pkts'], 'bytes': s['bytes']} for s in sorted(sessions.values(), key=lambda x: -x['pkts'])][:8],
        'frames': frames,
    }

if __name__ == '__main__':
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass
    print(json.dumps(parse(sys.argv[1]), ensure_ascii=False))
