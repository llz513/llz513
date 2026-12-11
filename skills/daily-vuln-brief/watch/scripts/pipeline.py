#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""vuln-watch DSH 版流水线：collect / sync / status

collect: 拉预警群新消息 → 抽编号 → 去重 → 写 state/pending.json
sync   : 把 state/results.jsonl 未入库部分写多维表格 + P0 卡片通知
status : 打印当前水位/积压/基线规模
"""
import json, os, re, subprocess, sys, time, io
from datetime import datetime
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
PROJECT_ROOT = _Path(__file__).resolve().parents[4]


# 2026-12-02 无窗化：计划任务 pythonw 下 spawn 控制台程序会弹黑窗，统一禁止
_NO_WINDOW = {'creationflags': getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)} if os.name == 'nt' else {}

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.path.join(ROOT, 'state')
os.makedirs(STATE, exist_ok=True)
NODE_RUN = os.path.expandvars(r'%APPDATA%\npm\node_modules\@larksuite\cli\scripts\run.js')
CFG = json.load(io.open(os.path.join(ROOT, 'config.json'), encoding='utf-8'))

ID_RE = re.compile(r'(CVE-\d{4}-\d{4,}|CNVD-\d{4}-\d{3,}|CNNVD-\d{6}-\d{3,}|AVE-\d{4}-\d{3,})')


def ts_ms(v):
    """create_time 可能是 epoch ms/str 或 'YYYY-MM-DD HH:MM' 文本，统一转 epoch ms。"""
    if v is None:
        return 0
    s = str(v).strip()
    if s.isdigit():
        return int(s)
    for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M', '%Y-%m-%d'):
        try:
            return int(datetime.strptime(s, fmt).timestamp() * 1000)
        except ValueError:
            pass
    return 0


def sp(name):
    return os.path.join(STATE, name)


def load(name, default):
    p = sp(name)
    if os.path.exists(p):
        try:
            return json.load(io.open(p, encoding='utf-8'))
        except Exception:
            os.replace(p, p + '.corrupt.%d' % time.time())
    return default


def save(name, obj):
    p = sp(name)
    tmp = p + '.tmp'
    with io.open(tmp, 'w', encoding='utf-8') as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
        f.flush()
        os.fsync(f.fileno())
    if os.path.exists(p):
        try:
            import shutil
            shutil.copy2(p, p + '.bak')
        except Exception:
            pass
    os.replace(tmp, p)


def lark(*args):
    p = subprocess.run(['node', NODE_RUN] + list(args), capture_output=True, text=True,
                       encoding='utf-8', errors='replace', timeout=120, **_NO_WINDOW)
    try:
        return json.loads(p.stdout)
    except Exception:
        return {'ok': False, 'error': {'message': (p.stderr or p.stdout)[:400]}}


def msg_text(item):
    """从消息对象取纯文本。interactive 卡片的 content 直接是可读文本（<card>…markdown…</card>）。"""
    content = item.get('content') or (item.get('body') or {}).get('content') or ''
    mt = item.get('msg_type') or ''
    if mt == 'interactive':
        return re.sub(r'</?card[^>]*>', '', str(content)).strip()[:4000]
    try:
        c = json.loads(content) if isinstance(content, str) else content
    except Exception:
        c = {}
    if mt == 'text':
        return (c or {}).get('text', '')
    parts = []

    def walk(o):
        if isinstance(o, dict):
            if 'text' in o and isinstance(o['text'], str):
                parts.append(o['text'])
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(c)
    return '\n'.join(parts)[:4000]


def collect():
    seen = load('seen_ids.json', {})
    last = load('last_collect.json', {})
    d = lark('im', '+chat-messages-list', '--chat-id', CFG['chat_id'],
             '--page-size', '50', '--order', 'desc')
    items = (((d.get('data') or {}).get('messages')) or ((d.get('data') or {}).get('items')) or [])
    if not items:
        print('collect: 拉取失败或空', json.dumps(d.get('error') or {}, ensure_ascii=False)[:200])
        return
    first_run = not seen
    new_msgs = []
    for it in sorted(items, key=lambda x: ts_ms(x.get('create_time'))):
        mid = it.get('message_id')
        ctime = ts_ms(it.get('create_time'))
        if mid == last.get('message_id'):
            continue
        if last.get('create_time') and ctime <= int(last['create_time']):
            continue
        txt = msg_text(it)
        ids = sorted(set(ID_RE.findall(txt)))
        if not ids:
            continue
        new_ids = [i for i in ids if i not in seen]
        for i in ids:
            seen.setdefault(i, {'first_seen': ctime, 'status': 'historical'})
        if first_run:
            continue
        if not new_ids:
            continue
        new_msgs.append({'message_id': mid, 'create_time': ctime,
                         'text': txt[:3000], 'ids': ids, 'new_ids': new_ids})
    save('seen_ids.json', seen)
    if items:
        newest = max(items, key=lambda x: ts_ms(x.get('create_time')))
        save('last_collect.json', {'message_id': newest.get('message_id'),
                                   'create_time': ts_ms(newest.get('create_time'))})
    pending = {'msgs': new_msgs, 'collected_at': int(time.time() * 1000),
               'max_per_run': CFG.get('max_per_run', 3)}
    backlog = len(new_msgs)
    if backlog > CFG.get('burst_threshold', 10):
        pending['max_per_run'] = CFG.get('max_per_run_burst', 5)
    try:
        import autopilot as _ap
        _ap.collect_kev()
        pending = load('pending.json', pending)
    except Exception as _e:
        print('collect: KEV 增量跳过（%s）' % str(_e)[:80])
    save('pending.json', pending)
    print('collect: 基线 %d 编号 | 本轮新消息(含新编号) %d 条 | max_per_run=%d%s'
          % (len(seen), backlog, pending['max_per_run'],
             '（首次运行只建基线，不研判）' if first_run else ''))
    for m in new_msgs[:6]:
        print('  - %s %s' % (m['message_id'], ','.join(m['new_ids'])))


def assignees(result):
    out = []
    if result.get('vp_addable'):
        out += CFG['assignee_vp']
    if result.get('scan_addable'):
        out += CFG['assignee_scan']
    return [{'id': p['id']} for p in out]


def record_of(rec):
    r = rec['result']
    f = {
        '漏洞编号': r.get('cve_id') or '',
        '漏洞名称': r.get('vuln_name') or '',
        '厂商产品': r.get('vendor_product') or '',
        '漏洞类型': r.get('vuln_type') or '',
        '优先级': r.get('priority') or '',
        '严重程度': r.get('severity') or '',
        '虚拟补丁可加': bool(r.get('vp_addable')),
        '漏扫可加': bool(r.get('scan_addable')),
        '有POC': bool(r.get('has_poc')),
        '在野利用': bool(r.get('in_wild')),
        'EPSS': str(r.get('eps_score') or ''),
        '置信度': r.get('confidence') or '',
        '情报来源': ', '.join(r.get('intel_sources') or ['Predict预警群']),
        '研判结论': (r.get('report_md') or '')[:9000],
        '虚拟补丁理由': r.get('vp_reason') or '',
        '漏扫理由': r.get('scan_reason') or '',
        '优先级依据': r.get('priority_reason') or '',
    }
    try:
        f['消息时间'] = int(rec.get('create_time') or 0)
    except Exception:
        pass
    people = assignees(r)
    if people:
        f['规则处理人员'] = people
    return f


def p0_card(rec, record_id, auto_task=None):
    """P0 富卡片：版式对齐「P0 漏洞预警 · 需尽快处理」
    结构：红头 → CVE+名称 → 产品/优先级/可增补/情报 四宫格 → 虚拟补丁判断 → 漏洞判断 → 动作按钮
    """
    r = rec['result']
    link = 'https://applink.feishu.cn/client/chat/open?openChatId=' + CFG['chat_id']

    def sp(text):
        return {'tag': 'div', 'text': {'tag': 'lark_md', 'content': text}}

    def field(label, value, short=True):
        return {'is_short': short, 'text': {'tag': 'lark_md',
                                            'content': '**%s**\n%s' % (label, value)}}

    cve = r.get('cve_id', '')
    name = r.get('vuln_name', '')
    sev = r.get('severity', '')
    pri = r.get('priority', 'P0')
    vp = '✅' if r.get('vp_addable') else '❌'
    sc = '✅' if r.get('scan_addable') else '❌'
    epss = r.get('epss')
    epss_txt = ('%s' % epss) if epss not in (None, '') else '—'
    pct = r.get('epss_percentile')
    if pct not in (None, ''):
        epss_txt += '（percentile %s）' % pct
    intel = []
    if r.get('in_wild'):
        intel.append('在野利用')
    if r.get('has_poc'):
        intel.append('有 PoC')
    if r.get('kev'):
        intel.append('CISA KEV')
    intel_txt = ' · '.join(intel) if intel else '—'

    els = [
        sp('**%s　%s**' % (cve, name)),
        {'tag': 'div', 'fields': [
            field('产品', r.get('vendor_product') or '—'),
            field('优先级', '**%s**%s' % (pri, (' / ' + sev) if sev else '')),
        ]},
    ]
    if r.get('priority_reason'):
        els.append(sp(r.get('priority_reason')[:1200]))
    els.append({'tag': 'div', 'fields': [
        field('可增补', '虚拟补丁 %s　漏洞扫描 %s' % (vp, sc)),
        field('情报', 'EPSS %s\n%s' % (epss_txt, intel_txt)),
    ]})
    if r.get('vp_reason'):
        els.append(sp('**虚拟补丁判断**\n%s' % r['vp_reason'][:1500]))
    if r.get('scan_reason'):
        els.append(sp('**漏洞判断**\n%s' % r['scan_reason'][:1500]))
    if auto_task:
        st, tid = auto_task
        tip = {'created': '✅ **已自动起应急任务**（DPI + 漏洞扫描双路并行）：%s',
               'exists': 'ℹ️ 应急任务已存在（不重复建）：%s',
               'error': '⚠️ 自动建任务失败（需手动起）：%s'}.get(st, '%s')
        els.append(sp(tip % tid))
    els.append({'tag': 'action', 'actions': [
        {'tag': 'button', 'text': {'tag': 'plain_text', 'content': '👉 回预警群查看原文'},
         'type': 'primary', 'url': link}]})

    return {
        'config': {'wide_screen_mode': True},
        'header': {'template': 'red',
                   'title': {'tag': 'plain_text', 'content': '🚨 P0 漏洞预警 · 需尽快处理'}},
        'elements': els,
    }


# ---- P0 自动起应急任务（2026-11-24 用户裁定：P0 直接走应急，dpi+扫描同时增补）----
JOBS_ROOT = str(PROJECT_ROOT / '任务' / '应急漏洞响应开发')


def task_exists(cve):
    try:
        for d in os.listdir(JOBS_ROOT):
            if d.startswith(cve):
                return d
    except Exception:
        pass
    return None


def start_emergency(cve, verdict=None):
    if not cve:
        return ('skip', '无编号')
    hit = task_exists(cve)
    if hit:
        return ('exists', hit)
    try:
        import urllib.parse, urllib.request
        qs_args = {'module': 'emergency', 'chain': 'A', 'id': cve, 'autoDecide': '1'}
        if verdict and os.path.exists(str(verdict)):
            qs_args['preArtifacts'] = json.dumps(
                [{'name': '上游研判verdict', 'path': str(verdict), 'type': 'json'}], ensure_ascii=False)
        qs = urllib.parse.urlencode(qs_args)
        with urllib.request.urlopen('http://127.0.0.1:18080/start2?' + qs, timeout=10) as resp:
            d = json.loads(resp.read().decode('utf-8', 'replace'))
        return ('created', d.get('id') or '?')
    except Exception as e:
        return ('error', str(e)[:120])


def sync():
    """不落表版：把已研判结果里 P0 且可增补的，直接私聊提醒王蓉；其余只更新游标。"""
    offset = load('sync_offset.json', {'offset': 0})
    notified = set(load('p0_notified.json', []))
    rf = sp('results.jsonl')
    if not os.path.exists(rf):
        print('sync: results.jsonl 不存在，跳过')
        return
    lines = io.open(rf, encoding='utf-8').read().splitlines()
    start = offset['offset']
    todo = [l for l in lines[start:] if l.strip()]
    if not todo:
        print('sync: 无新研判结果（offset=%d/%d）' % (start, len(lines)))
        return
    alerted = 0
    for l in todo:
        try:
            rec = json.loads(l)
        except Exception:
            offset['offset'] += 1
            continue
        r = rec.get('result') or {}
        if r.get('priority') == 'P0' and (r.get('vp_addable') or r.get('scan_addable')) \
           and rec['message_id'] not in notified:
            # P0 → 先自动起应急任务（dpi+vulscan 双路，autoDecide 免人工闸门），卡片里回报结果
            cve = r.get('cve_id') or ((rec.get('ids') or [None])[0])
            at = start_emergency(cve, r.get('_verdict_path'))
            print('  P0 → 应急任务 %s: %s' % (at[0], at[1]))
            card = p0_card(rec, None, auto_task=at)
            cf = sp('_p0_card.json')
            with io.open(cf, 'w', encoding='utf-8') as f:
                json.dump(card, f, ensure_ascii=False)
            uid = CFG['notify_user']['id']
            # 2026-12-02 用户定：默认机器人身份；push_identity=user 时才用本人
            ident = str(CFG.get('push_identity') or 'bot').lower()
            first, second = ('bot', 'user') if ident != 'user' else ('user', 'bot')
            rr = lark('im', '+messages-send', '--as', first, '--user-id', uid,
                      '--msg-type', 'interactive', '--content', '@' + cf)
            if not rr.get('ok'):
                rr = lark('im', '+messages-send', '--as', second, '--user-id', uid,
                          '--msg-type', 'interactive', '--content', '@' + cf)
            if rr.get('ok'):
                alerted += 1
            notified.add(rec['message_id'])
            print('  P0 提醒 → 王蓉 %s' % ('✓' if rr.get('ok') else '✗'))
        offset['offset'] += 1
    save('sync_offset.json', offset)
    save('p0_notified.json', sorted(notified))
    print('sync: 处理 %d 条，P0 提醒 %d 条（不落表）' % (len(todo), alerted))



def nocve():
    """跑无 CVE 采集（GHSA/OSV + 国内 RSS），打印 top，并把摘要追加到 nocve_log.jsonl。"""
    import subprocess
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'collect_nocve.py')
    r = subprocess.run([sys.executable, script, '--hours', '24', '--cn'],
                       capture_output=True, text=True, encoding='utf-8', errors='replace', **_NO_WINDOW)
    print(r.stdout or '')
    if r.returncode != 0:
        print('nocve: 采集失败', (r.stderr or '')[:300])
        return
    pend = load('pending_nocve.json', {})
    items = pend.get('items') or []
    top = [i for i in items if (i.get('score') or 0) >= 60]
    print('nocve: 合并 %d 条，其中 >=60 分 %d 条' % (len(items), len(top)))
    for it in top[:10]:
        print('  %3d %s %s/%s | %s' % (it.get('score', 0), it.get('id'),
              it.get('ecosystem') or it.get('source'), it.get('package') or '-',
              str(it.get('summary'))[:70]))
    log = sp('nocve_log.jsonl')
    with io.open(log, 'a', encoding='utf-8', newline='') as f:
        f.write(json.dumps({'ts': datetime.now().isoformat(timespec='seconds'),
                            'count': len(items), 'top': len(top),
                            'ids': [i.get('id') for i in top[:10]]}, ensure_ascii=False) + '\n')


def tip_key():
    """TIP API Key：环境变量优先，launcher/ti-key.txt 兜底（DSH 进程树可能没继承用户级 env）。"""
    k = os.environ.get('ASIAINFO_TI_API_KEY')
    if k:
        return k
    p = str(PROJECT_ROOT / 'launcher' / 'ti-key.txt')
    try:
        return io.open(p, encoding='utf-8').read().strip()
    except Exception:
        return ''


def status():
    seen = load('seen_ids.json', {})
    last = load('last_collect.json', {})
    offset = load('sync_offset.json', {'offset': 0})
    rf = sp('results.jsonl')
    total = len(io.open(rf, encoding='utf-8').read().splitlines()) if os.path.exists(rf) else 0
    print('基线编号: %d（analyzed %d）' % (len(seen),
          sum(1 for v in seen.values() if v.get('status') == 'analyzed')))
    print('采集水位: %s' % last)
    print('研判结果: %d 行，已入库游标: %d，待入库: %d' % (total, offset['offset'], total - offset['offset']))
    pend = load('pending.json', {})
    print('待研判: %d 条' % len(pend.get('msgs') or []))


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'status'
    {'collect': collect, 'sync': sync, 'status': status, 'nocve': nocve}.get(cmd, status)()
