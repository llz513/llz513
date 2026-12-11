# -*- coding: utf-8 -*-
import sys, os, time
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / 'rule_create'))
import rules_create as rc

CVE = 'CVE-2026-126714'
IDENTIFIER = 4000851  # 4000850 already used by CVE-2026-123007 in DSM

rule_file = str(ROOT / 'rule_create' / '分析文档' / 'CVE-2026-126714.rulexml')
with open(rule_file, 'r', encoding='utf-8') as f:
    rule_content = f.read().strip()

vul_info = {
    'name': 'PHP Session File Partial Write Remote Code Execution Vulnerability (CVE-2026-126714)',
    'zh_name': 'PHP 会话文件部分写入远程代码执行漏洞',
    'description': 'The PHP file-based session save handler (default) writes updated session data into the existing session file without first clearing it. An interrupted write can leave the beginning of the new session followed by the end of the old one, so bytes of an ordinary string can later be unserialized as objects. An attacker who can influence session data (for example through session upload progress) and interrupt a write may inject objects, leading to remote code execution when the application contains a suitable gadget chain.',
    'zh_description': 'PHP 默认文件会话处理器在更新会话文件时未先清空旧内容，写入被中断会使新旧数据拼接，旧会话字符串被当作对象反序列化，攻击者配合应用反序列化 gadget 链可实现远程代码执行。',
    'severity': '1',
    'cvss_score': '9.20',
    'cve_cache_clob': CVE,
}

import xml.etree.ElementTree as ET
payload = rc.create_payload_filter_element(
    vul_info, CVE, rule_content, 1, IDENTIFIER,
    poc_link='https://github.com/php/php-src/security/advisories/GHSA-fm2m-fjf5-v3cp',
    date_val='2026-11-26', req_val='应急漏洞增补'
)
# clean Chinese name (no suffix, no wr_ prefix)
zn = payload.find('ZhName')
if zn is not None:
    zn.text = 'PHP 会话文件部分写入远程代码执行漏洞'
cs = payload.find('CvssScore')
if cs is not None:
    cs.text = '9.20'

root = ET.Element('Export')
root.set('type', 'PayloadFilter2')
root.set('date', time.strftime('%Y-%m-%d %H:%M'))
root.set('version', '20.0.1875')
root.set('productType', 'DSM')
pfs = ET.SubElement(root, 'PayloadFilter2s')
pfs.append(payload)
rc._append_connection_types(root)

out_xml = str(ROOT / 'rule_create' / '每周发版规则文件' / 'CVE-2026-126714.xml')
rc._write_pretty_xml(root, out_xml)
print('XML written:', out_xml)

# ---- build attack pcap ----
payload_text = (
    'POST /upload.php HTTP/1.1\r\n'
    'Host: 10.22.16.77:8088\r\n'
    'User-Agent: Mozilla/5.0\r\n'
    'Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryPHP1\r\n'
    '\r\n'
    '------WebKitFormBoundaryPHP1\r\n'
    'Content-Disposition: form-data; name="PHP_SESSION_UPLOAD_PROGRESS"\r\n'
    '\r\n'
    'O:7:"Payload":0:{}\r\n'
    '------WebKitFormBoundaryPHP1\r\n'
    'Content-Disposition: form-data; name="file"; filename="test.txt"\r\n'
    'Content-Type: application/octet-stream\r\n'
    '\r\n'
    'x\r\n'
    '------WebKitFormBoundaryPHP1--\r\n'
)

rc.create_pcap(CVE, payload_text, output_dir=str(ROOT / 'rule_create' / 'pcap文件'))
print('PCAP done')
