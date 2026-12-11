#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DPI 规则生成 + 攻击流量 PCAP 生成（合并版）

功能：
1. 从 Excel 文件读取漏洞编号、规则内容、POC 链接、POC 报文及附加字段(date、requirements)
2. 获取漏洞详细信息：
   - AVE 等内部编号优先走公司 MCP 服务器
   - 其余编号优先 CNNVD API，其次公司 TIP 漏洞库 API，MCP 兜底
3. 严格执行中英文分离：Name/Desc 纯英文，ZhName/ZhDesc 纯中文
   （翻译优先级：DeepSeek -> Kimi -> 原始文本兜底，等待时间 15s）
4. 生成符合要求的 XML 规则文件
5. 处理 Base64 编码和换行符转换
6. POC 及附加字段等贯通到生成的 DPI 规则文件注释头
7. 若 Excel 含 POC 报文列（HTTP 请求原文），自动调用 scapy 生成 {编号}.attack.pcap
   （scapy 为可选依赖，未安装时仅跳过 PCAP 生成，不影响 XML 规则生成）
   ※ POC 报文会自动校正 Content-Length 与 body 实际长度一致，
     保证 Wireshark 能将请求按 HTTP 解析而非仅显示 TCP 流
8. 所有产物统一输出到目录：规则 XML -> "规则文件/"，攻击 PCAP -> "pcap文件/"
9. 规则编号(start_number)持久化到脚本同级 rule_number.ini：
   每次输出完毕后交互询问是否更新下次起始编号，y 更新 / n 不更新
10. POC 类列"表头初判 + 内容自动归类"：表头只写 POC 分不清链接/报文时，
    按单元格内容识别（http(s):// 开头=链接；GET/POST 等开头且带 HTTP/=报文），
    并在启动时打印列映射，避免加列后字段错位（如 MSCache 链接丢失）

Excel 列约定（表头模糊匹配，列顺序不限）：
   漏洞编号 | 规则内容 | POC链接 | POC | date | requirements
   - POC链接：存 URL，写入 DPI 规则注释头 poc 字段
   - POC：存 HTTP 报文原文（单元格内 Alt+Enter 换行），用于生成攻击 PCAP
   - 链接/报文即使填错列，脚本也会按内容自动纠正归类

使用方法：
python rules_create.py [excel_file]
"""

import openpyxl
from openpyxl.utils import get_column_letter
import base64
import xml.etree.ElementTree as ET
from xml.dom import minidom
import sys
import os
import uuid
import time
import random
import string
import hashlib
import subprocess
import requests
import re
import json
from datetime import datetime

# scapy 为可选依赖：未安装时仅跳过 PCAP 生成，不影响 XML 规则生成
try:
    from scapy.all import Ether, IP, TCP, Raw, wrpcap
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[提示] 未安装 scapy，PCAP 生成功能已禁用（pip install scapy 后启用）")

# ==================== 全局配置区 ====================
# 翻译配置 (自动进行纯中文、纯英文化处理)
# 调用优先级：DeepSeek 优先，失败后自动降级到 Kimi，最终使用原始文本兜底
DEEPSEEK_API_KEY = os.environ.get("DEEPSEEK_API_KEY", "")   # 从环境变量读取，切勿写死
DEEPSEEK_BASE_URL = "https://api.deepseek.com"
DEEPSEEK_MODEL = "deepseek-chat"

KIMI_API_KEY = os.environ.get("KIMI_API_KEY", "")           # 从环境变量读取，切勿写死
KIMI_BASE_URL = "https://api.kimi.com/coding/"
KIMI_MODEL = "kimi-for-coding"

# 翻译请求等待时间配置（秒），防止网络不通时无限卡住
TRANSLATE_TIMEOUT = 15      # 单次请求超时/等待时间
TRANSLATE_MAX_RETRIES = 1   # SDK 内部最大重试次数

# 如公司内网需要代理才能访问外网，在此填写代理地址，例如:
# KIMI_PROXY = "http://proxy.company.com:8080"
# 不需要代理则留空
KIMI_PROXY = ""

# 公司 TIP 漏洞库配置 (注: tip_session 可能会过期，请定期在此处更新)
TIP_SESSION_COOKIE = os.environ.get("TIP_SESSION_COOKIE", "")   # 从环境变量读取，切勿写死

# TIP 开放平台 REST 接口 token（可选）。
# Web 接口(tip_session) 失效时可申请开放平台 token 填在此处作为备用通道，
# 接口: https://api.tip.asiainfo-sec.com/ti_platform/api/v1/vuln/query
TIP_API_TOKEN = os.environ.get("TIP_API_KEY", "")            # 从环境变量读取，切勿写死

# 公司 MCP 服务器配置（用于查询 AVE 等 CNNVD 未收录的内部编号漏洞）
# 协议: MCP Streamable HTTP（JSON-RPC 2.0），脚本自动完成 initialize 握手与工具匹配
# 鉴权: X-API-KEY 请求头；SSL: 内网自签名证书时自动跳过证书校验重试
MCP_SERVER_URL = "https://llmsec.asiainfo-sec.com:8443/vulnquery/mcp"
MCP_API_KEY = os.environ.get("MCP_API_KEY", "")   # X-API-KEY 鉴权头（环境变量）
MCP_TOOL_NAME = ""        # 漏洞查询工具名；留空则自动从 tools/list 匹配名称含 vuln/漏洞 的工具
MCP_TOOL_ARG_KEY = "id"   # 工具入参字段名（常见为 id/keyword/vuln_id，按工具实际定义修改）
MCP_TIMEOUT = 60          # 与服务器端超时配置保持一致（秒）

# CNNVD 新版接口配置
# 1) 2026-11-11 实测结论：searchVul / searchVulById 不校验 token，
#    过期 token 甚至空 token 均可正常返回数据；真正的网关校验是 X-Sign 动态签名
#    （游客通道 /tourist/sign，每次请求现场生成，见 _get_cnnvd_sign）。
#    因此 CNNVD_TOKEN 无需再定期更新，留空即可；保留配置位仅为兼容旧文档。
# 2) X-Sign 机制（已抓包确认）：
#    本地生成 X-Nonce + X-Timestamp -> 拼接 signStr = 方法+接口路径+时间戳+Nonce
#    -> POST 到 /cnnvdweb/tourist/sign 获取签名 -> 业务请求携带同一组签名头。
CNNVD_TOKEN = ""
CNNVD_PV_CODE = "633cb35becd2b6dbb42053ad06fc58c8"
CNNVD_APPID = "6i8417579268034679HXvp0Kb6r1C2A9"
CNNVD_SIGN_URL = "https://www.cnnvd.org.cn/cnnvdweb/tourist/sign"

# 调试开关：为 True 时将 CNNVD 接口的原始返回保存到脚本同级 cnnvd_debug/ 目录，
# 用于排查接口实际字段结构（确认后可改为 False）
CNNVD_DEBUG_DUMP = True

# ==================== 输出目录配置 ====================
RULES_OUTPUT_DIR = "规则文件"   # 所有规则 XML 文件（单条/总表/拆分结果）输出目录
PCAP_OUTPUT_DIR  = "pcap文件"   # 攻击流量 .attack.pcap 输出目录

# ==================== 规则编号配置 ====================
# start_number 持久化文件（位于脚本同级目录）：
# 记录下次拆分时使用的起始编号，避免手工记忆；
# 每次运行输出完毕后交互确认是否更新。删除该文件则重置为 DEFAULT_START_NUMBER。
RULE_NUMBER_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rule_number.ini")
DEFAULT_START_NUMBER = 214

# ==================== PCAP 生成配置 ====================
# 网络五元组（按需修改）
PCAP_SRC_MAC = "C0:35:32:62:9F:87"
PCAP_DST_MAC = "3c:c7:86:38:3f:63"
PCAP_SRC_IP  = "10.28.194.124"
PCAP_DST_IP  = "10.22.16.77"
PCAP_SPORT   = 45678
# 目标端口默认 80：Wireshark 默认 HTTP 端口表不含 8088，pcap 会被显示为裸 TCP 流
# 导致"追踪 HTTP 流"不可用；DPI 侧连接类型为"Web Server All Port"，端口不影响检出
PCAP_DPORT   = 80
# ====================================================


def _request_translate_completion(provider, api_key, base_url, model, prompt, timeout, max_retries, proxy):
    """
    通过 OpenAI 兼容接口调用指定的翻译服务（DeepSeek / Kimi 通用）。
    返回模型输出的文本内容；失败抛出异常，由上层决定降级策略。
    """
    from openai import OpenAI

    client_kwargs = {
        "api_key": api_key,
        "base_url": base_url,
        "timeout": timeout,
        "max_retries": max_retries,
    }

    # 配置了代理时，通过 httpx 客户端注入代理设置
    if proxy:
        import httpx
        client_kwargs["http_client"] = httpx.Client(
            proxy=proxy,
            timeout=timeout,
        )

    client = OpenAI(**client_kwargs)

    print(f"   [翻译] 正在调用 {provider} 进行中英文分离（等待时间 {timeout}s）...")

    response = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": "你是一个只输出 JSON 格式的安全助手。"},
            {"role": "user", "content": prompt}
        ],
        temperature=0.1,
        response_format={"type": "json_object"},
        timeout=timeout,
    )
    result_text = response.choices[0].message.content.strip()
    print(f"   [翻译] {provider} 调用完成")
    return result_text


def standardize_bilingual_info(raw_name, raw_desc):
    """
    将输入的混合文本标准化为严格的纯英文和纯中文。
    返回字典包含: en_name, en_desc, zh_name, zh_desc

    翻译服务调用优先级：DeepSeek -> Kimi -> 原始文本兜底，
    单次请求等待时间 15s，超时/失败后自动切换下一服务，保证脚本继续执行。
    """
    fallback = {
        "en_name": raw_name,
        "en_desc": raw_desc,
        "zh_name": raw_name,
        "zh_desc": raw_desc
    }

    timeout = globals().get('TRANSLATE_TIMEOUT', 15)
    max_retries = globals().get('TRANSLATE_MAX_RETRIES', 1)
    proxy = globals().get('KIMI_PROXY', '')

    # 组装翻译服务调用链：DeepSeek 优先，Kimi 兜底
    providers = []
    if globals().get('DEEPSEEK_API_KEY'):
        providers.append((
            "DeepSeek",
            globals()['DEEPSEEK_API_KEY'],
            globals().get('DEEPSEEK_BASE_URL', 'https://api.deepseek.com'),
            globals().get('DEEPSEEK_MODEL', 'deepseek-chat'),
        ))
    if globals().get('KIMI_API_KEY'):
        providers.append((
            "Kimi",
            globals()['KIMI_API_KEY'],
            globals().get('KIMI_BASE_URL', 'https://api.kimi.com/coding/'),
            globals().get('KIMI_MODEL', 'kimi-for-coding'),
        ))

    if not providers:
        # 如果未配置任何翻译服务 API Key，直接返回原内容作为占位
        return fallback

    prompt = f"""作为一个专业的网络安全漏洞翻译助手，请将以下漏洞的名称和描述分别标准化为纯英文和纯中文。
如果原始文本中包含 CVE/CNVD 等漏洞编号，请在返回的名称中将其去除，仅保留纯粹的漏洞名称。

原始名称：{raw_name}
原始描述：{raw_desc}

请严格按以下 JSON 格式输出（不要任何前缀/后缀说明）：
{{
    "en_name": "纯英文漏洞名称",
    "en_desc": "纯英文漏洞描述",
    "zh_name": "纯中文漏洞名称",
    "zh_desc": "纯中文漏洞描述"
}}"""

    for index, (provider, api_key, base_url, model) in enumerate(providers):
        try:
            result_text = _request_translate_completion(
                provider, api_key, base_url, model, prompt, timeout, max_retries, proxy
            )

            # 兼容处理可能的 markdown json 标记
            if result_text.startswith("```json"):
                result_text = result_text[7:]
            if result_text.startswith("```"):
                result_text = result_text[3:]
            if result_text.endswith("```"):
                result_text = result_text[:-3]

            data = json.loads(result_text.strip())
            return {
                "en_name": data.get("en_name", raw_name),
                "en_desc": data.get("en_desc", raw_desc),
                "zh_name": data.get("zh_name", raw_name),
                "zh_desc": data.get("zh_desc", raw_desc)
            }
        except Exception as e:
            print(f"   [翻译] {provider} 调用失败（{type(e).__name__}: {e}）")
            if index < len(providers) - 1:
                print(f"   [翻译] 自动降级，切换至 {providers[index + 1][0]} 重试...")

    print("   [翻译] 所有翻译服务均调用失败，使用原始文本兜底")
    return fallback


def convert_hazard_level_to_severity(hazard_level):
    """将 CNNVD 危险等级转换为 XML 中的 Severity 值"""
    level_map = {
        1: 4,  # 超危 -> 4
        2: 3,  # 高危 -> 3
        3: 2,  # 中危 -> 2
        4: 1,  # 低危 -> 1
    }
    return level_map.get(hazard_level, 3)


# ==================== POC 内容识别 ====================

def _looks_like_url(text):
    """判断单元格文本是否是链接（http(s):// 开头的单行文本）"""
    return bool(re.match(r'^https?://\S+$', str(text).strip(), re.IGNORECASE))


def _looks_like_http_request(text):
    """判断单元格文本是否是 HTTP 请求报文原文（以 方法 + 路径 + HTTP/版本 开头）"""
    t = str(text).lstrip()
    return bool(re.match(
        r'^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT)\s+\S+\s+HTTP/\d',
        t, re.IGNORECASE))


def read_excel_file(excel_path):
    """
    使用 openpyxl 读取 Excel 文件，返回包含漏洞详细属性的列表。

    POC 类列采用"表头初判 + 内容自动归类"双保险：
    - 表头明确含 链接/地址/link/url -> POC 链接列；含 payload/报文/请求 -> POC 报文列
    - 表头只写 POC/EXP 等无法区分的列，先登记为"待归类列"，
      逐行按单元格内容判断：http(s):// 开头=链接，GET/POST...HTTP/ 开头=报文
    - 链接列里误填报文、报文列里误填链接时，自动互换纠正
    解决新增 POC 列后字段错位（MSCache 链接丢失）的问题。
    """
    vulnerabilities = []
    try:
        workbook = openpyxl.load_workbook(excel_path, data_only=True)
        worksheet = workbook.active

        headers = [cell.value for cell in worksheet[1]]
        if len(headers) < 2:
            print("错误：Excel 文件至少需要两列（漏洞编号和规则内容）")
            return vulnerabilities

        vul_id_col = None
        rule_content_col = None
        poc_link_col = None      # POC 链接列（URL，写入注释头 poc 字段）
        poc_payload_col = None   # POC 报文列（HTTP 请求原文，用于生成 PCAP）
        poc_extra_cols = []      # 表头只写 POC/EXP 等、无法区分的列：逐行按内容归类
        date_col = None
        req_col = None

        for i, header in enumerate(headers):
            if not header:
                continue
            h = str(header).strip().lower()
            if '漏洞编号' in h or 'cve' in h or 'cnvd' in h:
                vul_id_col = i + 1
            elif '规则内容' in h or 'rule' in h:
                rule_content_col = i + 1
            elif 'date' in h or '日期' in h:
                date_col = i + 1
            elif 'requirements' in h or '需求' in h:
                req_col = i + 1
            elif 'poc' in h and ('链接' in h or '地址' in h or 'link' in h or 'url' in h):
                poc_link_col = i + 1
            elif 'payload' in h or '报文' in h or ('poc' in h and '请求' in h):
                poc_payload_col = i + 1
            elif 'poc' in h or 'exp' in h:
                poc_extra_cols.append(i + 1)

        if vul_id_col is None or rule_content_col is None:
            print("错误：未找到漏洞编号或规则内容列")
            return vulnerabilities

        # 打印列映射，便于核对新增列后字段是否对应正确
        def _col_desc(idx):
            return f"{get_column_letter(idx)}列[{headers[idx - 1]}]" if idx else "未找到"

        extra_desc = [f"{get_column_letter(c)}列[{headers[c - 1]}]" for c in poc_extra_cols]
        print(f"[Excel] 列映射: 漏洞编号={_col_desc(vul_id_col)}, 规则内容={_col_desc(rule_content_col)}, "
              f"POC链接={_col_desc(poc_link_col)}, POC报文={_col_desc(poc_payload_col)}, "
              f"date={_col_desc(date_col)}, requirements={_col_desc(req_col)}"
              + (f", 按内容归类的POC列={extra_desc}" if extra_desc else ""))

        link_rows = 0
        payload_rows = 0

        for row in worksheet.iter_rows(min_row=2):
            def _cell(col_idx):
                """安全取单元格值（列索引超出本行长度时返回 None）"""
                if col_idx and col_idx - 1 < len(row):
                    return row[col_idx - 1].value
                return None

            vul_id = _cell(vul_id_col)
            rule_content = _cell(rule_content_col)
            poc_link = _cell(poc_link_col)
            poc_payload = _cell(poc_payload_col)
            date_val = _cell(date_col)
            req_val = _cell(req_col)

            # 日期对象格式化处理
            if isinstance(date_val, datetime):
                date_val = date_val.strftime("%Y-%m-%d")

            if vul_id is None:
                continue

            vul_id = str(vul_id).strip()
            rule_content = str(rule_content) if rule_content else ""
            poc_link = str(poc_link).strip() if poc_link else ""
            # 注意：报文原文不做 strip，保留原始内容，由 fix_http_payload 统一规范化
            poc_payload = str(poc_payload) if poc_payload else ""
            date_val = str(date_val).strip() if date_val else ""
            req_val = str(req_val).strip() if req_val else ""

            # ---- 1) 待归类 POC 列：按内容判断是链接还是报文 ----
            for extra_col in poc_extra_cols:
                cell = _cell(extra_col)
                if cell is None or not str(cell).strip():
                    continue
                cell_text = str(cell)
                if _looks_like_http_request(cell_text):
                    if not poc_payload:
                        poc_payload = cell_text
                elif _looks_like_url(cell_text):
                    if not poc_link:
                        poc_link = cell_text.strip()
                elif not poc_payload:
                    # 无法判别时优先当报文处理
                    poc_payload = cell_text

            # ---- 2) 纠错：报文列里误填了链接 -> 挪到链接 ----
            if poc_payload and not _looks_like_http_request(poc_payload) and _looks_like_url(poc_payload):
                if not poc_link:
                    poc_link = poc_payload.strip()
                print(f"   [Excel] {vul_id}: POC报文列内容是链接，已按 POC 链接处理")
                poc_payload = ""

            # ---- 3) 纠错：链接列里误填了报文 -> 挪到报文 ----
            if poc_link and _looks_like_http_request(poc_link):
                if not poc_payload:
                    poc_payload = poc_link
                print(f"   [Excel] {vul_id}: POC链接列内容是报文，已按 POC 报文处理")
                poc_link = ""

            if poc_link:
                link_rows += 1
            if poc_payload:
                payload_rows += 1

            vulnerabilities.append((vul_id, rule_content, poc_link, poc_payload, date_val, req_val))

        print(f"[Excel] 共读取 {len(vulnerabilities)} 行：含 POC 链接 {link_rows} 行，含 POC 报文 {payload_rows} 行")

    except Exception as e:
        print(f"读取 Excel 文件时出错：{e}")

    return vulnerabilities


# ==================== 通用辅助函数 ====================

def _pick(data, *keys, default=None):
    """从字典中按多个候选字段名取值（兼容驼峰/下划线命名），返回第一个非空值"""
    if not isinstance(data, dict):
        return default
    for key in keys:
        value = data.get(key)
        if value is not None and value != "" and value != []:
            return value
    return default


def _find_key_recursive(obj, candidate_keys):
    """在嵌套的 dict/list 中递归查找候选字段名，返回第一个命中的值"""
    if isinstance(obj, dict):
        for key in candidate_keys:
            if key in obj and obj[key] not in (None, "", []):
                return obj[key]
        for value in obj.values():
            found = _find_key_recursive(value, candidate_keys)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _find_key_recursive(item, candidate_keys)
            if found is not None:
                return found
    return None


def _to_text(value, default=""):
    """将接口字段统一转为字符串（兼容 str / list / None）"""
    if value is None:
        return default
    if isinstance(value, list):
        return ", ".join(str(v) for v in value) if value else default
    return str(value)


def _clean_desc(raw_desc):
    """清理描述文本中的换行符和多余空白"""
    if not raw_desc:
        return "No description"
    raw_desc = str(raw_desc).replace('\r\n', ' ').replace('\n', ' ').replace('\r', ' ')
    return re.sub(r'\s+', ' ', raw_desc).strip()


def _clean_time(raw_time, default="未知时间"):
    """清理时间字段，截取日期部分"""
    text = _to_text(raw_time, default=default)
    if text and 'T' in text:
        text = text.split('T')[0]
    return text or default


def _strip_mark(text):
    """去除搜索接口返回中的关键字高亮标签 <mark></mark>"""
    return re.sub(r'</?mark>', '', str(text), flags=re.IGNORECASE)


def _parse_hazard_level(value):
    """
    解析危险等级，兼容以下三种格式：
      1. 数字 1-4（int/float）
      2. 数字字符串 "1"-"4"（接口常见，Java 序列化后数字可能变成字符串）
      3. 中文文本 超危/高危/中危/低危
    解析失败返回 0。
    """
    if value is None or value == "":
        return 0
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip()
    if text.isdigit():
        return int(text)
    text_map = {'超危': 1, '高危': 2, '中危': 3, '低危': 4}
    for t, level in text_map.items():
        if t in text:
            return level
    return 0


# 危险等级字段的模糊识别规则（应对各接口字段名变动）
_HAZARD_KEY_HINTS = ('hazard', 'level', 'danger', 'risk', 'severity')
_HAZARD_TEXTS = {'超危': 1, '高危': 2, '中危': 3, '低危': 4}


def _fuzzy_find_hazard(obj, path=""):
    """
    在任意嵌套结构中模糊定位危险等级字段：
      优先级 1：字段名包含 hazard/level/danger/risk/severity 且值可解析为 1-4 的等级；
      优先级 2：任意叶子字符串值恰为 超危/高危/中危/低危 之一（最后兜底）。
    返回 (level, matched_path)；未找到返回 (0, "")。
    """
    candidates = []  # (priority, level, path)

    def walk(node, p):
        if isinstance(node, dict):
            for key, value in node.items():
                kp = f"{p}.{key}" if p else str(key)
                if isinstance(value, (dict, list)):
                    walk(value, kp)
                else:
                    if value is None or value == "":
                        continue
                    if any(hint in str(key).lower() for hint in _HAZARD_KEY_HINTS):
                        level = _parse_hazard_level(value)
                        if 1 <= level <= 4:  # 排除 CVSS 分数等非等级数字
                            candidates.append((1, level, kp))
                    else:
                        text = _strip_mark(str(value)).strip()
                        if text in _HAZARD_TEXTS:
                            candidates.append((2, _HAZARD_TEXTS[text], kp))
        elif isinstance(node, list):
            for i, item in enumerate(node):
                walk(item, f"{p}[{i}]")

    walk(obj, path)
    if not candidates:
        return 0, ""
    candidates.sort(key=lambda c: c[0])
    _, level, hit_path = candidates[0]
    return level, hit_path


# ==================== CNNVD 新版接口 ====================

def _cnnvd_base_headers(referer):
    """生成与浏览器完全一致的公共请求头（CNNVD 网关有浏览器指纹校验，缺一可能被拒）"""
    return {
        'Accept': 'application/json, text/plain, */*',
        'Accept-Language': 'zh-CN,zh-TW;q=0.9,zh;q=0.8',
        'Cache-Control': 'no-cache',
        'Pragma': 'no-cache',
        'Content-Type': 'application/json;charset=UTF-8',
        'Origin': 'https://www.cnnvd.org.cn',
        'Referer': referer,
        'Sec-Fetch-Dest': 'empty',
        'Sec-Fetch-Mode': 'cors',
        'Sec-Fetch-Site': 'same-origin',
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36',
        'sec-ch-ua': '"Chromium";v="152", "Not?A_Brand";v="24", "Google Chrome";v="152"',
        'sec-ch-ua-mobile': '?0',
        'sec-ch-ua-platform': '"Windows"',
    }


def _dump_cnnvd_response(result, vul_id, tag):
    """将 CNNVD 接口原始返回保存到 cnnvd_debug/ 目录，用于排查真实字段结构"""
    if not globals().get('CNNVD_DEBUG_DUMP', False):
        return
    try:
        debug_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cnnvd_debug')
        os.makedirs(debug_dir, exist_ok=True)
        safe_id = re.sub(r'[^\w\-]', '_', str(vul_id))
        file_path = os.path.join(debug_dir, f"{safe_id}_{tag}.json")
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        print(f"   [CNNVD] 原始返回已保存: {file_path}")
    except Exception as e:
        print(f"   [CNNVD] 调试日志写入失败: {e}")


def _get_cnnvd_sign(method, path, referer):
    """
    调用 CNNVD sign 接口获取动态签名（机制已抓包确认）：
      1. 本地生成 X-Nonce(32位随机字符) 和 X-Timestamp(毫秒时间戳)
      2. 拼接 signStr = 请求方法 + 业务接口路径 + 时间戳 + Nonce
      3. POST 到 /cnnvdweb/tourist/sign（游客通道，无需 token），服务端返回对应签名
      4. 业务请求需携带与本次签名相同的 X-Nonce / X-Timestamp / X-Sign

    返回 dict: {"sign": ..., "nonce": ..., "timestamp": ...}；失败返回 None。
    """
    timestamp = str(int(time.time() * 1000))
    nonce = ''.join(random.choices(string.ascii_letters + string.digits, k=32))
    sign_str = f"{method}{path}{timestamp}{nonce}"

    headers = _cnnvd_base_headers(referer)
    headers['X-Appid'] = globals().get('CNNVD_APPID', '')
    headers['X-Nonce'] = nonce
    headers['X-Timestamp'] = timestamp

    try:
        response = requests.post(
            globals().get('CNNVD_SIGN_URL', 'https://www.cnnvd.org.cn/cnnvdweb/tourist/sign'),
            headers=headers,
            cookies={'pv_code': globals().get('CNNVD_PV_CODE', '')},
            json={'signStr': sign_str},
            timeout=10
        )

        if response.status_code != 200:
            print(f"   [CNNVD] sign 接口 HTTP {response.status_code}")
            return None

        # 优先检查响应头中是否直接下发了签名
        for header_key, header_val in response.headers.items():
            if 'sign' in header_key.lower() and header_val:
                return {'sign': str(header_val), 'nonce': nonce, 'timestamp': timestamp}

        result = response.json()

        # 递归模糊查找签名字段（兼容 {"data": "签名"} 或 {"data": {"sign": "签名"}} 等结构）
        sign = _find_key_recursive(result, ['sign', 'Sign', 'signature', 'data'])
        while isinstance(sign, (dict, list)):
            sign = _find_key_recursive(sign, ['sign', 'Sign', 'signature'])

        if sign and isinstance(sign, str):
            return {'sign': sign, 'nonce': nonce, 'timestamp': timestamp}

        print(f"   [CNNVD] sign 接口返回中未找到签名字段: {str(result)[:200]}")
    except Exception as e:
        print(f"   [CNNVD] sign 接口请求异常: {e}")

    return None


def _explain_cnnvd_error(result):
    """将 CNNVD 错误信息翻译为可操作的提示"""
    msg = str(result.get('msg') or result.get('message') or '')
    code = result.get('code')
    hint = ""
    if '时间戳' in msg:
        hint = "（本机系统时间可能与服务器偏差过大，请校准系统时间）"
    elif '签名' in msg or '验签' in msg:
        hint = "（X-Sign 无效，请检查 sign 接口调用及请求头是否与浏览器一致）"
    elif 'token' in msg.lower() or '登录' in msg:
        hint = "（提示涉及登录态；CNNVD 业务接口实测不校验 token，若持续报错请优先排查 X-Sign 签名与系统时间）"
    return f"code={code}, msg={msg}{hint}"


def _cnnvd_post(url, referer, payload):
    """
    向 CNNVD 新版接口发起 POST 请求。
    流程：根据目标接口路径生成 signStr -> 调 sign 接口取动态签名
          -> 携带同一组 X-Nonce/X-Timestamp/X-Sign 请求业务接口。
    注意：签名与接口路径绑定，searchVul 和 searchVulById 会各自取一次签名。
    """
    # 从完整 URL 中提取接口路径，用于拼接 signStr
    path = url.replace('https://www.cnnvd.org.cn', '')

    sign_info = _get_cnnvd_sign('POST', path, referer)
    if sign_info:
        nonce = sign_info['nonce']
        timestamp = sign_info['timestamp']
        sign = sign_info['sign']
    else:
        print(f"   [CNNVD] 未能获取动态签名，业务请求大概率会被 5111 拒绝")
        timestamp = str(int(time.time() * 1000))
        nonce = ''.join(random.choices(string.ascii_letters + string.digits, k=32))
        sign = ""

    headers = _cnnvd_base_headers(referer)
    headers['X-Appid'] = globals().get('CNNVD_APPID', '')
    headers['X-Nonce'] = nonce
    headers['X-Timestamp'] = timestamp
    headers['X-Sign'] = sign
    # 2026-11-11 实测 CNNVD 业务接口不校验 token，仅在配置了非空值时附带（兼容旧环境）
    _token = globals().get('CNNVD_TOKEN', '')
    if _token:
        headers['token'] = _token

    try:
        response = requests.post(
            url,
            headers=headers,
            cookies={'pv_code': globals().get('CNNVD_PV_CODE', '')},
            json=payload,
            timeout=10
        )
        return response.json()
    except Exception as e:
        print(f"   [CNNVD] 请求异常: {e}")
        return None


def _extract_records(data):
    """从接口返回的 data 字段中提取漏洞记录列表（兼容多种嵌套结构）"""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ('records', 'list', 'rows', 'vulList', 'data'):
            value = data.get(key)
            if isinstance(value, list) and value:
                return value
    return []


def search_cnnvd_vulnerability(cve_id):
    """搜索 CNNVD 漏洞（新版接口），获取漏洞内部 id"""
    result = _cnnvd_post(
        'https://www.cnnvd.org.cn/cnnvdweb/homePage/searchVul',
        f'https://www.cnnvd.org.cn/frontend/globalSearch?keyword={cve_id}',
        {'page': 1, 'pageSize': 10, 'keyword': cve_id}
    )
    if result is None:
        return None

    _dump_cnnvd_response(result, cve_id, 'search')

    if result.get('code') == 200 or result.get('success'):
        records = _extract_records(result.get('data'))
        if not records:
            return None

        # 优先精确匹配：去除 <mark> 高亮标签后，比对 CVE/CNNVD 编号字段
        for rec in records:
            code = _strip_mark(_pick(rec, 'cveCode', 'cve_code', 'cve',
                                     'cnnvdCode', 'cnnvd_code', 'vulCode', 'vul_code', default=''))
            if code and cve_id.upper() in code.upper():
                vul_id = _pick(rec, 'id', 'vulId', 'vul_id')
                if vul_id:
                    print(f"   [CNNVD] 精确匹配记录: code={code}, "
                          f"name={_strip_mark(_pick(rec, 'vulName', 'vul_name', 'name', default='未知'))}, id={vul_id}")
                    return {'id': str(vul_id)}

        # 未精确匹配时，仅对 CVE/CNNVD/CNVD 标准编号允许"取第一条"兜底；
        # AVE 等内部编号极易误匹配（如按关键字匹到同名厂商的无关漏洞），直接视为未收录
        if re.match(r'^(CVE|CNNVD|CNVD)-', cve_id, re.IGNORECASE):
            first = records[0]
            vul_id = _pick(first, 'id', 'vulId', 'vul_id')
            if vul_id:
                print(f"   [CNNVD] 未精确匹配，取第一条记录: "
                      f"name={_strip_mark(_pick(first, 'vulName', 'vul_name', 'name', default='未知'))}, id={vul_id}")
                return {'id': str(vul_id)}
        else:
            print(f"   [CNNVD] {cve_id} 非 CVE/CNNVD/CNVD 标准编号且未精确匹配，视为 CNNVD 未收录")
    else:
        print(f"   [CNNVD] 搜索接口返回异常: {_explain_cnnvd_error(result)}")

    return None


def get_vulnerability_info_from_api_enhanced(vul_id):
    """从 CNNVD 新版 API 获取完整的漏洞详细信息 (优先级: 1)"""
    search_result = search_cnnvd_vulnerability(vul_id)
    if not search_result or not search_result.get('id'):
        return None

    id_param = search_result['id']

    result = _cnnvd_post(
        'https://www.cnnvd.org.cn/cnnvdweb/homePage/searchVulById',
        f'https://www.cnnvd.org.cn/frontend/detail?vulId={id_param}',
        {'id': id_param}
    )
    if result is None:
        return None

    _dump_cnnvd_response(result, vul_id, 'detail')

    if not (result.get('code') == 200 or result.get('success')):
        print(f"   [CNNVD] 详情接口返回异常: {_explain_cnnvd_error(result)}")
        return None

    try:
        # 保留原始 data，用于后续递归/模糊查找（防止字段在外层被包装替换时丢失）
        detail_raw = result.get('data') or {}
        detail = detail_raw
        # 兼容 data 外层再包一层的情况
        if isinstance(detail, dict):
            for wrap_key in ('cnnvdDetail', 'detail', 'vulDetail', 'data'):
                if isinstance(detail.get(wrap_key), dict):
                    detail = detail[wrap_key]
                    break

        if not isinstance(detail, dict) or not detail:
            return None

        # ---- 危险等级解析：先精确字段，再递归模糊定位整个原始返回 ----
        raw_hazard = _pick(detail, 'hazardLevel', 'hazard_level', 'hazard',
                           'hazardLevelName', 'riskLevel', 'risk_level', default=None)
        hazard_level = _parse_hazard_level(raw_hazard)
        hazard_source = f"精确字段(原始值={raw_hazard!r})"

        if not (1 <= hazard_level <= 4):
            # 精确字段失败，在整个原始返回中模糊定位（应对字段名变动/层级嵌套）
            fuzzy_level, hit_path = _fuzzy_find_hazard(detail_raw)
            if fuzzy_level:
                hazard_level = fuzzy_level
                hazard_source = f"模糊匹配[字段路径: {hit_path}]"
            else:
                hazard_level = 0
                hazard_source = "未找到等级字段"

        severity = convert_hazard_level_to_severity(hazard_level)

        # 调试日志：验证危险等级解析链路
        print(f"   [CNNVD] 危险等级={hazard_level} -> severity={severity}（来源: {hazard_source}）")
        if hazard_level == 0:
            safe_id = re.sub(r'[^\w\-]', '_', str(vul_id))
            print(f"   [CNNVD] 警告：危险等级解析失败，severity 已按默认值 3(高危) 处理，"
                  f"请查看 cnnvd_debug/{safe_id}_detail.json 确认真实字段名")

        raw_name = _to_text(_pick(detail, 'vulName', 'vul_name', 'name', 'title'), default='Vulnerability')
        raw_name = _strip_mark(raw_name)
        raw_desc = _clean_desc(_pick(detail, 'vulDesc', 'vul_desc', 'description', 'desc'))

        # 使用标准化翻译功能实现严格的中英文分离
        bilingual = standardize_bilingual_info(raw_name, raw_desc)

        return {
            "severity": severity,
            "name": f"{bilingual['en_name']} ({vul_id})",
            "description": bilingual['en_desc'],
            "zh_name": f"{bilingual['zh_name']}（{vul_id}）",
            "zh_description": bilingual['zh_desc'],
            "hazard_level": hazard_level,
            "cnnvd_code": _strip_mark(_to_text(_pick(detail, 'cnnvdCode', 'cnnvd_code', 'cnnvd'), default='未知 CNNVD')),
            "vul_type": _to_text(_pick(detail, 'vulTypeName', 'vul_type_name', 'vulType', 'vulTypeCode'), default='未知类型'),
            "publish_time": _clean_time(_pick(detail, 'publishTime', 'publish_time', 'publishDate', 'updateTime')),
            "cve_cache_clob": _strip_mark(_to_text(_pick(detail, 'cveCode', 'cve_code', 'cve'), default=vul_id)),
            "poc_link": ""
        }
    except Exception as e:
        print(f"CNNVD API 数据解析异常：{e}")

    return None


# ==================== TIP 漏洞库接口 ====================

def _parse_tip_vuln_data(data, vul_id):
    """将 TIP 返回的漏洞数据（Web 接口/REST 接口通用）解析为标准结构"""
    risk = data.get('risk', 2)
    try:
        risk = int(risk)
    except (TypeError, ValueError):
        risk = 2
    severity = risk
    hazard_level = 5 - risk if 1 <= risk <= 4 else 3

    # 获取原始名称，去掉尾部的编号 (CVE-xxxx) / （CVE-xxxx）
    raw_name = _to_text(_pick(data, 'name', 'vul_name', 'vulName', 'title'), default='Vulnerability')
    raw_name = re.sub(r'[（(][a-zA-Z0-9\-\_]+[）)]$', '', raw_name).strip()
    raw_desc = _clean_desc(_pick(data, 'description', 'vul_desc', 'vulDesc', 'desc'))

    # 使用标准化翻译功能实现严格的中英文分离
    bilingual = standardize_bilingual_info(raw_name, raw_desc)

    # cnnvd_id 在 REST 接口中为数组，做兼容
    cnnvd_code = _to_text(_pick(data, 'cnnvd_id', 'cnnvdCode', 'cnnvd_code'), default='') or "未知 CNNVD"

    # 提取 POC 链接（REST 接口 pocs 为对象数组）
    poc_link = ""
    pocs = data.get('pocs')
    if isinstance(pocs, list) and pocs:
        first_poc = pocs[0]
        if isinstance(first_poc, dict):
            poc_link = _to_text(first_poc.get('poc_link') or first_poc.get('url'))
        else:
            poc_link = _to_text(first_poc)

    return {
        "severity": severity,
        "name": f"{bilingual['en_name']} ({vul_id})",
        "description": bilingual['en_desc'],
        "zh_name": f"{bilingual['zh_name']}（{vul_id}）",
        "zh_description": bilingual['zh_desc'],
        "hazard_level": hazard_level,
        "cnnvd_code": cnnvd_code,
        "vul_type": _to_text(_pick(data, 'category', 'first_category', 'vul_type'), default='未知类型'),
        "publish_time": _clean_time(_pick(data, 'publish_time', 'publishTime', 'publishDate')),
        "cve_cache_clob": _to_text(_pick(data, 'cve_id', 'cveCode'), default=vul_id),
        "poc_link": poc_link
    }


def _get_tip_from_web_api_curl(vul_id):
    """使用 curl 子进程请求 TIP Web 接口（1:1 模拟浏览器请求头，绕过 WAF 指纹校验）"""
    try:
        cmd = [
            'curl', '-s', '--max-time', '10',
            f'https://tip.asiainfo-sec.com/api/v1/ti/intelligence/vuln/details?id={vul_id}',
            '-H', 'Accept: application/json, text/plain, */*',
            '-H', 'Accept-Language: zh-CN,zh-TW;q=0.9,zh;q=0.8',
            '-H', 'Cache-Control: no-cache',
            '-H', 'Pragma: no-cache',
            '-H', 'Lang: zh-CN',
            '-H', f'Referer: https://tip.asiainfo-sec.com/home?value={vul_id}&type=VULN',
            '-H', 'Sec-Fetch-Dest: empty',
            '-H', 'Sec-Fetch-Mode: cors',
            '-H', 'Sec-Fetch-Site: same-origin',
            '-H', 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36',
            '-H', 'sec-ch-ua: "Chromium";v="152", "Not?A_Brand";v="24", "Google Chrome";v="152"',
            '-H', 'sec-ch-ua-mobile: ?0',
            '-H', 'sec-ch-ua-platform: "Windows"',
            '-b', f"tip_session={globals().get('TIP_SESSION_COOKIE', '')}",
        ]
        output = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        result = json.loads(output.stdout)
        data = result.get('data') or result.get('result')
        if result.get('code') == 1000 and data:
            print(f"   [TIP-Web] 已通过 curl 通道获取成功")
            return data
        print(f"   [TIP-Web/curl] 接口返回异常: code={result.get('code')}, msg={result.get('msg') or result.get('message')}"
              f"{'（tip_session 已过期，请重新登录 TIP 复制 cookie）' if result.get('code') in (401, 403, 40305, 4001, 4003) else ''}")
    except Exception as e:
        print(f"   [TIP-Web/curl] 请求异常: {e}")
    return None


def _get_tip_from_web_api(vul_id):
    """TIP Web 前端接口（tip_session 鉴权），401/403 时自动降级到 curl 通道"""
    try:
        response = requests.get(
            'https://tip.asiainfo-sec.com/api/v1/ti/intelligence/vuln/details',
            params={'id': vul_id},
            cookies={'tip_session': globals().get('TIP_SESSION_COOKIE', '')},
            headers={
                'Accept': 'application/json, text/plain, */*',
                'Lang': 'zh-CN',
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
                'Referer': f'https://tip.asiainfo-sec.com/home?value={vul_id}&type=VULN',
            },
            timeout=10
        )

        if response.status_code != 200:
            print(f"   [TIP-Web] HTTP {response.status_code}"
                  f"{'（requests 被拦截或 tip_session 过期，尝试 curl 通道...）' if response.status_code in (401, 403) else ''}")
            if response.status_code in (401, 403):
                return _get_tip_from_web_api_curl(vul_id)
            return None

        result = response.json()
        code = result.get('code')
        data = result.get('data') or result.get('result')
        if code == 1000 and data:
            return data

        print(f"   [TIP-Web] 接口返回异常: code={code}, msg={result.get('msg') or result.get('message')}"
              f"{'（tip_session 可能已过期）' if code in (401, 403, 4001, 4003) else ''}")
    except Exception as e:
        print(f"   [TIP-Web] 请求异常: {e}")
    return None


def _get_tip_from_rest_api(vul_id):
    """TIP 开放平台 REST 接口（token 鉴权，作为备用通道）"""
    token = globals().get('TIP_API_TOKEN', '')
    if not token:
        return None
    try:
        response = requests.get(
            'https://api.tip.asiainfo-sec.com/ti_platform/api/v1/vuln/query',
            params={'id': vul_id},
            headers={
                'Accept': 'application/json',
                'Authorization': f'Bearer {token}',
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
            },
            timeout=10
        )
        if response.status_code != 200:
            print(f"   [TIP-REST] HTTP {response.status_code}")
            return None

        result = response.json()
        data = result.get('result') or result.get('data')
        if result.get('success') and data:
            return data

        print(f"   [TIP-REST] 接口返回异常: {result.get('message') or result.get('msg')}")
    except Exception as e:
        print(f"   [TIP-REST] 请求异常: {e}")
    return None


def get_vulnerability_info_from_tip_api(vul_id):
    """从公司 TIP 漏洞库获取漏洞详细信息 (优先级: 2)，依次尝试 Web 接口和 REST 接口"""
    data = _get_tip_from_web_api(vul_id)
    if data is None:
        data = _get_tip_from_rest_api(vul_id)
    if not data:
        return None
    try:
        return _parse_tip_vuln_data(data, vul_id)
    except Exception as e:
        print(f"   [TIP] 数据解析异常 ({vul_id})：{e}")
        return None


# ==================== 公司 MCP 服务器接口（AVE 等内部编号） ====================

def _mcp_parse_response(response):
    """解析 MCP 响应：兼容 application/json 与 text/event-stream(SSE) 两种返回格式"""
    content_type = response.headers.get('Content-Type', '')
    if 'text/event-stream' in content_type:
        messages = []
        for line in response.text.splitlines():
            line = line.strip()
            if line.startswith('data:'):
                data_str = line[5:].strip()
                if data_str and data_str != '[DONE]':
                    try:
                        messages.append(json.loads(data_str))
                    except json.JSONDecodeError:
                        pass
        return messages
    try:
        return [response.json()]
    except Exception:
        return []


def _mcp_request(session, method, params=None, req_id=1, session_id=None, is_notification=False):
    """
    向 MCP 服务器发送一条 JSON-RPC 2.0 消息。
    鉴权: X-API-KEY 请求头
    SSL: 内网自签名证书时自动跳过证书校验重试
    返回 (result, new_session_id)；通知类消息 result 为 None。
    """
    url = globals().get('MCP_SERVER_URL', '')
    timeout = globals().get('MCP_TIMEOUT', 60)
    headers = {
        'Content-Type': 'application/json',
        'Accept': 'application/json, text/event-stream',
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
    }
    api_key = globals().get('MCP_API_KEY', '')
    if api_key:
        headers['X-API-KEY'] = api_key
    if session_id:
        headers['Mcp-Session-Id'] = session_id

    payload = {"jsonrpc": "2.0", "method": method}
    if not is_notification:
        payload["id"] = req_id
    if params is not None:
        payload["params"] = params

    try:
        response = session.post(url, headers=headers, json=payload, timeout=timeout)
    except requests.exceptions.SSLError:
        # 内网 8443 端口通常为自签名证书，跳过证书校验重试
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        print("   [MCP] SSL 证书校验失败，已按内网自签名证书处理并重试")
        response = session.post(url, headers=headers, json=payload,
                                timeout=timeout, verify=False)

    new_session_id = response.headers.get('Mcp-Session-Id', session_id)

    if response.status_code not in (200, 202):
        raise RuntimeError(f"MCP HTTP {response.status_code}: {response.text[:200]}")

    if is_notification or not response.text.strip():
        return None, new_session_id

    for msg in _mcp_parse_response(response):
        if msg.get('id') == req_id:
            if 'error' in msg:
                raise RuntimeError(f"MCP 返回错误: {msg['error']}")
            return msg.get('result'), new_session_id
    return None, new_session_id


def _parse_mcp_vuln_data(data, vul_id):
    """
    将 MCP 服务器返回的漏洞数据解析为标准结构。
    等级语义约定（与 TIP 一致）：数字 1-4 直接作为 Severity（越大越严重）；
    中文文本（超危/高危/中危/低危）按 CNNVD 语义转换。
    如你们 MCP 返回的数字实际是 CNNVD 式等级语义，把数字分支改为
    convert_hazard_level_to_severity(int(level_text)) 即可。
    """
    raw_level = _pick(data, 'risk', 'severity', 'level', 'hazardLevel', 'hazard',
                      'riskLevel', 'risk_level', default=None)

    severity = 0
    hazard_level = 0
    level_text = str(raw_level).strip() if raw_level is not None else ""

    if level_text.isdigit() and 1 <= int(level_text) <= 4:
        # 数字等级：沿用公司 TIP 语义（1-4 直接作为 Severity）
        severity = int(level_text)
        hazard_level = 5 - severity
    else:
        # 中文文本等级：按 CNNVD 语义（超危/高危/中危/低危）转换
        hazard_level = _parse_hazard_level(raw_level)
        if 1 <= hazard_level <= 4:
            severity = convert_hazard_level_to_severity(hazard_level)
        else:
            # 字段名未知时，在整个返回中模糊定位
            fuzzy_level, hit_path = _fuzzy_find_hazard(data)
            if fuzzy_level:
                hazard_level = fuzzy_level
                severity = convert_hazard_level_to_severity(hazard_level)
                print(f"   [MCP] 等级字段模糊匹配[字段路径: {hit_path}]")

    if severity == 0:
        severity = 2  # MCP 无等级信息时按中危处理，避免静默降级为低危
        print(f"   [MCP] 警告：未能解析危险等级，severity 暂按 2(中危) 处理（原始值={raw_level!r}）")

    print(f"   [MCP] 危险等级={hazard_level} -> severity={severity}（原始值={raw_level!r}）")

    raw_name = _to_text(_pick(data, 'name', 'vul_name', 'vulName', 'title'), default='Vulnerability')
    raw_name = re.sub(r'[（(][a-zA-Z0-9\-\_]+[）)]$', '', raw_name).strip()
    raw_desc = _clean_desc(_pick(data, 'description', 'vul_desc', 'vulDesc', 'desc'))

    # 使用标准化翻译功能实现严格的中英文分离
    bilingual = standardize_bilingual_info(raw_name, raw_desc)

    # 提取 POC 链接（兼容 pocs 对象数组和 poc/poc_link 直字段）
    poc_link = ""
    pocs = data.get('pocs')
    if isinstance(pocs, list) and pocs:
        first_poc = pocs[0]
        if isinstance(first_poc, dict):
            poc_link = _to_text(first_poc.get('poc_link') or first_poc.get('url'))
        else:
            poc_link = _to_text(first_poc)
    if not poc_link:
        poc_link = _to_text(_pick(data, 'poc', 'poc_link', 'pocLink'), default='')

    return {
        "severity": severity,
        "name": f"{bilingual['en_name']} ({vul_id})",
        "description": bilingual['en_desc'],
        "zh_name": f"{bilingual['zh_name']}（{vul_id}）",
        "zh_description": bilingual['zh_desc'],
        "hazard_level": hazard_level,
        "cnnvd_code": _to_text(_pick(data, 'cnnvd_id', 'cnnvdCode', 'cnnvd_code'), default='') or "未知 CNNVD",
        "vul_type": _to_text(_pick(data, 'category', 'vul_type', 'vulType', 'first_category'), default='未知类型'),
        "publish_time": _clean_time(_pick(data, 'publish_time', 'publishTime', 'publishDate')),
        "cve_cache_clob": _to_text(_pick(data, 'cve_id', 'cveCode', 'cve'), default=vul_id),
        "poc_link": poc_link
    }


def _get_vuln_from_mcp(vul_id):
    """
    调用公司 MCP 服务器查询漏洞信息（用于 AVE 等 CNNVD 未收录的内部编号）。
    协议: MCP Streamable HTTP（JSON-RPC 2.0）
    流程: initialize -> notifications/initialized -> (tools/list 自动匹配工具) -> tools/call
    返回标准 vul_info 结构；未配置或查询失败返回 None。
    """
    if not globals().get('MCP_SERVER_URL', ''):
        print("   [MCP] 未配置 MCP_SERVER_URL，跳过")
        return None

    session = requests.Session()
    session_id = None
    try:
        # 1. initialize 握手
        result, session_id = _mcp_request(session, 'initialize', {
            'protocolVersion': '2024-11-05',
            'capabilities': {},
            'clientInfo': {'name': 'rules-create', 'version': '1.0'},
        }, req_id=1)
        if result is None:
            print("   [MCP] initialize 无有效返回")
            return None

        # 2. initialized 通知
        _mcp_request(session, 'notifications/initialized',
                     is_notification=True, session_id=session_id)

        # 3. 确定漏洞查询工具名：优先使用配置的 MCP_TOOL_NAME，否则 tools/list 自动匹配
        tool_name = globals().get('MCP_TOOL_NAME', '')
        if not tool_name:
            tools_result, session_id = _mcp_request(session, 'tools/list', {},
                                                    req_id=2, session_id=session_id)
            tools = (tools_result or {}).get('tools', [])
            for tool in tools:
                name = tool.get('name', '')
                if 'vuln' in name.lower() or '漏洞' in name:
                    tool_name = name
                    break
            if not tool_name:
                print(f"   [MCP] tools/list 中未找到漏洞查询工具，可用工具: "
                      f"{[t.get('name') for t in tools]}（请将正确工具名填入 MCP_TOOL_NAME）")
                return None
        print(f"   [MCP] 使用工具: {tool_name}")

        # 4. tools/call 调用查询
        arg_key = globals().get('MCP_TOOL_ARG_KEY', 'id')
        call_result, session_id = _mcp_request(session, 'tools/call', {
            'name': tool_name,
            'arguments': {arg_key: vul_id},
        }, req_id=3, session_id=session_id)

        if not call_result:
            print(f"   [MCP] 未查询到 {vul_id} 的信息")
            return None

        # 5. 提取 content 中的文本内容并解析为 JSON
        raw_data = None
        content = call_result.get('content', [])
        if isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and item.get('type') == 'text':
                    text = item.get('text', '').strip()
                    try:
                        raw_data = json.loads(text)
                    except json.JSONDecodeError:
                        # 兼容 text 中包着 markdown json 或大段说明文字的情况
                        m = re.search(r'\{.*\}', text, re.DOTALL)
                        if m:
                            try:
                                raw_data = json.loads(m.group(0))
                            except json.JSONDecodeError:
                                pass
                if raw_data:
                    break
        # 兼容 structuredContent / data 直挂字典的返回形式
        if raw_data is None and isinstance(call_result.get('structuredContent'), dict):
            raw_data = call_result['structuredContent']
        if raw_data is None and isinstance(call_result.get('data'), dict):
            raw_data = call_result['data']

        # 兼容 {"data": {...}} 再包一层的情况
        if isinstance(raw_data, dict) and isinstance(raw_data.get('data'), dict):
            raw_data = raw_data['data']

        if not isinstance(raw_data, dict) or not raw_data:
            print(f"   [MCP] 返回内容无法解析为漏洞数据")
            return None

        return _parse_mcp_vuln_data(raw_data, vul_id)

    except Exception as e:
        print(f"   [MCP] 请求异常: {e}")
        return None


def get_vulnerability_info_from_mcp(vul_id):
    """对外入口：调用公司 MCP 服务器获取漏洞信息（AVE 等内部编号优先走这里）"""
    return _get_vuln_from_mcp(vul_id)


# ==================== 兜底数据 ====================

def get_default_vulnerability_info(vul_id):
    """获取漏洞的默认占位信息（仅在所有 API 都失效时用于防崩溃兜底）"""
    return {
        "severity": 1,
        "name": f"Vulnerability Rule ({vul_id})",
        "description": "No description available",
        "zh_name": f"漏洞规则（{vul_id}）",
        "zh_description": "无描述信息",
        "hazard_level": 4,
        "cnnvd_code": "未知 CNNVD",
        "vul_type": "未知类型",
        "publish_time": "未知时间",
        "cve_cache_clob": vul_id,
        "poc_link": ""
    }


# ==================== XML 生成 ====================

def process_rule_content(rule_content):
    """处理规则内容，将\n转换为\r\n"""
    return rule_content.replace('\n', '\r\n')


def create_payload_filter_element(vul_info, cve_id, rule_content, id_value, identifier_value, poc_link="", date_val="", req_val=""):
    """创建单个 PayloadFilter2 元素"""
    payload_filter = ET.Element("PayloadFilter2")
    payload_filter.set("id", str(id_value))

    tbuid = str(uuid.uuid4())
    ET.SubElement(payload_filter, "TBUID").text = tbuid

    ET.SubElement(payload_filter, "Identifier").text = str(identifier_value)
    ET.SubElement(payload_filter, "Version").text = "0"

    # 严格写入英文字段
    ET.SubElement(payload_filter, "Name").text = vul_info["name"]
    ET.SubElement(payload_filter, "Description").text = vul_info["description"]

    ET.SubElement(payload_filter, "Priority").text = "2"
    ET.SubElement(payload_filter, "ConnectionTypeID").text = "533"
    schedule_id = ET.SubElement(payload_filter, "ScheduleID")
    schedule_id.set("isNull", "true")
    ET.SubElement(payload_filter, "DisableLog").text = "false"
    ET.SubElement(payload_filter, "LogPacketDrop").text = "true"
    ET.SubElement(payload_filter, "LogPacketModify").text = "true"
    ET.SubElement(payload_filter, "IncludePacketData").text = "false"
    ET.SubElement(payload_filter, "RuleXML").text = ""
    ET.SubElement(payload_filter, "Severity").text = str(vul_info["severity"])
    ET.SubElement(payload_filter, "Issued").text = str(int(time.time() * 1000))
    ET.SubElement(payload_filter, "Mode").text = "1"
    ET.SubElement(payload_filter, "MinimumAgentVersion").text = ""
    ET.SubElement(payload_filter, "UserEdited").text = "true"
    ET.SubElement(payload_filter, "LogFirstPduTimeout").text = "300"
    ET.SubElement(payload_filter, "RequiresConfiguration").text = "false"
    ET.SubElement(payload_filter, "RequiresTBUIDs").text = ""
    ET.SubElement(payload_filter, "CVECache").text = cve_id
    ET.SubElement(payload_filter, "Alert").text = "false"
    ET.SubElement(payload_filter, "DependedOn").text = "false"
    ET.SubElement(payload_filter, "RecommendationsMode").text = "-1"
    ET.SubElement(payload_filter, "CvssScore").text = "-1.00"

    processed_rule_content = process_rule_content(rule_content)
    rule_bytes = processed_rule_content.encode('utf-8')
    rule_b64 = base64.b64encode(rule_bytes).decode('utf-8')
    ET.SubElement(payload_filter, "RuleXMLCLOB").text = rule_b64

    ET.SubElement(payload_filter, "DebugMode").text = "false"
    rule_context_id = ET.SubElement(payload_filter, "RuleContextID")
    rule_context_id.set("isNull", "true")
    ET.SubElement(payload_filter, "MSCache").text = poc_link
    ET.SubElement(payload_filter, "CVECacheClob").text = vul_info.get("cve_cache_clob", cve_id)

    # 严格写入中文字段
    ET.SubElement(payload_filter, "ZhName").text = "wr_" + vul_info["zh_name"]
    ET.SubElement(payload_filter, "ZhDescription").text = vul_info["zh_description"]

    # 透传附加字段，用于后续拆分规则时生成注释头
    ET.SubElement(payload_filter, "RuleDate").text = date_val
    ET.SubElement(payload_filter, "RuleRequirements").text = req_val

    return payload_filter


def _append_connection_types(root):
    """向 XML 根节点追加固定的 ConnectionTypes 配置（Web Server All Port）"""
    connection_types = ET.SubElement(root, "ConnectionTypes")
    conn_type = ET.SubElement(connection_types, "ConnectionType")
    conn_type.set("id", "533")
    ET.SubElement(conn_type, "TBUID").text = "357a8086-c08d-474c-b4fc-e155ceff1385"
    ET.SubElement(conn_type, "Name").text = "Web Server All Port"
    ET.SubElement(conn_type, "Description").text = "所有 web 端口"
    ET.SubElement(conn_type, "Direction").text = "1"
    ET.SubElement(conn_type, "Protocol").text = "6"
    ET.SubElement(conn_type, "PortType").text = "0"
    ET.SubElement(conn_type, "Ports").text = ""
    port_list_id = ET.SubElement(conn_type, "PortListID")
    port_list_id.set("isNull", "true")
    ET.SubElement(conn_type, "IcmpType1").text = "8"
    ET.SubElement(conn_type, "IcmpType2").text = "0"
    ET.SubElement(conn_type, "Version").text = ""
    ET.SubElement(conn_type, "Type").text = "1"
    ET.SubElement(conn_type, "UserEdited").text = "false"
    ET.SubElement(conn_type, "RequiresTBUIDs").text = ""
    ET.SubElement(conn_type, "Category").text = ""
    ET.SubElement(conn_type, "MinimumAgentVersion").text = ""
    ET.SubElement(conn_type, "RecommendationsMode").text = "-1"

    ET.SubElement(root, "PortLists")
    ET.SubElement(root, "Schedules")
    ET.SubElement(root, "ConnectionTypeMetadatas")
    ET.SubElement(root, "RuleContexts")


def _write_pretty_xml(root, output_path):
    """将 XML 树格式化后写入文件（去除空行）"""
    rough_string = ET.tostring(root, encoding='utf-8')
    reparsed = minidom.parseString(rough_string)
    pretty_xml = reparsed.toprettyxml(indent="  ", encoding='utf-8')

    lines = pretty_xml.decode('utf-8').split('\n')
    non_empty_lines = [line for line in lines if line.strip()]
    final_xml = '\n'.join(non_empty_lines)

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(final_xml)


def _next_identifier_base():
    """从规则文件目录取最大 Identifier +1（动态，避免硬编码冲突）"""
    import glob as _glob
    import re as _re
    rules_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), '规则文件')
    max_id = 0
    for f in _glob.glob(os.path.join(rules_dir, '*.xml')):
        try:
            c = open(f, 'r', encoding='utf-8', errors='ignore').read()
            for m in _re.finditer(r'<Identifier>(\d+)</Identifier>', c):
                max_id = max(max_id, int(m.group(1)))
        except Exception:
            pass
    return (max_id + 1) if max_id else 4000001


def _read_individual_identifier(cve_id):
    """从已生成的单条 XML 读取 Identifier（保证总表与单条一致）"""
    import re as _re
    f = os.path.join(os.path.dirname(os.path.abspath(__file__)), '规则文件', f'{cve_id}.xml')
    try:
        c = open(f, 'r', encoding='utf-8', errors='ignore').read()
        m = _re.search(r'<Identifier>(\d+)</Identifier>', c)
        return int(m.group(1)) if m else None
    except Exception:
        return None


def generate_individual_xml(vul_info, cve_id, rule_content, poc_link, date_val, req_val, output_path):
    """为单个漏洞生成 XML 文件"""
    root = ET.Element("Export")
    root.set("type", "PayloadFilter2")
    root.set("date", datetime.now().strftime("%Y-%m-%d %H:%M"))
    root.set("version", "20.0.1875")
    root.set("productType", "DSM")

    payload_filters = ET.SubElement(root, "PayloadFilter2s")
    payload_filter = create_payload_filter_element(vul_info, cve_id, rule_content, 11960, _next_identifier_base(), poc_link, date_val, req_val)
    payload_filters.append(payload_filter)

    _append_connection_types(root)
    _write_pretty_xml(root, output_path)


def generate_combined_xml(vulnerabilities_data, output_path):
    """生成包含所有漏洞的总 XML 文件"""
    root = ET.Element("Export")
    root.set("type", "PayloadFilter2")
    root.set("date", datetime.now().strftime("%Y-%m-%d %H:%M"))
    root.set("version", "20.0.1875")
    root.set("productType", "DSM")

    payload_filters = ET.SubElement(root, "PayloadFilter2s")

    for i, (vul_info, cve_id, rule_content, poc_link, date_val, req_val) in enumerate(vulnerabilities_data):
        id_value = i + 1
        identifier_value = _read_individual_identifier(cve_id) or (_next_identifier_base() + i)
        payload_filter = create_payload_filter_element(vul_info, cve_id, rule_content, id_value, identifier_value, poc_link, date_val, req_val)
        payload_filters.append(payload_filter)

    _append_connection_types(root)
    _write_pretty_xml(root, output_path)

    print(f"成功生成总 XML 文件：{output_path}")


# ==================== 规则拆分 ====================

def decode_base64_content(encoded_content):
    """解码 base64 编码的内容"""
    try:
        encoded_content = encoded_content.replace('\n', '').replace('\r', '').strip()
        decoded_bytes = base64.b64decode(encoded_content)
        decoded_str = decoded_bytes.decode('utf-8')
        lines = []
        for line in decoded_str.split('\n'):
            line = line.strip()
            if line:
                lines.append(line)
        return '\n'.join(lines)
    except Exception as e:
        print(f"Base64 解码失败：{e}")
        return encoded_content


def extract_vendor_from_name(name):
    """从漏洞名称中提取厂商名称"""
    vendors = [
        'Microsoft', 'Windows', 'Apple', 'macOS', 'iOS', 'Google', 'Android', 'Linux', 'Red Hat', 'Ubuntu', 'Debian', 'SUSE',
        'Cisco', 'Juniper', 'Fortinet', 'Palo Alto', 'Check Point', 'Sophos', 'F5', 'Citrix', 'VMware', 'Dell', 'HP', 'Lenovo',
        'Oracle', 'MySQL', 'PostgreSQL', 'MongoDB', 'Redis', 'Elastic', 'Apache', 'Tomcat', 'Nginx', 'IBM', 'WebSphere', 'JBoss',
        'Adobe', 'Mozilla', 'Firefox', 'Thunderbird', 'Zoom', 'Teams', 'Slack', 'Atlassian', 'Jira', 'Confluence', 'GitLab', 'GitHub',
        'Docker', 'Kubernetes', 'Jenkins', 'Maven', 'Gradle', 'Node.js', 'Python', 'PHP', 'Ruby', 'Go', 'Rust',
        'Amazon', 'AWS', 'Azure', 'Google Cloud', 'Cloudflare', 'OpenStack', 'Proxmox', 'Xen', 'KVM',
        'Siemens', 'Schneider Electric', 'Rockwell', 'ABB', 'Honeywell', 'Bosch', 'Linear', 'Nortek', 'Paessler', 'Wing',
        'SAP', 'Symantec', 'McAfee', 'Trend Micro', 'Kaspersky', 'Bitdefender', 'WordPress', 'Drupal', 'Joomla', 'Magento',
        'Shopify', 'Salesforce', 'Splunk', 'Zabbix', 'Nagios', 'Pfsense', 'QNAP', 'Synology', 'Western Digital', 'Seagate'
    ]

    # 按长度降序排列，防止短名匹配包含它的长名 (如 FortiOS 中包含 iOS)
    sorted_vendors = sorted(vendors, key=len, reverse=True)

    for vendor in sorted_vendors:
        if vendor.lower() in name.lower():
            return vendor

    if name:
        first_word = name.split()[0] if name.split() else "Unknown"
        return first_word

    return "Unknown"


def sanitize_filename(filename):
    """清理文件名中的非法字符，替换为下划线"""
    illegal_chars = ['\\', '/', ':', '*', '?', '"', '<', '>', '|']
    result = filename
    for char in illegal_chars:
        result = result.replace(char, '_')
    return result


def convert_single_payload_filter(payload_filter, output_dir, start_number):
    """将单个 PayloadFilter2 元素转换为 DPI 漏洞规则格式"""
    try:
        name_elem = payload_filter.find('Name')
        zh_name_elem = payload_filter.find('ZhName')
        cve_cache_elem = payload_filter.find('CVECache')
        rule_xml_clob_elem = payload_filter.find('RuleXMLCLOB')
        ms_cache_elem = payload_filter.find('MSCache')

        # 解析额外透传出来的配置字段
        rule_date_elem = payload_filter.find('RuleDate')
        rule_req_elem = payload_filter.find('RuleRequirements')

        name = name_elem.text if name_elem is not None else ""
        zh_name = zh_name_elem.text if zh_name_elem is not None else name
        cve_id = cve_cache_elem.text if cve_cache_elem is not None else ""
        rule_content_encoded = rule_xml_clob_elem.text if rule_xml_clob_elem is not None else ""
        poc_link = ms_cache_elem.text if ms_cache_elem is not None and ms_cache_elem.text else ""

        excel_date = rule_date_elem.text if (rule_date_elem is not None and rule_date_elem.text) else ""
        excel_req = rule_req_elem.text if (rule_req_elem is not None and rule_req_elem.text) else ""

        vendor = extract_vendor_from_name(name)

        if rule_content_encoded:
            rule_content = decode_base64_content(rule_content_encoded)
        else:
            rule_content = ""

        number_str = f"{start_number:05d}"
        safe_vendor = sanitize_filename(vendor)
        output_filename = f"dpi_vul_2026{number_str}_{safe_vendor}.xml"
        output_path = os.path.join(output_dir, output_filename)

        # 根据是否存在填入默认值兜底
        current_date = excel_date if excel_date else datetime.now().strftime("%Y-%m-%d")
        requirements_value = excel_req if excel_req else "2026-KEV 常规增补"

        if poc_link:
            poc_value = poc_link.split()[0] if ' ' in poc_link else poc_link
        else:
            poc_value = f"https://github.com/smokeintheshell/{cve_id}/blob/main/exploit.py"

        comment_header = f"""<!--
rule_name: "{zh_name}"
author: "wr"
date: "{current_date}"
confidence: "5/5"
poc: "{poc_value}"
requirements: "{requirements_value}"
cvelist: "{cve_id}"
Remark: "无"
-->\n\n"""

        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(comment_header)
            f.write(rule_content)

        print(f"成功转换规则：{zh_name} -> {output_path}")
        return True

    except Exception as e:
        print(f"转换规则失败：{e}")
        return False


def split_intrusion_prevention_rules(input_file, output_dir, start_number=214):
    """
    拆分 Intrusion Prevention Rules XML 文件为单独的 DPI 规则文件。
    返回成功拆分的规则数量（失败返回 0）。
    """
    try:
        tree = ET.parse(input_file)
        root = tree.getroot()

        payload_filters = root.findall('.//PayloadFilter2')
        if not payload_filters:
            print(f"错误：在 {input_file} 中未找到 PayloadFilter2 元素")
            return 0

        print(f"找到 {len(payload_filters)} 个规则，开始拆分（起始编号: {start_number}）...")

        success_count = 0
        current_number = start_number

        for payload_filter in payload_filters:
            if convert_single_payload_filter(payload_filter, output_dir, current_number):
                success_count += 1
                current_number += 1

        print(f"\n拆分完成：成功 {success_count}/{len(payload_filters)} 个规则")
        return success_count

    except Exception as e:
        print(f"拆分文件失败 {input_file}: {e}")
        return 0


# ==================== PCAP 生成 ====================

def fix_http_payload(payload_text):
    """
    规范化 HTTP 报文，保证 Wireshark 能按 HTTP 正确解析（而非只显示 TCP 流）：

    1. 统一换行符为 \\r\\n；
    2. 头部与 body 以首个空行(\\r\\n\\r\\n)分界，头部确保以 \\r\\n\\r\\n 结束，
       且不再在 body 之后盲目补换行（旧版在 body 尾巴追加 \\r\\n\\r\\n，
       会被 Wireshark 当成下一条请求的起始字节，干扰解析）；
    3. 【关键】按 body 实际字节数校正 Content-Length：
       POC 从 Burp/文档复制后手改 body 而未同步 CL（如 CL=128 实际 104），
       Wireshark 会按错误的 CL 等待后续 TCP 分片重组，永远等不齐，
       导致请求只能显示为裸 TCP、无法 Follow HTTP Stream。
       - 原 CL 可信（>0 且不超过实际 body 长度）时，精确截取前 N 字节作为 body，
         顺带丢弃 Excel 粘贴带入的尾部换行杂质；
       - 原 CL 缺失/虚高/为 0 但实际有 body 时，剔除尾部换行后按真实长度重写 CL；
    4. 删除 Transfer-Encoding 头：单元格粘贴的是原始 body 而非 chunked 分块编码，
       保留 TE 会让 Wireshark 按 chunked 解析而失败（CL 与 TE 二选一）。
    """
    # 统一换行符
    temp = payload_text.replace('\r\n', '\n')
    fixed = temp.replace('\n', '\r\n')
    # 去掉整体首尾的空白换行（粘贴杂质），尾部终结符后面会统一重建
    fixed = fixed.strip('\r\n')

    # 分离头部与 body（以第一个空行为界，body 内部的空行不受影响）
    if '\r\n\r\n' in fixed:
        head, _, body = fixed.partition('\r\n\r\n')
    else:
        head, body = fixed, ''

    lines = head.split('\r\n')
    request_line = lines[0].strip()
    raw_headers = [l for l in lines[1:] if l.strip()]

    # 解析原始 Content-Length
    orig_cl = None
    for line in raw_headers:
        if line.lower().startswith('content-length:'):
            m = re.search(r'(\d+)', line)
            if m:
                orig_cl = int(m.group(1))
            break

    body_bytes_all = body.encode('utf-8')

    if orig_cl is not None and orig_cl > 0 and len(body_bytes_all) >= orig_cl:
        # 原 CL 可信：精确截取前 N 字节作为 body（自动丢弃尾部粘贴杂质），CL 保持不变
        real_body_bytes = body_bytes_all[:orig_cl]
    else:
        # 原 CL 缺失/虚高/为 0 但有 body：尾部换行视为粘贴杂质剔除，按真实长度重写 CL
        real_body_bytes = body_bytes_all.rstrip(b'\r\n')

    body_len = len(real_body_bytes)
    real_body = real_body_bytes.decode('utf-8')

    if orig_cl is not None and orig_cl != body_len:
        print(f"   [PCAP] 检测到 Content-Length({orig_cl}) 与报文实际 body 长度({body_len}) 不一致，"
              f"已按实际长度重写")

    # 重建头部：CL 按真实长度重写；删除 Transfer-Encoding
    new_headers = []
    has_cl = False
    for line in raw_headers:
        lower = line.lower()
        if lower.startswith('content-length:'):
            has_cl = True
            new_headers.append(f'Content-Length: {body_len}')
        elif lower.startswith('transfer-encoding:'):
            continue
        else:
            new_headers.append(line)

    # 有 body 但 POC 漏写 Content-Length 时自动补上
    if body_len > 0 and not has_cl:
        new_headers.append(f'Content-Length: {body_len}')

    result = request_line + '\r\n'
    if new_headers:
        result += '\r\n'.join(new_headers) + '\r\n'
    result += '\r\n'
    if body_len > 0:
        result += real_body

    return result


def create_pcap(vul_id, payload_text, output_dir=""):
    """根据漏洞编号和 POC 报文生成模拟攻击流量的 PCAP 文件"""
    if not SCAPY_AVAILABLE:
        print(f"   [PCAP] scapy 未安装，跳过 {vul_id} 的 PCAP 生成")
        return False

    payload_text = fix_http_payload(payload_text)
    payload_bytes = payload_text.encode('utf-8')

    # ── 网络五元组（取自全局配置） ──
    src_mac = globals().get('PCAP_SRC_MAC', "C0:35:32:62:9F:87")
    dst_mac = globals().get('PCAP_DST_MAC', "3c:c7:86:38:3f:63")
    src_ip  = globals().get('PCAP_SRC_IP', "10.28.194.124")
    dst_ip  = globals().get('PCAP_DST_IP', "10.22.16.77")
    sport   = globals().get('PCAP_SPORT', 45678)
    dport   = globals().get('PCAP_DPORT', 8088)

    # 随机化初始序列号，模拟真实情况
    seq_c = random.randint(1000000, 2000000)
    seq_s = random.randint(1000000, 2000000)

    packets = []
    curr_time = time.time()

    def add_pkt(pkt, delay=0.001):
        nonlocal curr_time
        curr_time += delay + random.uniform(0.0001, 0.001)
        pkt.time = curr_time
        packets.append(pkt)

    # 基础层
    base_c2s = Ether(src=src_mac, dst=dst_mac) / IP(src=src_ip, dst=dst_ip)
    base_s2c = Ether(src=dst_mac, dst=src_mac) / IP(src=dst_ip, dst=src_ip)

    # ─────────────────────────────────────────────
    # 1. TCP 三次握手 (加入常用 TCP 选项)
    # ─────────────────────────────────────────────
    tcp_options = [('MSS', 1460), ('NOP', None), ('WScale', 7), ('SAckOK', b'')]

    # SYN
    add_pkt(base_c2s / TCP(sport=sport, dport=dport, flags="S", seq=seq_c, options=tcp_options))
    # SYN/ACK
    add_pkt(base_s2c / TCP(sport=dport, dport=sport, flags="SA", seq=seq_s, ack=seq_c + 1, options=tcp_options))
    # ACK
    add_pkt(base_c2s / TCP(sport=sport, dport=dport, flags="A", seq=seq_c + 1, ack=seq_s + 1))

    sc = seq_c + 1
    ss = seq_s + 1

    # ─────────────────────────────────────────────
    # 2. 发送 HTTP Request (POC)
    # ─────────────────────────────────────────────
    # 增加 window 大小模拟真实客户端
    add_pkt(base_c2s / TCP(sport=sport, dport=dport, flags="PA", seq=sc, ack=ss, window=8192) / Raw(load=payload_bytes))
    sc += len(payload_bytes)

    # ─────────────────────────────────────────────
    # 3. 服务端响应 (合并 ACK 和 Response)
    # ─────────────────────────────────────────────
    # 优化：通常服务器会在同一个包里 ACK 请求并返回数据
    response_text = (
        "HTTP/1.1 200 OK\r\n"
        "Server: nginx/1.18.0\r\n"
        "Content-Length: 0\r\n"
        "Connection: close\r\n"
        "\r\n"
    )
    res_bytes = response_text.encode('utf-8')
    add_pkt(base_s2c / TCP(sport=dport, dport=sport, flags="PA", seq=ss, ack=sc, window=8192) / Raw(load=res_bytes))
    ss += len(res_bytes)

    # ─────────────────────────────────────────────
    # 4. 四次挥手 (更加标准的断开流程)
    # ─────────────────────────────────────────────
    # 客户端 ACK 响应
    add_pkt(base_c2s / TCP(sport=sport, dport=dport, flags="A", seq=sc, ack=ss))

    # 服务端发起 FIN (模拟 Connection: close)
    add_pkt(base_s2c / TCP(sport=dport, dport=sport, flags="FA", seq=ss, ack=sc))
    # 客户端响应 FIN/ACK
    add_pkt(base_c2s / TCP(sport=sport, dport=dport, flags="FA", seq=sc, ack=ss + 1))
    # 服务端最后 ACK
    add_pkt(base_s2c / TCP(sport=dport, dport=sport, flags="A", seq=ss + 1, ack=sc + 1))

    # 保存文件
    safe_name = "".join(c for c in str(vul_id) if c not in r'\/:*?"<>|').strip()
    output_file = f"{safe_name}.attack.pcap"
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
        output_file = os.path.join(output_dir, output_file)
    wrpcap(output_file, packets)
    print(f"   [PCAP] 已生成: {output_file} ({len(payload_bytes)} bytes payload)")
    return True


# ==================== 规则编号持久化与交互 ====================

def load_start_number():
    """从编号记录文件读取本次拆分的起始编号；文件不存在/损坏时使用默认值"""
    default = globals().get('DEFAULT_START_NUMBER', 214)
    number_file = globals().get('RULE_NUMBER_FILE', 'rule_number.ini')
    try:
        if os.path.exists(number_file):
            with open(number_file, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line.startswith('start_number'):
                        _, _, value = line.partition('=')
                        value = value.strip()
                        if value.isdigit():
                            return int(value)
    except Exception as e:
        print(f"[编号] 读取编号记录文件失败：{e}，使用默认起始编号 {default}")
    return default


def save_start_number(number):
    """将下次起始编号写入编号记录文件"""
    number_file = globals().get('RULE_NUMBER_FILE', 'rule_number.ini')
    try:
        with open(number_file, 'w', encoding='utf-8') as f:
            f.write("# DPI 规则编号记录（由脚本自动维护，请勿手工修改）\n")
            f.write(f"start_number = {number}\n")
        print(f"[编号] 已将下次起始编号 {number} 写入 {number_file}")
        return True
    except Exception as e:
        print(f"[编号] 写入编号记录文件失败：{e}")
        return False


def ask_update_start_number(current_start, next_number):
    """
    输出完毕后交互询问是否更新 start_number：
      y -> 将 next_number 持久化到编号记录文件（下次运行生效）
      n -> 不更新，编号记录保持不变
    """
    print("\n" + "=" * 60)
    print(f"[编号] 本次规则编号范围: {current_start:05d} ~ {next_number - 1:05d}")
    print(f"[编号] 更新后下次起始编号: {next_number}")
    while True:
        try:
            choice = input("[交互] 是否更新 start_number 编号？(y/n): ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\n[编号] 非交互环境或用户中断，编号未更新")
            return False
        if choice in ('y', 'yes'):
            return save_start_number(next_number)
        if choice in ('n', 'no'):
            print("[编号] 已选择不更新，start_number 保持不变")
            return False
        print("[编号] 输入无效，请输入 y 或 n")


# ==================== 主流程 ====================

def main():
    """主函数"""
    excel_path = "rules.xlsx"

    if len(sys.argv) >= 2:
        excel_path = sys.argv[1]

    if not os.path.exists(excel_path):
        print(f"错误：找不到文件 {excel_path}")
        print("用法：python rules_create.py [excel_file]")
        return

    # 准备输出目录：规则 XML -> 规则文件/，攻击 PCAP -> pcap文件/
    rules_output_dir = globals().get('RULES_OUTPUT_DIR', '规则文件')
    pcap_output_dir = globals().get('PCAP_OUTPUT_DIR', 'pcap文件')
    os.makedirs(rules_output_dir, exist_ok=True)

    print(f"正在读取文件：{excel_path}")
    vulnerabilities = read_excel_file(excel_path)

    if not vulnerabilities:
        print("错误：Excel 文件中没有找到有效的漏洞数据")
        return

    print(f"找到 {len(vulnerabilities)} 个漏洞条目")

    vulnerabilities_data = []

    for vul_id, rule_content, poc_link, poc_payload, date_val, req_val in vulnerabilities:
        print(f"\n正在处理漏洞: {vul_id} ...")

        vul_info = None
        mcp_tried = False

        # 0. AVE 等公司内部编号：CNNVD 未收录（且按关键字搜索会误匹配同名厂商漏洞），
        #    优先调用公司 MCP 服务器查询
        if vul_id.upper().startswith('AVE-'):
            print(f" - 检测到 AVE 内部编号，优先调用公司 MCP 服务器...")
            vul_info = get_vulnerability_info_from_mcp(vul_id)
            mcp_tried = True

        # 1. 尝试 CNNVD 官方接口
        if vul_info is None:
            print(f" - 尝试 CNNVD 接口...")
            vul_info = get_vulnerability_info_from_api_enhanced(vul_id)

        # 2. CNNVD 获取失败，其次从公司 TIP 系统获取
        if vul_info is None:
            print(f" - CNNVD 未查到 {vul_id} 的信息，尝试 TIP 系统接口...")
            vul_info = get_vulnerability_info_from_tip_api(vul_id)

        # 3. TIP 也失败时，MCP 兜底（非 AVE 编号在前面未走 MCP 的情况）
        if vul_info is None and not mcp_tried:
            print(f" - 尝试公司 MCP 服务器...")
            vul_info = get_vulnerability_info_from_mcp(vul_id)

        # 4. 彻底查不到，走兜底默认占位数据（防崩溃）
        if vul_info is None:
            print(f" - API 均获取失败，使用默认占位数据兜底：{vul_id}")
            vul_info = get_default_vulnerability_info(vul_id)
        else:
            print(f" - 信息获取成功：{vul_info.get('zh_name')}")

        # 5. Excel 未填 POC 链接时，尝试使用 API 返回的 POC 链接（TIP/MCP 数据自带 pocs 字段）
        if not poc_link and vul_info.get("poc_link"):
            poc_link = vul_info["poc_link"]
            print(f" - 使用 API 返回的 POC 链接：{poc_link}")

        output_xml_path = os.path.join(rules_output_dir, f"{vul_id}.xml")
        generate_individual_xml(vul_info, vul_id, rule_content, poc_link, date_val, req_val, output_xml_path)

        # 6. 若 Excel 的 POC 报文列有内容，生成攻击流量 PCAP
        if poc_payload:
            if _looks_like_url(poc_payload) and not _looks_like_http_request(poc_payload):
                print(f" - [PCAP] POC 列内容疑似链接而非报文，已跳过 PCAP 生成")
            else:
                create_pcap(vul_id, poc_payload, output_dir=pcap_output_dir)

        vulnerabilities_data.append((vul_info, vul_id, rule_content, poc_link, date_val, req_val))

    combined_output_path = os.path.join(rules_output_dir, "Intrusion_Prevention_Rules.xml")
    generate_combined_xml(vulnerabilities_data, combined_output_path)

    # 从编号记录文件读取本次起始编号，拆分总 XML 到规则文件目录
    start_number = load_start_number()
    print(f"\n正在将 {combined_output_path} 拆分为 DPI 漏洞规则文件...")
    success_count = split_intrusion_prevention_rules(combined_output_path, rules_output_dir, start_number=start_number)

    print(f"\n全部输出完成：")
    print(f"  - 规则文件目录: {os.path.abspath(rules_output_dir)}")
    print(f"  - PCAP 文件目录: {os.path.abspath(pcap_output_dir)}")

    # 输出完毕后交互询问是否更新 start_number（y 更新 / n 不更新）
    if success_count > 0:
        next_number = start_number + success_count
        ask_update_start_number(start_number, next_number)
    else:
        print("\n[编号] 本次未成功拆分任何规则，start_number 保持不变")


if __name__ == "__main__":
    main()