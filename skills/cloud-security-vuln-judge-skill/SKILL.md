---
name: cloud-security-vuln-judge-skill
description: Judge CVE/AVE/CNVD/CNNVD admissibility for Cloud Workload Security rules — virtual-patch (DPI) and vuln-scan addability, P0-P3 priority via Threat + Ruleability model, standard report and allow/deny list update. Also covers 周报高危TOP10覆盖情况研判与回填（judge-sync：周报文档覆盖情况表 + 多维表格明细）. Use when user asks to judge/assess a vuln ID, asks 能否加规则/虚拟补丁/漏洞扫描/是否收录, or wants a 漏洞研判报告 or 周报研判/覆盖情况表回填, even if phrased without explicit engine names.
license: MIT
compatibility: Requires network for EPSS/KEVin/search fallback; optional AsiaInfo vuln-DB MCP tool and lark-cli (bitable scopes) for internal intel
metadata:
  author: asiainfo-sec
  version: "2.6.0"
---

# 云安全漏洞规则准入研判（cloud-security-vuln-judge-skill）
> **全局铁律（先读）**：执行前必须读 `<项目根>\技能全局约束.md`；与本文件冲突时以全局约束为准。

## 第 0 步｜本地情报库优先（2026-12-11 用户定）

研判前先查本地情报库（离线 SQLite，0 网络、毫秒级）：
`python <项目根>/launcher/scripts/intel_query.py --cve <编号>`，或直接调 worker 工具 `local_intel_query`。

- **命中**：描述 / CVSS / CWE / KEV / exploitdb / metasploit / nuclei / GitHub PoC，以及**本地 POC 文件路径**，直接作为事实源，报告注明「来源：本地情报库」；
- 本地已给 POC 文件路径的，直接 `read_file` 读原文，**不要再联网抓同一份 POC**；
- **未命中或字段缺失**，再走 TIP / MCP / NVD / 公开源；
- 冲突时：本地库是快照，以官方最新通告 / 补丁 diff 为准，并在报告里写明冲突与采信理由；
- worker 在 judge / judge1 / kf_judge 步已把「本地情报库命中」摘要**自动注入 user prompt**，看到摘要就不要再重复查库。


研判 CVE/AVE/CNVD/CNNVD 漏洞能否增补虚拟补丁或漏洞扫描规则，评定优先级，输出标准报告，并在用户确认后维护软件黑白名单。

## When to use / 何时使用

Use this skill when the user wants a rule-admissibility judgement for a vulnerability ID.

- 用户给出一个或多个编号（`CVE-20xx-xxxxx` / `AVE-xxxx` / `CNVD-20xx-xxxxx` / `CNNVD-xxxxxx`）并要求 `研判 / 能否加规则 / 虚拟补丁是否可加 / 漏洞扫描是否可加 / 是否收录 / 评优先级 / 出研判报告`。
- 即使用户未说“虚拟补丁/漏洞扫描”、仅说“看看这个漏洞要不要加规则”“评一下 P0 还是 P1”，也应触发。
- 批量研判（一次多个编号）同样适用，按模板逐行输出。
- 周报模式（judge-sync）：用户给出周报文档链接/要求「周报研判」「覆盖情况表」「TOP10 覆盖情况回填」时，
  走下方 **§ 周报研判落表（judge-sync 模式）**，产物是周报表格 + 多维表格行，不是研判报告 md。

## When NOT to use / 何时不使用

- 仅查询漏洞详情（描述、CVSS、POC）而不做规则增补判断时，不使用本 skill（仅调用查询工具或 web 搜索即可）。
- 目标是纯客户端、浏览器插件、网络设备、工控/固件、云端 SaaS 等非云主机安全场景时，仍可触发做“不可增补”研判，但不要强行给出可增补结论（按黑白名单直接判否）。
- 用户要求的是写 jar 检测脚本（`vuls.py`）时，用 `writing-jar-vuln-checkers`；要求追加应急知识库 xls 时，用 `vul-xls-append`。

## Prerequisites / 前置条件

- 情报按优先级降级查询（详见下表）：上一级不可用或结果不足再降级；关键结论可交叉验证。
- 亚信威胁情报 API Key **必须**来自环境变量 `ASIAINFO_TI_API_KEY`，禁止把 Key 写进报告、脚本或对话引用之外的任何文件。本 skill 历史版本曾内嵌演示 Key，已废止，一律以环境变量为准。
- `lark-cli` 与亚信漏洞库 MCP 工具为可选：无此环境时直接降级到 EPSS / KEVin / 联网搜索，并在报告中注明数据来源与 Confidence 降级。
- KEVin 限速 2 请求/秒，超限封禁 1 小时：批量研判时在请求间 `sleep`，命中即停，不要轮询。

## Available resources / 可用资源（渐进披露）

- **`references/vuln_evaluation_standards.md`** — 准入与优先级判定规则（黑白名单 → 已有规则 → POC/虚拟补丁 → 漏洞扫描 → Threat + Ruleability + Override）。**仅在第 2 步开始研判时加载**，不要在情报检索阶段预读。
- **`references/INTEL_SOURCES.md`** — 7 级情报源的完整调用方式（含飞书 Predict 预警群聊、多维表格搜索的 `lark-cli` 命令与所需 scope）。**仅在第 1 步遇到对应场景（重大应急 / HW）时按需查阅**，其余情况看 SKILL.md 下表即可。
- **`references/software_lists.json`** — 软件黑白名单（`blacklist` / `whitelist`，`scope: vp|scan|both`）。**仅在第 2 步名单匹配与第 4 步自进化时加载**，大小写不敏感按 `n` / `alias` 匹配。
- **`scripts/validate_lists.py`** — 黑白名单 JSON 校验脚本（键名、`scope` 取值、日期格式、重名检查）。第 4 步写入后必须运行。
- **`references/weekly_report_sync.md`** — 周报研判落表（judge-sync）完整口径：两个落点角色差异、覆盖判定双源、周报表格定位与硬边界、多维表格逐列填写规则、下次发版日期推算、命令速查、实战坑。**本地扩展参考（可选），服务器部署可不包含**；本节正文已含全部硬口径。

## Workflow Checklist / 执行清单

```text
# 单条/批量研判
- [ ] Step 1: 按情报源优先级检索（MCP/API → EPSS → KEVin → 飞书情报 → 联网搜索），记录每个字段的数据来源
- [ ] Step 2: 加载 references/vuln_evaluation_standards.md，按顺序研判（名单 → 已有规则 → POC/虚拟补丁 → 漏洞扫描 → Threat+Ruleability+Override）
- [ ] Step 3: 在当前工作目录生成研判报告（严格按模板，不写入 skill 目录）
- [ ] Step 4: 对照 software_lists.json 提出自进化建议，用户逐条确认后写入并运行校验脚本
- [ ] Step 5: 汇报结论（可增补/不可增补、P0-P3、推荐引擎、Confidence），C 级 P0 必须提示人工复核

# 周报模式（judge-sync）
- [ ] J1: 读周报文档，抽出高危 TOP10 的 CVE 清单（含名称、优先级、出现顺序）
- [ ] J2: 逐条查「规则覆盖情况表」三个 sheet（32s1wX/kIqDC3/3qMXRb）+ TIP static 判定是否已覆盖（记录规则编号 + 发版日期），两源交叉验证，冲突以覆盖情况表为准
- [ ] J3: 逐条给出 DPI 维度结论（可写/不可写 + 原因）与扫描维度结论（满足增补/不满足 + 原因）
- [ ] J4: 回填周报第 5 节「往期漏洞加固建议」第二张表 —— 只动这张表，其余零改动
- [ ] J5: 多维表格按逐列口径写入/更新当期行（一个 CVE 一行），--dry-run 后正式写、再回读校验
- [ ] J6: 输出交付说明（改了什么、按什么口径、下次发版日期），并落盘口径档案
```

## Steps / 详细步骤

### 1. 情报检索

| 优先级 | 来源 | 用法 |
| :--- | :--- | :--- |
| 1 | 亚信漏洞库查询 MCP | 首选。工具 `query_vulnerability_by_id`，参数 `id`（如 `CVE-2025-33073`）。优先取 `epss`、`epss_percentile`、`cvss`、KEV 相关字段、`poc_exist`、`is_in_wild`、`rule_details_v1.static` |
| 1.5 | 规则覆盖情况表（飞书 sheet） | **覆盖判定直接查这里**：《亚信安全规则研发组-DS漏洞规则覆盖情况》`ZTEpsiz8AhPV41tdOglczmPOn8c`，sheet `32s1wX`(DPI自定义)/`kIqDC3`(DPI趋势)/`3qMXRb`(漏洞扫描)/`6QNDLi`(说明·增补范围)。用法见「§周报研判落表」 |
| 2 | 亚信威胁情报 API | `GET https://api.tip.asiainfo-sec.com/ti_platform/api/v1/vuln/query?id={编号}`；Header `X-API-KEY: $ASIAINFO_TI_API_KEY`。无环境变量时跳过并注明 |
| 3 | FIRST EPSS | `GET https://api.first.org/data/v1/epss?cve={CVE编号}` 取 `epss`（probability）、`percentile`、`date`。仅在亚信源无 EPSS 时调用 |
| 4 | KEVin（CISA KEV） | `GET https://kevin.gtfkd.com/kev/exists?cve={CVE编号}`。限速 2 请求/秒 |
| 5 | KEVin 勒索利用 | `GET https://kevin.gtfkd.com/kev?filter=ransomware` 检查目标 CVE 是否在列表中；未命中可用 `{CVE编号} ransomware` 联网搜索兜底 |
| 6 | 飞书情报 | **重大应急**查 Predict 预警群聊，**HW 情报**查 HW 漏洞情报多维表格。完整命令见 `references/INTEL_SOURCES.md`；命中即为 P0 判定依据 |
| 7 | 联网搜索 | 兜底：漏洞描述、CVSS、影响软件、POC 链接可用性验证、原理分析、EPSS/KEV 补充 |

需采集：漏洞描述、CVSS 评分/向量、EPSS（probability/percentile/date）、KEV 状态、影响软件、攻击协议、`poc_exist`、`rule_details_v1.static`、POC/参考链接。每字段记录来源，用于第 2 步的 Data Confidence 评级。

### 2. 增补研判

此时再加载 `references/vuln_evaluation_standards.md`，严格按其顺序执行：黑白名单匹配 → 已有规则判定 → POC/虚拟补丁增补 → 漏洞扫描增补 → **Threat Score + Ruleability 优先级评定**（KEV/PoC/EPSS/CVSS 四模块、5 维 Ruleability、6 条 Override Rules，输出 `base_priority`、`forced_priority`、`final_priority`、`recommended_engine`、`route_required`、`reason_codes`、`data_confidence`）。

### 3. 输出报告

在**当前工作目录**（用户任务目录，绝不是 skill 目录）生成 `漏洞研判报告-YYYY-MM-DD-HH-MM-SS.md`，严格按下节模板填写。批量研判时汇总表每漏洞一行，P0/P1 清单仅列 P0/P1。

### 4. 名单自进化

研判完成后逐软件对照 `references/software_lists.json`（`<skill-root>` 为本 skill 目录，Agent 运行时自动解析）：

- 判定“不可增补”且对应维度未被黑名单覆盖 → 建议加入黑名单。
- 判定“可增补/已有规则”且不在白名单 → 建议加入白名单。

须征询并等待用户明确确认（“确认”/“同意”/“是”等）后才写入，条目格式：

`{"n":"软件名","scope":"vp|scan|both","cat":"分类","r":"原因","d":"YYYY-MM-DD","s":"来源漏洞编号"}`，别名可选 `alias`，同时更新 `meta.updated` 为当日。写入后必须运行：

```bash
python <skill-root>/scripts/validate_lists.py <skill-root>/references/software_lists.json
```

## 周报研判落表（judge-sync 模式）

把周报高危 TOP10 的研判结论落到两处，**两处口径不同、绝不互相复制**。本地更细的命令与坑清单见
`references/weekly_report_sync.md`（可选，不存在时以本节为准），此处保留必须记住的硬结论。

### 两个落点

| 落点 | 读者 | 口径 |
| :--- | :--- | :--- |
| 周报文档第 5 节第二张表 | 周报读者 | 只写结论：已覆盖写覆盖 + 版本；未覆盖写原因 + 预计版本；**DS 与扫描都未覆盖且不满足增补的不写进表** |
| 多维表格 `tblqZ5QffIhowMoU` | 研发/评审 | 一个 CVE 一行，全量明细（含满足增补的研发待办），跨期长表只增当期行 |

### WTI 周报「往期漏洞加固建议」填表口径（2026-11-27 定，第 47 期实测）

WTI《安全威胁情报周报》第 5 节有**两张表，分工不同**：

| 表 | 列 | 谁填 |
| :--- | :--- | :--- |
| 流量规则表（3 列） | `漏洞名称 / CVE编号 / 流量规则` | **TDA 侧填**，DS 侧不动、不补 |
| DS 覆盖表（6 列） | `漏洞名称 / CVE 编号 / dpi规则状态 / dpi规则支持的版本 / 漏洞扫描规则状态 / 漏洞扫描规则支持的版本` | **DS 侧填** |

**6 列表格式（硬约束，违反即返工）**：

1. **内容必须是「上一期 WTI」的热点项**，不是本期 WTI 第 1 节的热点。做法：打开上一期 WTI，取第 1 节热点表的 CVE 清单 → 逐条查覆盖表三表 → 填状态。第 47 期曾把本期 VMware/Mitel/Drupal/PHP 填进往期表，整表内容作废。
2. **取消标题行属性，但保留第一行结构**：不要 `<thead>`/`<th>`；第一行是 `tbody` 内**普通 `<td>` 单元格**，内容为六列列名。往期第 45/46 期都是这个结构。
3. **状态口径**：
   - 已覆盖 → `已覆盖` + 实际发版日期（如 `2026.11.26`）
   - 未覆盖但可增补 → `预计YYYY.MM.DD版本支持` + `暂无`（日期取下一个周四）
   - 评估后不支持 → `不在支持范围` + `暂无`
   - DS 与扫描都未覆盖且不满足增补 → **不写进表**
4. **替换后 block id 会变**：`block_replace` 后用内容关键字重新定位，不要复用旧 id；替换失败先 `docs +fetch` 查新 id。
5. 3 列流量规则表空着是 TDA 侧责任，DS 侧不要代填（第 47 期实测口径）。

### 覆盖判定的权威源（两个源，交叉验证）

**源 A（首选）：《亚信安全规则研发组-DS漏洞规则覆盖情况》**
`spreadsheet_token=ZTEpsiz8AhPV41tdOglczmPOn8c`（wiki 节点 `LFMHwySeOiuwLHkOonMcJ5LXn8f`，需先 `wiki +node-get` 换 `obj_token`）：

| `sheet_id` | 名称 | 覆盖维度 | 关键列 |
| :--- | :--- | :--- | :--- |
| `32s1wX` | dpi—自定义规则 | DPI 虚拟补丁 | F=`cve`，G=`rule-ver`，H=`Create-Rule-Time` |
| `kIqDC3` | dpi-趋势规则 | DPI 虚拟补丁 | F=`cvecacheclob`，G=`Dsru-Version`，H=`Release Date` |
| `3qMXRb` | 漏洞扫描规则 | 漏洞扫描 | A=`漏洞编号`，C=`最新修改版本号`，D=`规则生产时间` |
| `6QNDLi` | 说明 | **增补范围口径原文，判定前必读** | — |

查法：`sheets +cells-search --sheet-id <sid> --find <CVE>` 取 `data.matches[].address`，再
`sheets +csv-get --range <命中行>` 读版本与时间。三个 sheet 各查一遍。

**源 B：TIP** `data.rule_details_v1.static[]`（`type`/`details`/`release_time`/`release_version`）。

判定：两源一致直接落结论；**冲突以覆盖情况表为准**（研发组台账，TIP 可能未同步）并标注；
两源都查不到＝未覆盖。对外版本统一 `YYYY.MM.DD`。
Windows 系统漏洞以 KB 补丁展示、不关联 CVE ⇒ 那两个 sheet 查不到属正常，回落到 `3qMXRb` + TIP。

### 多维表格逐列口径（核心）

| 场景 | 漏洞扫描是否覆盖 | 漏洞扫描状态 | 漏洞扫描规则状态（原因） | 漏洞扫描规则支持的版本 |
| :--- | :---: | :---: | :--- | :--- |
| 扫描**已覆盖** | `是` | 留空 | **留空** | 实际发版日期 `2026.10.22` |
| 扫描**未覆盖但满足增补** | `否` | 留空 | **写具体原因** | `预计YYYY.MM.DD版本`（如 `预计2026.11.26版本`） |
| 扫描**不可增补**（范围外/黑名单/无 POC） | `否` | 留空 | **写不支持理由** | `暂无` |

- 「不收录类型」（网络设备/终端软件/浏览器插件/工控固件）和黑名单 scope=both 的软件，**扫描维度同样判否**，版本写 `暂无`，不写预计日期。

- `DS是否支持` **以 DS 研判结论为准**，未覆盖就填 `否`，**不能因为扫描可增补就填「是」**。
- `dpi规则状态` / `dpi规则支持的版本` 同口径：未覆盖但满足增补 → 版本写 `预计YYYY.MM.DD版本`；
  DPI 不可写 → `不满足` + `暂无`。
- **原因必须具体，参考往期口径**。禁止写 `满足增补`、`满足增补，未发版`、`可增补` 这类空话：
  - 满足：`开源免费服务端组件，NGINX 修复版本可判定，可增补扫描规则`
  - **硬性规定（2026-11-30）：扫描可增补必须以「真实环境部署 + 真实执行器验证」为前提；仿真端点、HTTP stub、WSL 夹具、只起 version.json 的假目标都不算真实环境。**
  - **商业闭源且无法真实部署 → `scan_addable=false`，不进入扫描开发流程（route 不插 scan 泳道），原因写「商业软件暂不支持」。**
  - 不满足：`商业软件暂不支持` / `终端软件暂不支持` / `容器化应用暂不支持` / `网络设备，不在收录范围` /
    `无有效 POC 信息，无法提取流量特征` / `环境部署需要 GPU/ROCm，目前没有合适的环境能够安装`
- 一个 CVE 一行；同组同步发布的多条 CVE 也各占一行，漏洞名称复用同名。
- 只增改当期行，不碰往期行、不碰用户手工改过的行（用户改过的版本才是对的）。

### 下次发版日期

每周四发版，**本期发版日当天已消耗**，下次发版日 = 下一个周四。
例：本期 `2026.11.19` → 写 `预计2026.11.26版本`。

### 注意事项（违反即返工）

1. **周报文档除第 5 节第二张表外，任何内容一律不许改**——包括「行动建议」段落、空表格、加粗、标题层级。
   历史事故：把「行动建议」并入列表 3 次 + 删空表格，被 `docs +history-revert` 回滚。
2. `block_replace` 会重建 block，`block-id` 每次都变 ⇒ 二次编辑前必须重新 `+fetch` 定位。
3. `+record-batch-update` **不校验 record_id 是否存在**，写错不报错 ⇒ 写完必须 `+record-list` 回读核对。
4. select 字段值是数组 `["是"]`，text 是字符串，清空用 `null`；写错的 select 值会新建选项污染表。
5. flag 别写错：`docs +fetch --doc`（不是 `--document-id`）；base 族是 `--base-token`（不是 `--app-token`）。
6. 飞书返回 JSON 处理、中文 payload 生成一律走 Python（PowerShell 5.1 无三元且默认按 ANSI 读 UTF-8，会乱码）。
7. 多维表格 ndjson 字段在**顶层**、key 带尾随 `\n`（`"CVE 编号\n"`）。
8. 步骤必须真产出并登记产物，只读资料不算完成（引擎会把「done 但无产物」强制判 failed）。

## 研判报告模板

```markdown
# 漏洞规则增补研判报告

## 一、漏洞研判汇总表

| 漏洞编号 | 影响软件 | 攻击向量 | EPSS | POC链接 | 虚拟补丁是否可增补 | 虚拟补丁增补说明 | 漏洞原理简析 | DPI参考特征 | 漏洞扫描是否可增补 | 漏洞扫描增补原因 | Threat | Ruleability | 优先级 | Recommended Engine | Reason Codes | Confidence |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| `[编号]` | `[软件]` | `CVSS向量` | `[prob / percentile]` | `[POC链接/无]` | `[是/否]` | `[原因（已有规则/不可增补原因）]` | `[漏洞原理]` | `[特征/-]` | `[是/否]` | `[原因（已有规则/不可增补原因）]` | `[T/75]` | `[R/25]` | `[P0/P1/P2/P3]` | `[DPI/IOA/YARA/Memory/ROUTE]` | `[CISA_KEV,...]` | `[A/B/C]` |

## 二、优先级清单

| 优先级 | 漏洞编号 | 影响软件 | 触发条件说明 |
| :--- | :--- | :--- | :--- |
| P0 | `[编号]` | `[软件]` | `[命中条件简述]` |
| P1 | `[编号]` | `[软件]` | `[命中条件简述]` |

仅列出 P0/P1 漏洞；P2/P3 不列入。

## 三、已有规则防御建议

| 漏洞编号 | 规则类型 | 关联规则编号 | 备注说明 |
| :--- | :--- | :--- | :--- |
| `[编号]` | `[虚拟补丁-趋势/虚拟补丁-自定义/漏洞扫描]` | `[规则编号]` | `[配置建议]` |

## 四、研判结果数据统计

> **研判漏洞总数**：`[ N ]` 个
>
> | 研判维度 | 可增补 | 不可增补 | P0 | P1 | P2 | P3 |
> | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
> | **虚拟补丁** | `[ 0 ]` | `[ 0 ]` | `[ 0 ]` | `[ 0 ]` | `[ 0 ]` | `[ 0 ]` |
> | **漏洞扫描** | `[ 0 ]` | `[ 0 ]` | `[ 0 ]` | `[ 0 ]` | `[ 0 ]` | `[ 0 ]` |
```

模板填写说明（不写入报告正文）：

- **EPSS**：格式 `probability (percentile)`，如 `0.42 (0.95)`；无数据填 `-`。仅 probability 参与计分，percentile 只做同分排序。
- **POC链接**：填入满足 POC 条件的链接，多个用英文逗号分隔，无填“无”。
- **漏洞原理简析**：成因 → 利用前提 → 攻击路径与关键步骤，一段话。
- **DPI参考特征**：可提取的明文流量特征，不可增补时填 `-`。
- **Threat**：`threat_score/75`，由 KEV + PoC + EPSS + CVSS 组成。
- **Ruleability**：`ruleability_score/25`，取当前推荐引擎的 Ruleability；若 `route_required = true`，填 `ROUTE`。
- **优先级**：按 `final_priority` 输出，取值 P0/P1/P2/P3（WATCH）。Override Rules 产生的 `forced_priority` 优先于 `base_priority`。
- **Recommended Engine**：推荐规则研发引擎（DPI / IOA / YARA / Memory / ROUTE / 多个候选）。
- **Reason Codes**：触发 P0/P1/ROUTE 的关键 reason code，如 `CISA_KEV`、`PREAUTH_NETWORK_RCE`、`HIGH_RULEABILITY` 等。
- **Confidence**：Data Confidence 等级 A/B/C；C 级且 P0 须进入人工复核队列，并在汇报时明确提示。
- **优先级清单**：汇总 P0/P1 漏洞及命中条件，P0标红，P1标黄；无则填“无”，P2/P3 不列。
- 规则情况、增补说明等列按 references 判定结果填写，不可增补须注明具体原因。

## Gotchas / 陷阱与约束

- **API Key 硬编码**：绝不把 `X-API-KEY` 的真实值写入报告、脚本、JSON 或示例命令；统一读 `ASIAINFO_TI_API_KEY`，缺失则降级并注明。
- **KEVin 限速**：2 请求/秒，超限封禁 1 小时。批量研判必须串行 + 间隔，不要并发压测；`exists` 未命中不代表无利用，需结合勒索列表与搜索交叉验证。
- **EPSS 误用**：只有 probability 计分，percentile 不重复计分；新漏洞 Cold Start 不得仅因 EPSS 低而压级（见 standards §7.9 Override 6）。
- **POC 推断**：`poc_exist` 缺失时不得直接判无，需按 standards §四（利用库域名 / 关键词 / 流量特征）推断并联网补充检索；POC 仅有加密流量且无明文时，虚拟补丁仍判不可增补。
- **报告落盘位置**：写用户当前工作目录，文件名时间戳取研判时刻（`YYYY-MM-DD-HH-MM-SS`）；禁止写入 skill 目录或覆盖历史报告。
- **名单 scope 语义**：`vp`=仅虚拟补丁维度、`scan`=仅漏洞扫描维度、`both`=两维度。命中黑名单但 scope 不覆盖当前维度时，该维度继续研判。
- **Ruleability ≤ 7 必须 ROUTE**：即便 KEV/CVSS/EPSS 再高，也不得强行推荐当前引擎（见 standards §7.9 Override 5），应给出其他 Detection Layer 建议。
- **周报文档是别人的稿子**：judge-sync 模式下只许改第 5 节第二张表，「格式修复」不是本 skill 的活。
  看到「行动建议」段落没并进列表、看到空表格，都**不许动**——那是周报主编的内容。
- **覆盖 ≠ 可增补**：`static` 已有规则＝覆盖；有 POC 且能写规则＝可增补。两者不能混用：
  已覆盖的要写规则编号和发版日期，可增补的要写预计版本，绝不能互相顶替。
- **DPI 与扫描结论独立**：DPI 不可写（二进制协议、加密面、配置强依赖）不代表扫描不可做；
  同样扫描不可做也不代表 DPI 不可写。两个维度分别判定、分别落列。
- **状态列不是垃圾桶**：`满足增补`、`可增补`、`未发版` 这类词读者拿不到任何信息，
  必须写「为什么能满足（版本可判定的依据）」或「为什么不满足（具体限制）」。

## Validation / 校验

1. 报告完整性：汇总表 16 列齐全，无 `[编号]` 残留占位；P0/P1 清单与汇总表优先级一致；统计行数字与行数一致。
2. 评分可复算：`Threat/75 + Ruleability/25 = Priority Score` 与 `base/forced/final priority` 链条可在 standards §7 中复算；`route_required=true` 时 Ruleability 列填 `ROUTE`。
3. 名单写入后：`python <skill-root>/scripts/validate_lists.py` 退出码为 0，且 `meta.updated` 已更新为当日。
4. 无密钥泄漏：报告与新增 JSON 条目中不含 `X-API-KEY` 真实值。
5. 周报模式：文档只动第二张表（对比 revision/diff 确认其余零改动）；表内无「都未覆盖且不满足」的漏洞；
   已覆盖行状态列空、未覆盖行状态列为具体原因、版本列统一 `预计YYYY.MM.DD版本`；
   多维表格已 `+record-list` 回读核对 `漏洞扫描是否覆盖` / 版本 / 原因三列。

## 约束

- 绝不修改/删除黑白名单已有条目；每个新增条目须单独征询确认，禁止批量默认写入。
- 不可增补必须注明具体原因（已有规则编号 / 黑名单原因 / 不满足的前置或编写条件）。
- C 级数据 + P0 结论必须提示人工复核，不得直接作为自动增补依据。
- 周报模式：未经用户确认不改周报文档第二张表以外的任何内容；不批量预填多维表格「判断人」列；
  用户手工改过的表格以用户版本为基线，只补差异不整表重写。
