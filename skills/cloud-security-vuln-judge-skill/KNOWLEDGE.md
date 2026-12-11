# 漏洞研判 · 实战知识库

> 工作台「应急漏洞响应开发」judge 步的经验。最近更新 2026-11-26。

## 一、覆盖情况必须引用实测，不引用厂商话术

- 「DS 是否已覆盖」要以平台三表（虚拟补丁/漏洞扫描/KEV 覆盖表）实际查询为准，并写清查询时间
- 研判结论里的 KEV 标记只在**确实收录**时出现（例：CVE-2026-129242 **不在** KEV，勿误标；131914 = 2026-11-24 收录、133968 = 2026-11-23 收录）

## 二、链式漏洞（多 CVE 一条链）的研判口径

| 要点 | 说明 |
|---|---|
| 单独评估 vs 链评估 | 每个 CVE 单独看可能只是"信息泄露/权限绕过"（优先级低），成链后是未认证 RCE（P0） |
| 覆盖建议 | 链式漏洞按「攻击者必须发的请求」找共同注入点，一条规则可覆盖多环；不要按 CVE 数量提规则数量 |
| 文章口径 | 一条链一篇通告，标题写"（CVE-xxx 等 N 个 CVE）"，正文用表格列各环 |
| 复现级别 | 链必须端到端跑通才算 L1；只跑通最后一环不算 |

## 三、优先级模型（Threat + Ruleability）

- Threat：KEV 收录 / PoC 公开可用 / 影响面（默认配置 + 无需认证）→ 高
- Ruleability：是否有**结构性强标记**（合法流量不会出现的取值）→ 决定能否 drop；只有弱特征则只能告警
- 二者都高的判 P0 并双路增补（虚拟补丁 + 漏洞扫描）；可检测性差的即使 Threat 高也只能"仅告警 + 关注补丁"

## 四、研判报告必须回答

1. 是否已收录 KEV、是否有公开 PoC、是否默认配置可触发
2. DS 三表现状（覆盖/未覆盖，写查询依据）
3. 可增补性：虚拟补丁（判据强度够不够 drop）、漏洞扫描（能否确定性探测版本/存在性）
4. 优先级 P0-P3 + 理由（一句话）
5. 建议动作与责任人

- 2026-11-26 CVE-2023-25914（Danfoss AK-SM800A 工控固件路径遍历，CISA KEV）：工控设备专用固件一律双维判否（DS Agent 不兼容+无 POC 不可提特征）；CISA KEV 命中但 Ruleability(10)<15 时 Override1 不触发，不能因 KEV 热度直接升 P0；KEVin 镜像(kevin.gtfkd.com)可能 1033 挂掉，兜底用 CISA 官方 KEV JSON（cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json）。lark-cli sheets 子命令带 + 前缀（+cells-search）。
- 2026-11-26 CVE-2023-25915（Danfoss AK-SM800A 输入验证不当 RCE，CVSS 9.9，CISA KEV 2026-11-25 收录）：与 CVE-2023-25914 同设备同口径——工控固件双维判否；本例 Ruleability 仅 5/25（无 POC、无流量细节、无环境），触发 Override 5 ROUTE，final=P2 而非 P0；再次验证 KEV+ruleability<15 不升 P0 的口径。FIRST EPSS 用 Invoke-RestMethod 可通（fetch_url 偶发失败时降级 PowerShell）。


- 2026-11-26 CVE-2026-133324（Mitel MiCollab AWV认证绕过/CWE-636）：认证绕过类漏洞在DPI维度天然不可规则化——利用=发送'本不该被放行的正常请求'，无恶意字面量/结构性不变量，Separability与VariantResistance趋0。即便KEV+在野利用确凿，Ruleability<=15使Override 1/2不成立、<=7触发Override 5 ROUTE，最终只能P2/ROUTE而非P0。KEVin镜像530时降级直连CISA官方KEV JSON可行。商业统一通信软件（Mitel MiCollab等）扫描维度直接判'商业软件暂不支持'。
- 2026-11-26 CVE-2026-133275（Mitel MiCollab AWV任意文件上传/CWE-434，CISA KEV 2026-11-25收录，Accenture确认补丁前在野）：文件上传类漏洞若无公开POC/请求级细节（endpoint/参数/请求体结构），同样无法提取结构性不变量——payload任意变形+协作软件正常上传流量不可分（Separability=1），Ruleability 9/25，Override 1/2 不触发，KEV不升P0，final=P2。与同产品133324口径串联：Mitel MiCollab 建议黑名单 scope=scan（商业软件）。GitHub 搜 POC 可用 api.github.com/search/repositories 快速判 0 命中。

- 2026-11-26 CVE-2026-133303（Mitel MiCollab AWV XML注入RCE/CWE-91）：与同日 133324（认证绕过）结论相反——注入/命令执行类有明确请求骨架（/awcuser/cgi-bin/ 未认证 POST + XML注入语义 + /pictures/*/shell.asp 落马链），Ruleability 可达 20，KEV 命中后 Override 1 触发 P0；TIP poc_exists=0 但 is_exploitable/is_has_exp=1 时按参考链接（Accenture 详细技术分析=Exploit Primitive 级，PoC 计 8 分）推断满足，不直接判无 POC。注意 vendor advisory 同时修复一组 CVE 时逐条独立研判，不可套用组内其他条目结论。

- 2026-11-26 应急链路「增补研判评估」步（CVE-2026-133303 P0 自动起飞）：上游单编号研判已给 verdict(P0/VP可增补/扫描不可增补) 时，本步**只补覆盖复核**即可出稿——源A三表 lark-cli sheets +cells-search --spreadsheet-token ZTEpsiz8AhPV41tdOglczmPOn8c --sheet-id 32s1wX|kIqDC3|3qMXRb --find <CVE>（三表 matches=[] 即未覆盖）+ 源B TIP /vuln/query?id= 取 rule_exists/rule_details_v1.static，双源一致直接落结论，不重复全量情报检索。注意：PowerShell 5.1 里用 Add-Content 直接写含中文的 JSONL 会按 ANSI 落盘变乱码（且引号易触发解析错），改为 write_file 写临时文件再 Get-Content -Encoding UTF8 | Add-Content -Encoding UTF8 合并。

## 2026-11-26 CVE-2026-131914（Idunno.AntiCsrf 反序列化 RCE，单编号自动研判）
- 自动研判链路口径：`verdict.json` 的 vp_reason/scan_reason/priority_reason **必须 80–400 字**（PS `.Length` 计中文字符=1），400 字极易在"计分分解 + 残余误报"上溢出，写完务必 `ConvertFrom-Json` 复查长度；`priority_breakdown` 要能复算出 base/forced/final 三级。
- 本例计分：CISA KEV(2026-11-24) 25 + 公开 PoC 且内部复现 16 + EPSS 0.04292→12 + CVSS 9.8 = Threat 62.8；DPI Ruleability 5(明文body全可见)+4(组件专有字段名+wire语义)+3(同站正常表单可能命中)+3(覆盖 URL 编码/字面两形态)+5(env+pcap+正负样本) = 20 → 82.8 = base P0，Override 1(KEV ∧ ruleability≥15) 强制 P0，route_required=false。
- 开源库类（NuGet/CodePlex 组件）扫描维度判"可增补"的判据是 **bin 目录 dll 程序集版本 ≤ 受影响版本 + web.config HttpModule 注册**双条件，不是只看包名；同时该组件已 EOL、`patch_exists=0`，修复建议只能是"下线/替换"，报告里要写清。
- 陷阱：TIP `rule_exists=0`/`static=[]` 只代表 TIP 台账未同步；判定"是否已覆盖"要看研发产物是否真落盘（本例 `rule_create\每周发版规则文件\CVE-2026-131914.xml` 已在 2026-11-26 发版文件里），覆盖结论写进 report 时必须标明依据来源，飞书三表实时检索留给增补评估步。

## 2026-11-26 CVE-2026-103406（Juniper Session Smart Conductor salt minion ID 命令注入）
- 口径：TIP `first_category=网络设备`/`second_category=路由交换` 即可直接判双维度不可增补（商业闭环 + 专用系统 DS Agent 不支持），无需等黑白名单逐字命中；Junos/ScreenOS/Arista VeloCloud Orchestrator 为既有先例。建议把 `Session Smart Conductor` 补入黑名单 scope=both。
- 计分示例：CISA KEV 25 + 公开 PoC 12 + EPSS 0.0086→8 + CVSS 9.8 = Threat 54.8；Salt 管理面（ZeroMQ 4505/4506）加密 → Ruleability 4（Obs=0）→ 总分 58.8 = base P1。
- 关键陷阱：**Override 1（CISA_KEV→P0）有 ruleability>=15 前置**，网络设备类漏洞 KEV 再高也只会落 P1 + ROUTE，不要机械判 P0。
- 环境坑：kevin.gtfkd.com 返回 Cloudflare 530（Tunnel 故障）时，直接抓 cisa.gov 官方 known_exploited_vulnerabilities.json 判定 KEV，命中即拿 dateAdded/dueDate/ransomware。
- 坑：GitHub POC 页直连 fetch 可能 failed（出口限制），按 TIP poc_exists/pocs 采信并把 Confidence 降为 B，在报告里写明未逐字核对。
- 2026-11-26 工作台自动研判复核（task `CVE-2026-103406_20261126-165604-w9ca`）：结论与上口径一致（P1 / 双维判否 / ROUTE / Confidence B），verdict.json 已落 `artifacts/01-judge1/`。补充两条实测：
  - GitHub API `api.github.com/repos/<owner>/<repo>` ＋ `raw.githubusercontent.com/.../README.md` 在页面直连失败时**可用**（页面 443 被拦但 API/raw 通），能拿到 POC 成熟度原文——README 自称"完整武器化链需私下联系"的仓库，PoC 只能按骨架计 12 分，不能按 16/20 计。
  - 覆盖情况表 `6QNDLi`（说明 sheet）本次 `+csv-get` 报 `sheet not found`（900015047，sheetName 不存在，疑改名）——三表 `cells-search` 正常，说明 sheet 缺失不阻断研判，但要在报告「数据来源与降级说明」里写明。

## 2026-11-26 CVE-2026-133469（Vates Xen Orchestra 空对象 token 认证绕过，单编号自动研判）
- **认证绕过 ≠ 不可规则化，关键看"绕过标记"是不是结构性不变量**。对比 CVE-2026-133324（Mitel AWV 认证绕过，利用=发正常请求，Ruleability 5，只能 P2/ROUTE）：本例攻击者**必须**把 Cookie 值构造成 JSON 对象（`authenticationToken=j:{}` / `j:%7B%7D`），正常客户端 token 永远是不透明字符串 ⇒ 该字面量即结构性绕过标记，DPI Ruleability 23/25，Override 1 触发 P0。研判认证绕过先问：「利用请求里有没有合法流量绝不会出现的取值/结构？」
- 计分：CISA KEV 25 + 公开 PoC 12（googlesky/CVE-2026-133469 有 vuln/fixed 差分 lab 与 Python driver，但本步未自建复现，不按 16 计）+ EPSS 0.01101→10 + CVSS 9.8 = Threat 56.8；Ruleability 5+5+5+4+4=23 ⇒ 79.8 = P0。
- Override 3（Pre-auth Network RCE）漏洞类型限定 {RCE, 命令注入, 反序列化 RCE}，**认证绕过/提权即使 PR:N+UI:N 也不套用**；本例靠 Override 1 落 P0。
- 开源虚拟化管理面（xen-orchestra / xo-server，AGPL）扫描维度判"可增补"：GitHub/npm/Docker 免费获取 + 修复边界精确（<5.211.2 / 5.213.0<x<5.213.1 / <6.9.2 / 6.10.0≤x<6.10.1）+ 可按 `node_modules/xo-server/package.json` version 或镜像 tag 判定；商业 XOA 设备复用同一 xo-server 包，同样可判。**"商业厂商出品" ≠ "商业软件不收录"**，要看软件本体是否开源可免费下载。
- 环境实测：TIP API（`ASIAINFO_TI_API_KEY` 缺失时回落内置演示 key，长度 36）本次返回完整字段（含 pocs/rule_details_v1/in_the_wild/patch_info），可直接支撑研判；`kevin.gtfkd.com` 再次 530，改抓 cisa.gov 官方 KEV JSON（catalogVersion 2026.11.25，count 1805）命中 dateAdded 2026-11-25 / dueDate 2026-11-28 / ransomware=Unknown。FIRST EPSS 与亚信 EPSS 双源一致（0.01101 / 0.65258 / 2026-11-25）。
- 覆盖复核：lark-cli `sheets +cells-search`（spreadsheet `ZTEpsiz8AhPV41tdOglczmPOn8c`）三表 `32s1wX`/`kIqDC3`/`3qMXRb` 均 `matches=[]`（revision 3741），TIP `rule_exists=0`、`static=[]`，双源一致未覆盖。
- verdict.json 字数门禁实测：`vp_reason` 初稿 439 字、`priority_reason` 410 字均超 400，用 python `len()` 复查（中文=1 字）后删修饰语才过；写完立刻 `python -c json.load + len()` 校验，别等下游报错。
- **坑（写知识库时会踩）**：`E:\AI-应急响应\skills\...` 与 `E:\AI-应急响应\skills\...` 是**同一份文件**（符号链接/同步），用 write_file 整篇写会覆盖原内容且 Copy-Item 恢复会报"正由另一进程使用"。追加条目一律用 edit 在末行插入，禁止 write_file 整篇覆盖。

## 2026-11-26 CVE-2026-132224（Optimizely Web Experimentation 供应链 JS 投毒，CISA KEV）
- 新形态口径：**厂商托管 SaaS 侧漏洞（NVD `cveTags=exclusively-hosted-service`）双维直接判否**——客户云主机无该组件、无入向攻击面（虚拟补丁准入前置即不成立）；版本口径是服务端修复日期（`< 2026-11-17`），客户侧无可读版本锚点（无 dist-info / 无落地 CPE）→ 扫描无法确定性判定存在性；商业闭源托管服务不可免费获取部署。与 `Exchange Online`（黑名单 scope=both）同口径，建议把 `Optimizely Web Experimentation` 补入黑名单 both。
- 这类案子社会影响与规则价值**严重背离**：178 家站点（CNN/BBC/Zoom/Salesforce）被打穿，但攻击者不向客户主机发包、载荷在 `cdn.optimizely.com` 的 HTTPS 响应体内 ⇒ Ruleability-DPI 只有 5（观测2+根因1+可分1+抗变0+可验证1），Override 5 触发 ROUTE，KEV 再真也只是 **P2**（Override 1 的 `ruleability≥15` 前置不成立）。报告里必须显式解释「为什么 P0 级社会影响只判 P2」，否则容易被当成漏判。
- 计分：KEV 25 + PoC 8（仅厂商事件报告/媒体复盘，Exploit Primitive 级；`poc_exists=0` 且无公开 exploit 代码 ⇒ `has_poc=false`）+ EPSS 0.00784→8 + CVSS v4.0 7.1 = Threat 48.1；+RB 5 = 53.1 → P2。**CVSS 取 v4.0 优先（标准 §7.6），但要用 v3.1 8.7 对照再算一遍**（54.7 仍 P2），结论更抗质疑。
- 处置走非规则路线：站外脚本白名单 / SRI + CSP integrity / `cdn.optimizely.com` 资产 URL 信誉阻断 / 客户站点资产清点。别为 CDN 域名单独建 DPI 规则（正常引用海量，Separability=1）。
- 环境：`kevin.gtfkd.com` 又一次 530，NVD `cisaExploitAdd/cisaActionDue` + 本地 `E:\AI-应急响应\skills\daily-vuln-brief\watch\state\kev-cache.json` 双源兜底足够；`lark-cli sheets +cells-search` 三表（32s1wX/kIqDC3/3qMXRb）均 0 命中可直接作未覆盖结论。

## 2026-11-26 CVE-2025-41450（Danfoss AK-SM 8xxA 制冷控制器不当认证，CISA KEV）
- 口径复现：**OT/工控固件类（`first_category=物联网与工控` / `second_category=工业控制系统`）双维直接判否**，依据是覆盖情况表 `6QNDLi` 说明原文「不收录类型：浏览器和浏览器插件、终端软件、网络设备、工控和固件」+ 增补前置「漏洞影响软件需要能安装在 DS Agent 支持部署的操作系统中」。补丁载体是设备固件（4.2 / SM800A-4.2.4.spk），客户云主机上既无安装面也无版本锚点。
- **KEV 专项不越前置**：`6QNDLi` 的专项范围（KEV / CVSS10 / 勒索 / AI 组件 / 紧急重大）只决定「排队优先级」，不能突破「云安全场景 + Agent 支持 OS」前置。遇到 KEV + 范围外设备（PLC、摄像头、制冷控制器）时：双维仍判否，priority 照常按 Override 1 给 P0，但 `recommended_engine=ROUTE` 走威胁情报通告——两者不矛盾，报告里必须写明这句，否则会被当成结论自相冲突。
- 判据：`has_poc=true` 是因为实读 POC README 确认有明文特征（`POST /xml.cgi`：`read_date_time` 取时钟 → `code_of_day()` 五位口令 → `getauth` 带 `eds_only="1"` / `quantum_only="1"`），**判否原因要写「范围外」而不是「无特征」**，这是驳回「为什么不写规则」时唯一站得住的说法。
- 计分：KEV 25（dateAdded 2026-11-25 / SSVC exploitation=active）+ PoC 12（2–3 份公开 POC，未内部复现、模拟器用替代算法）+ EPSS 0.00513→8 + CVSS v3.1 NVD Primary 7.5 = Threat 52.5；Ruleability-DPI 15（4+3+3+3+2：属性名/算法被 Claroty 遮蔽、getauth 与正常登录路径重叠、无真机）→ 67.5 → base P1，Override 1 强制 P0。厂商 Secondary 8.2 不叠加（§7.6 只取一个 Base）。
- 环境：`kevin.gtfkd.com` 仍 530（Cloudflare 1033），改 NVD `cisaExploitAdd/cisaActionDue` + `kev-cache.json` 双源；TIP API（`ASIAINFO_TI_API_KEY` 36 位）返回 `pocs[]`（sari3l_poc_monitor 三个 GitHub 链接）、`in_the_wild=1`、`patch_info`、`rule_details_v1.static=[]`，比 NVD 更适合做 POC 面判定；`lark-cli sheets +cells-search` 三表 0 命中（revision 3741）确认未覆盖。
- 建议黑名单条目（待用户确认，未落盘）：`{"n":"Danfoss AK-SM 8xxA","alias":["danfoss"],"scope":"both","cat":"工控/固件","r":"商超冷链/HVAC 制冷控制器固件，DS Agent 不支持，非云主机场景"}`。
- verdict.json 字数门禁：`priority_reason` 初稿 536 字超 400，用 PowerShell `.Length` 复算后压到 376；三个 reason 一律写完即量。

## 2026-11-26 CVE-2026-133469 工作台复跑（task ...170505-uked，单编号自动研判）
- 同编号第三次自动复跑，四源全部重测：TIP（epss 0.01101 / CVSS3.1 9.8 / in_the_wild=1 / poc_exists=1 / rule_exists=0 / static=[]）、FIRST EPSS 双源一致、CISA KEV JSON（catalogVersion 2026.11.25, count 1805）命中 dateAdded 2026-11-25、三表 `cells-search` 仍 `total_matches=0`（revision 3741）⇒ 结论稳定 **P0 / VP 可增补 / 扫描可增补 / 79.8 分 / Ruleability 23**，复跑无需改口径。
- **修正前一条记录的坑**：`6QNDLi`（说明 sheet）本次 `+csv-get --range A1:E30` **读取成功**（第 11 行列明「常见收录类型含容器与容器编排平台」「增补专项含 KEV 漏洞」）。此前 CVE-2026-103406 条目记的 `sheet not found` 属临时性/参数问题，不是 sheet 改名 ⇒ 后续先按正常读取尝试，失败再降级。
- verdict.json 字数门禁再踩一次：`priority_reason` 初稿 427 字（超 400），删「（2026-11-25）」「推荐引擎/Data」等修饰后 348 字过门；`priority_breakdown` 内嵌 `coverage`（三表 revision + TIP rule_exists）便于下游复核。
- **写知识库的坑（本次再验证）**：worker 的 write/edit 只允许 `E:\AI`，`E:\AI-应急响应\skills\...` 会报「路径越界」；改同一份文件请用 `E:\AI-应急响应\skills\cloud-security-vuln-judge-skill\KNOWLEDGE.md`（符号链接，内容相同）。

## 2026-11-26 CVE-2026-133469 工作台第四次自动复跑（task ...173007-je0h）
- 四源重测结果与前三次一致：TIP（CVSS3.1 9.8 / in_the_wild=1 / poc_exists=1 / rule_exists=0 / static=[]）、FIRST EPSS 0.01101（pct 0.65258, 2026-11-25）、CISA 官方 KEV JSON（catalogVersion 2026.11.25, count 1805，dateAdded 2026-11-25 / dueDate 2026-11-28 / ransomware Unknown）、三表 `cells-search` 全 0（revision 3741）⇒ **P0 / VP 可增补 / 扫描可增补 / Threat 56.8 + RB 23 = 79.8 / Override 1**，口径稳定。
- 本次新增实测：`6QNDLi` 说明 sheet `+csv-get --range A1:F40` 读取成功（第 11 行收录类型/专项原文齐备），再次确认它不是改名，正常读即可；GitHub `api.github.com/repos/...` + `raw.githubusercontent.com/.../README.md` 通（页面直连不稳时用这两个），README 有 pre-fix guard 逐字代码 + `50166fe` 差分 + vuln/fixed lab ⇒ 公开 POC 记 12 分（未内部复现不记 16）。
- **PowerShell 5.1 不支持 heredoc**：`python - <<'PY'` 会报「缺少文件规范/重定向」解析错误——中文 payload 一律 write_file 落 `.py` 再 `python <file>` 执行；helper 脚本放 `artifacts/01-judge1/过程/`（全局约束 §21）。
- 字数门禁：首版 vp_reason 535 / scan_reason 407 / priority_reason 511 全超 400，压缩到 368 / 336 / 396；`verdict.json` 写完用 python 一次性校验「14 字段齐备 + 无多余字段 + 4 个布尔是真 bool + 三个 reason 80–400 + 计分可复算」，比 PowerShell `.Length` 更稳。

## 2026-11-26 CVE-2026-133275 工作台复跑（task ...173007-ao6j，单编号自动研判）
- 四源重测全部稳定：TIP（poc_exists=0 / pocs=[] / in_the_wild=1 / patch_exists=1 / rule_exists=0 / CVSS3.1 5.3 / 分类 应用系统-企业应用）、FIRST EPSS 0.00315(0.1686) 与 TIP 一致、CISA KEV 官方 JSON（catalogVersion 2026.11.25, count 1805）命中 dateAdded 2026-11-25 / dueDate 2026-11-28、三表 `cells-search` `total_matches=0`（revision 3741）⇒ 结论 **P2 / 双维判否 / has_poc=false / Ruleability 9** 复现一致，不需要改口径。
- **修正上一轮（164033-1zv2）的算术错误**：verdict 里 Threat 写 43.4、Priority 52.4 与分项（KEV25+PoC1+EPSS5+CVSS5.3）对不上，正确为 **Threat 36.3 / Priority 45.3 → 仍 P2**。教训：写 verdict 时用 `threat_score + ruleability` 复算一遍，别凭上一轮数值抄。
- **Accenture APEX 报告本轮读到更细的 web 模式**：`/awcuser/cgi-bin/` 下 AWV CGI 的未认证 POST，随后 `/pictures/*/shell.asp?c=` 出现新文件；但原文写明「Exact endpoints are not listed here」⇒ 上传接口/参数缺失，文件上传 payload 任意变形 + 协作软件正常附件上传重叠，Ruleability 仍判 9（不因粗粒度模式抬分，否则会与 133303 的 XML 注入 POC 级证据混淆）。
- 环境：`kevin.gtfkd.com` 依然 530；GitHub `search/code` 401（需认证），用 `search/repositories?q=CVE-xxx` 即可判 0 命中；`lark-cli sheets +cells-search` 正常。

## 2026-11-26 CVE-2025-41450（Danfoss AK-SM 800A 认证不当，CISA KEV）
- **KEV 但不可增补的正确姿势**：KEV 收录（2026-11-25，SSVC exploitation=active）+ 3 个公开 PoC，Threat 达 52.5，但软件是工控嵌入式固件（制冷控制器），两维度均判否。KEV 属"专项范围"，只放宽优先级/关注度，**不能突破覆盖情况表说明页第 11 条的"不收录类型：工控和固件"**——写报告时把这句话点明，避免被质疑"KEV 为什么不加规则"。
- **定级口径**：Override 1（KEV 且 Ruleability≥15）是关键门槛。本例 Ruleability 11（轮换码 code-of-the-day 判据无结构性不变量 + 无环境无 PCAP），故 base=forced=final=P1 而非 P0；不要因为 KEV 直接写 P0。
- **"收录范围否 + Ruleability>7"**：Override 5 不强判 ROUTE，但两维度都不可增补时实质仍需 route（资产侧打固件 + OT 边界管控），report 里 recommended_engine 写"无（资产侧修复）"并注明 route_reason 区分"是范围排除而非 Ruleability≤7"。
- **环境坑**：kevin.gtfkd.com 当日返回 Cloudflare Tunnel error 1033（530），KEVin 不可用时用 NVD cisaExploitAdd/cisaActionDue 字段 + CISA KEV 官方链接交叉确认，报告里注明降级来源即可。
- **飞书覆盖核查**：三 sheet 用 lark-cli sheets +cells-search --spreadsheet-token ZTEpsiz8AhPV41tdOglczmPOn8c --sheet-id {32s1wX|kIqDC3|3qMXRb} --find <CVE>，建议同时搜完整编号与裸数字（如 41450）双保险；另 6QNDLi 第 11 行是增补范围原文（含"不收录类型"与"KEV 专项"），判定前必读。
- **verdict.json 字数硬约束**：vp_reason/scan_reason/priority_reason 各 80–400 字（len 计数），写太满会被卡；先写完再用 python len() 校验并压缩修饰语。

## 2026-11-26 CVE-2026-133311 工作台复跑（task ...173007-6bs3，单编号自动研判）
- 四源复测与前次一致：TIP（epss 0.00396/pct 0.2537、CVSS3.1 5.9 AV:N/AC:H/PR:N/UI:N/C:H、CWE-1390、poc_exists=0 / pocs=[]、in_the_wild=1、patch_exists=1、rule_exists=0、static=[]）、FIRST EPSS 一致、KEV 由 NVD `cisaExploitAdd=2026-11-25` + 本地 `kev-cache.json`（catalogVersion 2026.11.25）双源确认（KEVin 仍 530）、三表 `cells-search` 全 0（revision 3741）⇒ **P2 / 虚拟补丁不可增补 / 扫描不可增补 / has_poc=false / in_wild=true**。
- **算术纠错（第 2 次同类事故）**：前次 164503 记 Threat 39.9，实际 25+8+5+5.9=**43.9**；+Ruleability 6 = 49.9。教训同 133275 条：写完必须用 `threat_score + ruleability = priority_score` 脚本复算，分项加总逐项打印。
- **Override 5 只标 ROUTE，不降级**：前次把 R≤7 当成降为 P3，与 §7.8 冲突（49.9 属 35–54.9 = P2）。正确做法：`final_priority` 保持 base，`route_required=true`、`recommended_engine=ROUTE`。同批 MiCollab 133275/133324 也是 P2，族内一致。
- 弱认证/信息泄露类（CWE-1390、C:H/I:N/A:N）Ruleability 拆解口径固化：Observability 1（HTTPS 反代，不见明文）+ RootCause 1（随机标识符，无特异参数语义）+ Separability 1（与正常 AWV 访问同构）+ VariantResistance 1 + Verifiability 2 = 6。
- 扫描维度的否证要引**说明 sheet 6QNDLi 第 11 行原文**（『软件需容易获取而非商业软件，能提供商业软件做适配也可增补』）而不是泛泛写「商业软件」；并说明 KEV 专项同样要求软件可获取，不因 KEV 放行——这句话能让评审直接对齐口径。
- 环境：`api.github.com/search/repositories?q=CVE-2026-133311` 返回 total=0（MiCollab 相关命中全是 CVE-2024-41713 等旧编号），可作为「无公开 POC」证据；`6QNDLi +csv-get` 正常（132 rows 空白，前 11 行有说明）。

## 五、KEV 收录但可规则化价值低 → 停在 P1（CVE-2026-103406 案例，2026-11-26）

- **KEV 不等于 P0**：Override 1 有硬门槛 `ruleability >= 15`。CVE-2026-103406（Juniper Session Smart Conductor，CVSS 9.8、CISA KEV 2026-11-25）因注入点在 Salt minion ID、走 ZeroMQ 加密通道，Ruleability-DPI 仅 9，总分 59.8 → base P1，KEV 强制 P0 **不触发**。写报告必须显式写出「Override1 未触发，原因 R9<15」，否则评审会质疑。
- **网络设备不是 DPI 的一刀切禁区**：`32s1wX` 里存在 Juniper Junos J-Web CVE-2023-36845（规则 4000151），说明明文 HTTP 面历史上可写。判否要落在「加密管理通道无明文特征」+「编排器范围外」两条，别只写「网络设备一律不收录」（会被该先例打脸）。
- **扫描维度才是不收录硬口径**：`6QNDLi` 说明 sheet 原文列明不收录类型含网络设备/终端软件/浏览器插件/工控固件 → SD-WAN 编排器扫描直接判否，版本列写「暂无」。
- **KEVin 在线接口会 530**：`kevin.gtfkd.com/kev/exists` 返回 HTTP 530 时，用 CISA KEV 官方目录（`skills\\daily-vuln-brief\\watch\\state\\kev-cache.json`，看 `catalogVersion` + `dateAdded`）+ NVD `cisaExploitAdd` / SSVC 字段双证，不要把 KEV 判成未知。
- **覆盖三表查询技巧**：`lark-cli sheets +cells-search --spreadsheet-token ZTEpsiz8AhPV41tdOglczmPOn8c --sheet-id <sid> --find <CVE>` 可直连（无需 wiki 换 token）；`+csv-get` 的 `--range` 必须用 **sheet 名**（如 `dpi—自定义规则!A152:H152`），传 sheet_id 会报 `900015047 sheet not found`。查完务必拿一个已知命中（如 `CVE-2024`）做 sanity，避免把「搜索失效」误判成「未覆盖」。

## 2026-11-26 CVE-2026-133275 工作台第三次复跑（task ...180007-kj79，单编号自动研判）
- 结论稳定：**P2 / 虚拟补丁不可增补 / 扫描不可增补 / has_poc=false / in_wild=true / Ruleability 9 / Threat 43.3 / Priority 52.3**，与 173007-ao6j 一致，口径无需改。
- 本轮把计分方式定死，避免再出算术争议：PoC 取 **8 分**（Accenture APEX Labs 报告属「详细技术分析」档：有 T+0→T+23h 入侵时间线与粗粒度 web 模式，但无公开 exploit 代码/请求骨架 ⇒ `has_poc=false`），于是 `25+8+5+5.3=43.3`，`+9=52.3` 落 35–54.9 = P2。**不要再写 25+1+5+5.3**（PoC=1 不是标准档位，之前那条 36.3 的记法不严谨）。
- Ruleability 拆解（写死在 verdict）：Observability 2（HTTPS 面只见粗粒度 CGI 访问）+ RootCause 3（AWV CGI 组件级异常，无 endpoint/参数）+ Separability 1（上传 payload 任意 + 正常附件上传重叠）+ VariantResistance 1 + Verifiability 2（有公开技术分析，无 PoC/环境/PCAP）= 9。
- 覆盖核查新增 **同产品历史规则** 注意点：`32s1wX` 第 441 行有 Mitel MiCollab 路径遍历 CVE-2024-41713 规则，`--find MiCollab` 会命中它 —— **别把同产品旧规则误判成本 CVE 已覆盖**，要按 CVE 号二次确认。
- sanity 用 `--find CVE-2023-36845`（32s1wX B152/D152/F152 命中）比用 `CVE-2024` 更可靠；`3qMXRb` 搜 CVE-2026-131914 是 0 命中（那条本就走 DPI），不能当 sanity 样本。
- 环境同前：`kevin.gtfkd.com` 仍 530 → 走 CISA 官方 KEV JSON（catalogVersion 2026.11.25 / count 1805，dateAdded 2026-11-25、dueDate 2026-11-28、ransomware Unknown）；本地 `kev-cache.json` 结构是 `{date, data:{catalogVersion,count,vulnerabilities[]}}`，顶层取 `catalogVersion` 会拿到空值，必须走 `.data`。
- 字数门禁又踩一次：`vp_reason` 476→421→393 三次才过 400，删的是「sanity 说明」和「/awcuser/cgi-bin/ 全路径」；`priority_reason` 449→395。写完必须跑 python 校验脚本（14 字段 / bool 真值 / 80–400 / 计分复算），脚本放 `artifacts/01-judge1/过程/check_verdict.py` 可复用。

- 2026-11-26 CVE-2026-103406 第二轮自动研判（task `CVE-2026-103406_20261126-180007-y5aq`，与 165604 轮结论一致：P1 / 双维判否 / ROUTE / Confidence B）。可复用实测：
  - 说明页口径取原文用 `lark-cli sheets +cells-search --spreadsheet-token ZTEpsiz8AhPV41tdOglczmPOn8c --sheet-id 6QNDLi --find 不收录` → 命中 `A11`（比 `+csv-get` 稳，不受 sheet 改名影响）；三表 32s1wX/kIqDC3/3qMXRb 各 `--find CVE` 均 0 命中，且先用 `--find CVE-2023-36845` 做 sanity（32s1wX 命中 3）证明检索可用。
  - KEV 判定降级链：kevin.gtfkd.com 530 → 直接抓 cisa.gov 官方 known_exploited_vulnerabilities.json（catalog 2026.11.25 / count 1805），命中字段 dateAdded=2026-11-25、dueDate=2026-11-28、forensicTriage=Yes。
  - PoC 成熟度实测：页面直连 fetch 失败时 `api.github.com/repos/<o>/<r>` + `raw.githubusercontent.com/.../exploit.py` 可通，本例骨架脚本只生成 `conductor-node-01; id #`，README 明示投递链省略 ⇒ 计 12 分（不是 16/20）。
  - 计分复核：25+12+8+9.8=54.8（Threat），Ruleability 4（Salt ZeroMQ 4505/4506 认证后 AES 加密，Obs=0）⇒ 58.8 = P1；Override 1 需 Ruleability>=15 不成立，Override 5 标 ROUTE 不改级。
## 2026-11-26 CVE-2026-133311 第三次复跑（task ...180007-y8el）补充口径
- 结论复核一致：**P2 / vp=false / scan=false / has_poc=false / in_wild=true**，Threat 43.9 + Ruleability 6 = 49.9（35-54.9 → P2），route_required=true。
- **覆盖表 0 命中必须做 sanity**：本次在 32s1wX 里反查 CVE-2024-41713 命中 B441/D441/F441（total_matches=3），才敢确认 CVE-2026-133311 的 0 命中是"真未覆盖"而不是检索失效/权限降级。查完 0 命中就下结论是常见假阴性来源，务必附这条 sanity 证据。
- **Tip 字段陷阱**：TIP 返回 is_has_exp=1 / is_exploitable=1 / in_the_wild=1 但同时 poc_exists=0 / pocs=[]。is_has_exp 指的是"存在利用事实/在野利用"而非"公开 EXP"，判 has_poc 只能看 poc_exists + pocs + 外部检索（GitHub repositories 搜索 total=0），否则会把 KEV 在野利用误当公开 POC 给到 12 分。
- **Accenture 报告的正确引用方式**：它给出检测模式"POST 到 /awcuser/cgi-bin/ → 随后访问 /pictures/ 新文件"，但明确写 "Exact endpoints are not listed here"。这类"有模式无端点"只能给 PoC 8 分（详细技术分析），且**不能**据此写 DPI 判据（正常 AWV 业务同构 + 全局约束 11 条禁止拿业务/管理面路径当判据）。
- Ruleability 家族口径（CWE-1390 弱认证/信息泄露，HTTPS 反代）：可见 1 + 根因 1 + 可分 1 + 抗变种 1 + 可验证 2 = 6；与 133275/133324 同族 P2 保持一致。
## 2026-11-26 CVE-2025-41450 单编号自动研判（Danfoss AK-SM 8xxA，task ...180007-k5qo）
- 结论：**P0 / vp=false / scan=false / has_poc=true / in_wild=true**；Threat 53.2（KEV25+POC12+EPSS8+CVSS8.2）+ Ruleability 15 = 68.2 → base **P1**，Override 1（KEV 且 R≥15）强制 **P0**。刚好卡在 R=15 门槛上，分项必须逐项写清（Obs4/Root3/Sep3/Var2/Ver3），否则评审无法复核为何 P1 变 P0。
- 工控/OT 设备（TIP first_category=物联网与工控）两维度判否的正确落笔：不是"工控一律不收"，而是 ①收录范围（§八、§九 嵌入式/工控专用系统直接排除）②DS Agent 无落点；扫描侧再加"商业闭源固件+需实体硬件+.spk 厂商下发，无包元数据"。别只写一句"工控设备"。
- KEV 在线接口 kevin.gtfkd.com 又返 530 ⇒ 直接 Invoke-RestMethod https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json（catalog 2026.11.25），按 cveID 过滤拿 dateAdded/dueDate/knownRansomwareCampaignUse；NVD 的 cisaExploitAdd/ssvcV203.exploitation=active 双证。本例外：2026-11-25 收录、due 2026-12-09。
- POC 多仓库不等于高分：msuiche/fromagegate（仿真器+redact 字段名）、Nero22k（给 read_date_time→getauth、eds_only/quantum_only 属性名）、GabrieleDattile（写 /api/maintenance/session，明显臆造）三源字段名互相矛盾 ⇒ 记 12 分（公开 POC 可人工构造），**不能**因"三仓库+KEV 在野"直接给 16/20；字段名矛盾同时压低 RootCause 3 / VariantResistance 2。
- Danfoss 官网 DSA 页面被 Azure WAF 挡（403 JS challenge），GitHub 网页 fetch 也常失败 ⇒ 走 
aw.githubusercontent.com/<o>/<r>/main/README.md + pi.github.com/repos/...；厂商补丁链接从 TIP patch_info 取即可，不必硬啃官网。
- 黑名单自进化：现有仅 PLC、IoT/智能设备（alias 无 Danfoss/AK-SM），名称匹配打不中 ⇒ 建议新增 Danfoss AK-SM 8xxA（alias AK-SM 800A/StoreView，scope both），待用户确认再写。

## 2026-11-26 CVE-2026-133469 第五次自动复跑（task ...180007-2gqt）
- 四源重测全部与既有口径一致，**结论稳定 P0 / vp_addable=true / scan_addable=true / has_poc=true / in_wild=true / Threat 56.8 + RB 23 = 79.8**：TIP（CVSS3.1 9.8 AV:N/PR:N/UI:N、epss 0.01101/pct 0.65258、in_the_wild=1、poc_exists=1、patch_exists=1、rule_exists=0、static=[]、`affected_versions` 四区间齐备）、FIRST EPSS 双源一致（0.011010000/0.652580000/2026-11-25）、CISA 官方 KEV JSON（catalogVersion 2026.11.25 / count 1805，dateAdded 2026-11-25 / dueDate 2026-11-28 / ransomware Unknown / forensicTriage Yes）、三表 `cells-search` 全 0（revision 3741）+ sanity CVE-2023-36845 命中 B152/D152/F152。
- 本轮新增实测：TIP `first_category/second_category` 返回 **「未知」**——不能据此判范围外，收录范围以产品本体判断（xo-server/xen-orchestra 是 AGPL Node.js 虚拟化管理组件，属云主机服务端组件）。
- 字数门禁第 3 次踩：`priority_reason` 写满到正好 400（含「P0。」与「route_required=false」）刚好过门，但取等号风险高 ⇒ 建议目标 340–380，留余量。`vp_reason` 419 首稿删掉「Base64 等变体」「无需解密」后才到 394。
- 报告排版坑：markdown 表格单元格里用行内代码时**不能嵌套反引号**（写 `` `…`j:`…` `` 会断列），DPI 特征里出现 `j:{}` 一律写成纯文本或整体只包一层反引号。
- helper 校验脚本复用：`artifacts/01-judge1/过程/check_verdict.py` 一次校验「14 字段齐备/无多余字段/4 布尔真值/priority 枚举/三 reason 80–400/计分复算」，比 PowerShell .Length 稳。

## 2026-11-26 CVE-2026-133303 单编号自动复跑（task ...183732-bycf）口径固化
- 结论稳定：**P0 / vp_addable=true / scan_addable=false / has_poc=true / in_wild=true / Threat 50.8 + Ruleability 20 = 70.8 → base P1，Override 1 强制 P0**。四源实测：TIP（CVSS3.1 9.8 AV:N/PR:N/UI:N、CWE-91、epss 0.00515/0.37111、poc_exists=0/pocs=[]、is_exploitable=1/is_has_exp=1、in_the_wild=1、rule_exists=0/static=[]）、FIRST EPSS 一致、CISA 官方 KEV JSON（catalog 2026.11.25/count 1805，dateAdded 2026-11-25、dueDate 2026-11-28、forensicTriage=Yes；KEVin 仍 530）、三表 `cells-search` 全 0（revision **3743**，sanity CVE-2023-36845 命中 B152/D152/F152）⇒ 覆盖双源一致未覆盖。
- **XML 注入类可规则化的关键在「实体编码标签闭合」这个结构性不变量**：Accenture 报告原文已写死 `Exact endpoints are not listed here`（与 133275 同），所以端点名不能当判据（全局约束 §11）；真正站得住的判据来自内部实测 pcap——正常 AWV 业务 XML 永不出现 `&lt;/awv:meetingId&gt;&lt;awv:exec`，与命令字面量无关、对编码/顺序变形不敏感 ⇒ Separability/VariantResistance 各 4，RB 20。**结论要写清「判据是 XML 实体语义而非 CGI 路径」**。
- **Verifiability 记 4 不记 5**：内部确有 attack/fixed 双 pcap + 正负样本，但靶场是自建仿真（MiCollab 无公开介质，L1 证明级），不是真产品环境；上轮 165130-kf0x 记 5 得 RB 21/70.8→71.8，本轮按标准 §7.7.5 扣到 4（RB 20/70.8），final 不变，报告里显式写出扣分理由。
- **PoC 分档**：TIP `poc_exists=0` + GitHub `search/repositories?q=CVE-2026-133303` total=0 ⇒ 无公开可运行 exploit；Accenture 技术分析+请求骨架属 §7.5「详细技术分析/Request Skeleton」档 = **8 分**，不因内部仿真复现升 12/16；反过来说 Override 3（要求 poc_points≥12）因此不触发，P0 只能由 Override 1 产生，报告必须写明这点。
- 覆盖结论别只看 TIP：另查 `E:\AI-应急响应\规则创建` 全量 grep `2026-133303|MTLVULN-1862|awvmeeting` = 0 命中，作为「本地无未同步发版规则」的第三条证据。
- 6QNDLi 说明页本次 `+cells-search --find 不收录` 命中 A11 正常（取原文比 csv-get 稳）；扫描判否引原文「软件需容易获取而非商业软件（能提供商业软件适配也可增补）」。
- 字数门禁第 N 次：vp_reason 首稿 409 超限，删「属攻击语义而非业务字面量」「cmd=」等修饰到 381 才过；写完立刻跑 `过程\check_verdict.py`（本次一次过）。

## 2026-11-26 CVE-2023-25914 单编号自动研判（Danfoss AK-SM800A 路径遍历，task ...183732-ieq2）
- 结论：**P2 / vp_addable=false / scan_addable=false / has_poc=false / in_wild=true**；Threat 43.8（KEV25+PoC0+EPSS10+CVSS8.8）+ Ruleability-DPI 10 = 53.8 → P2；Override 1 前置 ruleability≥15 不成立，KEV 不升 P0（与 41450 R=15 升 P0 形成门槛对照，可用来说明「刚好卡线」的差别）。
- Ruleability 拆解：Obs 2（HTTPS 管理面仅粗粒度请求）+ Root 2（仅通用 `../`，无端点/参数语义）+ Sep 3（正常 XML 配置读取与之重叠）+ Var 2 + Ver 1（仅公告、无 POC/环境/PCAP）= 10。
- **无 POC 的证据链三件**：TIP `poc_exists=0 / pocs=[]` + `api.github.com/search/repositories?q=CVE-2023-25914` total_count=0（`q=AK-SM800A` 也是 0）+ DIVD `csirt.divd.nl/cves/CVE-2023-25914/` 与 case `DIVD-2023-00025` 只有描述与「升级 3.3」建议，无端点/请求骨架。三源一致才敢写 `has_poc=false`（本例 PoC 计 0，不是 8/12）。
- 判否口径：写「范围排除」而非「无特征」——依据覆盖情况表说明页 `6QNDLi` A11 原文（不收录类型含「工控和固件」+ 前置「软件能安装在 DS Agent 支持部署的操作系统中」+ 「容易获取而非商业软件」），扫描侧再加「无包元数据版本锚点（固件包由厂商 spk 下发）」。
- 环境：`kevin.gtfkd.com` 仍 530（Cloudflare 1033），CISA 官方 KEV JSON（catalogVersion 2026.11.25 / count 1805）命中 dateAdded 2026-11-25 / dueDate 2026-11-28 / forensicTriage Yes；TIP 来源 `source=[cnnvd,nvd,circl,cisa]`，`first_category=物联网与工控`。
- 覆盖复核：三表 `32s1wX`/`kIqDC3`/`3qMXRb` 均 `total_matches=0`（revision **3743**，比昨日 3741 已滚动），sanity `CVE-2023-36845` 命中 3 条；`6QNDLi --find 不收录` 直接命中 A11 取原文，比 `+csv-get` 稳。
- 计分注意：DIVD 给 CVSS 9.9（S:C），NVD Primary 8.8 → §7.6 只取一个 Base，用 8.8；即使用 9.9（44.9+10=54.9）仍落 P2，结论稳健。
- verdict 字数：`priority_reason` 498→414→399 三轮才过 400，第一版把四类 Override 全展开最容易溢出。
- 2026-11-26 工作台自动研判 CVE-2023-25915（Danfoss AK-SM800A 输入验证不当 RCE，CVSS 9.9/8.8，CISA KEV 2026-11-25，dueDate 2026-11-28）：与同日 CVE-2023-25914 同设备同口径，双维判否。计分复核：KEV 25 + PoC 0 + EPSS 0.01431→10 + CVSS 9.9 = Threat 44.9；Ruleability 6（Obs2/Root1/Sep1/Var1/Ver1）⇒ 50.9 = base P2；Override 1 因 RB<15 不触发、Override 5（RB≤7）触发 ROUTE，final P2。三表 cells-search 全 0（revision 3743），sanity 用 32s1wX --find CVE-2023-36845 命中 B152/D152/F152 证通道正常；说明页 6QNDLi 用 --find 不收录 命中 A11 取「工控和固件」原文（+csv-get 按 sheet_id + range A11:D11 也能读到）。KEVin 仍 530，兜底 CISA 官方 KEV JSON（catalogVersion 2026.11.25）。GitHub search/code 401 → 用 search/repositories 双关键词（CVE 号 / AK-SM800A exploit）判 0 PoC。

## 2026-11-26 CVE-2026-133324 复核（单编号自动研判，183732 批次）
- 结论复现：final=P2 / vp=不可增补(ROUTE) / scan=不可增补(商业软件) / Confidence B，与 163141 批次一致；两批次独立验证说明认证绕过类判据稳定。
- 独立证据链（本次新增，可复用）：CISA KEV 官方 JSON（https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json）直连可读 catalogVersion 与 dateAdded，KEVin 镜像 530 时直接用此通道，不必绕 search 页面。
- Accenture 报告第 07 节原文 "Exact endpoints are not listed here" —— 这是判"无请求骨架、DPI 不可规则化"的一手依据，引用原文比自行推断更站得住；同页还给出 IOA 三件套（/awcuser/cgi-bin/ 陌生源未认证 POST → /pictures/ 新文件 → /pictures/*/shell.asp），可作为 ROUTE 后的替代检测层建议。
- 计分：KEV 25 + PoC 4 + EPSS 5(0.00414) + CVSS 5.3 = Threat 39.3；Ruleability 2+2+1+1+1=7 → 46.3 = base P2；Override 5 触发 route_required=true。KEV 命中但 ruleability<15 时 Override 1/2 都不成立，别把 KEV 当必然 P0。
- GitHub Search API 本机出口 403（限流），公开 POC 佐证改走 TIP pocs[] + 报告正文；TIP is_has_exp=1 与 poc_exists=0 会互相矛盾，以 pocs[] 与"是否公开可利用代码"为准。
- 报告长文本字段（vp_reason/priority_reason）用 PS 的 .Length 计中文字符，初稿 433/408 超 400 必须回删；写完用 ConvertFrom-Json 复查长度再定稿。
## 2026-11-26 CVE-2026-133968 单编号自动研判（MONAI Label 路径穿越 RCE，task ...183732-0jsj）
- 结论：**P0 / vp_addable=false / scan_addable=false / has_poc=true / in_wild=true**，epss 0.27157（98.5 pct）。Threat = KEV25+PoC16+EPSS18+CVSS9.8 = 68.8 + Ruleability-DPI 23 = 91.8 → P0；Override 1（KEV ∧ RB≥15）与 Override 3（pre-auth 网络 RCE ∧ PoC16 ∧ RB≥20）双命中，取高 P0。
- **新坑：覆盖情况表与本地发版包冲突时怎么办（本轮唯一实质判断）**。三表 32s1wX / kIqDC3 均 0 命中、TIP 
ule_details_v1.static=[]、
ule_exists=0，按 skill 字面「以覆盖表为准」应判未覆盖 → 会再起飞一个已存在的规则。实际证据链表明已发版：E:\AI-应急响应\rule_create\每周发版规则文件\CVE-2026-133968.xml 里 Identifier=4000875、RuleDate=2026-11-26、19 条 rule，合并总表.md 该行四道门禁 ✅，提交说明.txt = dd 6 rules by wr: …CVE-2026-133968…；DSM 侧 12226/4000872（11-25 中间版）也已导入。处理：判「已发版、台账未补录」→ vp_addable=false，并在 vp_reason 里显式写出冲突与补录动作（研发组补 32s1wX，TIP 回填 static）。判据：本地 
ule-identifiers.json 只登记到 4000866/4000872，最新号在**本期发版包 XML 的 Identifier 字段**里，台账不能当唯一事实源。
- **规则号会漂移**：同 CVE 出现 4000866(DSM 12221) → 4000872(DSM 12226) → 4000875(本期包)，三家都真实存在。写报告必须声明「下发以最新发版包号为准」，否则客户侧同漏洞多规则双告警。
- 扫描维度两源一致已覆盖：3qMXRb A5 行 csv-get A1:H8 读到 最新修改版本号/规则生产时间 均 2026.11.26。DPI 维度 kIqDC3 空属正常（自定义规则只进 32s1wX）。
- 环境：kevin.gtfkd.com 仍 HTTP 530（Cloudflare Tunnel 1033）→ KEV 用 NVD cisaExploitAdd=2026-11-23 + cisaActionDue=2026-11-26 + TIP in_the_wild=1 交叉确认，报告中注明降级。TIP API 正常（code 1000），key 走 ASIAINFO_TI_API_KEY。
- verdict 字数：首稿 vp_reason 458 / priority_reason 522 双超 400；压法 = 删括号解释与 TBUID 长串、公式只写数字序列（5+5+4+4+5），345/345/382 一次过。
- 2026-11-26 工作台自动研判 CVE-2026-134624（N-able MailAssure/SpamExperts LDAP 同步连接检查 SSRF，CWE-918，CVSS3.1 8.7 PR:H / CVSS4.0 9.3，CISA KEV 2026-11-23，dueDate 2026-11-26）：结论 **P1 / 双维判否 / has_poc=true / in_wild=true / Threat 52.3 + RB 7 = 59.3 → base P1，Override 5(RB<=7) 触发 ROUTE**。要点：①公开 POC（github cveForge/CVE-2026-134624）实际写的是 /admin/login 的 LDAP 注入 CWE-90 未授权绕过，与官方 SSRF 描述不符——POC 必须读 README/poc.py 核对漏洞类型，错配的 POC 只能计 8 分且不能作为 DPI 特征来源；②SSRF 类漏洞若目的 host/port 完全可控（域名/点分IP/十进制IP/端口）且攻击请求等于正常配置请求，Ruleability 必低（此例 Obs2/Root1/Sep2/Var1/Ver1=7），KEV 也升不了 P0；③KEVin 镜像仍 530，直连 CISA 官方 JSON 有效；④三表 cells-search 全 0（revision 3744），sanity CVE-2023-36845 命中 B152/D152/F152；⑤商业授权邮件安全网关（MailAssure）扫描维度按 6QNDLi A11 原文「容易获取而非商业软件」判否，KEV 专项同样要求可获取。

## 2026-11-27 WTI 安全威胁情报周报第 47 期「往期漏洞加固建议」填表返工
- **两张表分工**：3 列（漏洞名称/CVE编号/流量规则）是 TDA 侧填；6 列（dpi规则状态/版本 + 漏洞扫描规则状态/版本）才是 DS 侧填。DS 侧不要代填 3 列表。
- **内容填错**：第 47 期原表把本期（第 47 期）热点 VMware 123890、Mitel 133323、Drupal 132165、PHP 126714 填进「往期」表，实际应取**上一期（第 46 期）**热点：Puppet、Check Point PHP2Shell、Apache Roller、mod_http2、Java4Shell、NGINX、TeamCity、F5、Citrix、AMD。判据：打开上一期 WTI 第 1 节热点表取 CVE 清单，再查覆盖表三表。
- **格式错**：6 列表第一行是列名，但必须是 	body 内**普通 td 单元格**，不能做成 <thead>/<th> 标题行。用户口径原话：「取消标题行但保留第一行结构」。往期第 45/46 期都是这个结构。
- **状态口径**：已覆盖→已覆盖+发版日期；可增补未发版→预计{下周四}版本支持+暂无；评估后不支持→不在支持范围+暂无；两库都未覆盖且不满足增补→不写进表。
- **第 47 期正确 7 行**：Roller 129448（已覆盖 2026.11.26/已覆盖 2026.11.26）、mod_http2 119618（已覆盖 2026.11.26/预计2026.12.03版本支持）、Java4Shell 114938（已覆盖 2026.11.19/已覆盖 2026.11.19）、NGINX 123007/123633（不在支持范围/已覆盖 2026.11.26）、Check Point 109618/109619（已覆盖 2026.10.22/已覆盖 2026.10.22）。
- **block id 会变**：block_replace 后必须按内容关键字重新 fetch 定位；替换失败先查新 id 再重试（本轮第一次失败就是用了旧 id）。

## 2026-11-28 CVE-2026-120705（GeoServer WFS GetFeatureById XML注入，单编号自动研判）
- **结论：P0 / vp_addable=false / scan_addable=false / has_poc=true / in_wild=true**，但**两个 false 的原因是"已覆盖"而不是"不可规则化"**——写 verdict 与报告必须显式区分，否则下游会把 P0 当成"待研发"重复排期。计分：KEV 25（CISA KEV 2026-11-27，due 2026-11-30）+ PoC 12（`Crypto-Cat/geoserver-unauth-rce-poc` 有 `geoserver_preauth_rce.py` 端到端跑整条链、37 star，本步未内部复现故不记 16）+ EPSS 0（FIRST `total=0`、TIP `epss_info` 空，Cold Start 不压级）+ CVSS 3.1 8.6 = **Threat 45.6**；Ruleability-DPI 21（可见4 根因5 可分5 抗变4 可验证3）⇒ **66.6 → base P1，Override 1 强制 P0**。Override 3 不触发：本 CVE 自身是 XML 注入/文件读取+SSRF（CWE-91/611/918），链尾 RCE 是 CVE-2026-129242 的定性。
- **一条 DPI 规则覆盖链上多环的识别方法**：`32s1wX` 的 F 列（cve 列）可以是一条多编号串（本例 `row=868` F868=`CVE-2026-129242、CVE-2026-129243、CVE-2026-120705`，规则 4000871 名称只写 129242）。**`cells-search --find <CVE>` 能命中该串即已覆盖**，不要因为"标题是另一个 CVE"就误判未覆盖；反之也别把同产品别的 CVE 规则当成本 CVE 覆盖（双重确认 F 列原文 + 规则号）。
- **TIP 与三表同编号不同维度**：TIP `rule_details_v1.static` 里 `dpi_custom` 记的是 4000871（CVE 清单含本编号），`emergency` 记的是"漏洞扫描规则编号：CVE-2026-120705"，release_version 均 2026.11.26；三表 `kIqDC3`（趋势规则）0 命中属正常（本 CVE 走自定义规则而非趋势规则），别把 0 命中当成未覆盖。
- **环境实测（2026-11-28）**：`kevin.gtfkd.com` 仍 530 → CISA 官方 JSON `catalogVersion 2026.11.27 / count 1808`；NVD REST 对本编号返回 `published` 空（新编号未入库），以 TIP + GHSA 为准；EPSS 对未满 5 天的新编号常 `total=0`，按"无数据 0 分 + Override 6"处理，不要把 EPSS 缺失写成降级项。
- 脚本复用：`artifacts/01-judge1/过程/check_verdict.py`（14 字段/布尔真值/priority 枚举/三 reason 80–400/Threat 与 Priority 及 base priority 复算），本例一次通过（vp 326 / scan 249 / priority 296）。

## 2026-11-28 CVE-2026-136716（Drupal core 安装器状态校验不当 → 匿名重跑安装接管站点，CISA KEV）
- **结论：P1 / vp_addable=false / scan_addable=true / has_poc=true / in_wild=true**。计分：KEV 25（CISA 官方 JSON catalog 2026.11.27/count 1808，dateAdded 2026-11-27、dueDate 2026-11-30、ransomware Unknown、forensicTriage Yes；KEVin 镜像仍 530）+ PoC 8 + EPSS 10（FIRST 0.01212/0.68449/2026-11-27，TIP 0.01014 同档）+ CVSS3.1 9.8 = **Threat 52.8**；Ruleability-DPI 10（3+2+2+1+2）⇒ 62.8 → base P1，**Override 1 因 RB 10<15 不触发**，Override 3 类型不符（安装器状态校验缺失≠RCE/命令注入/反序列化），final P1。
- **「安装器/管理面可达」类漏洞的正确口径**（区别于 133324 的真·同构认证绕过，也区别于 133469 有 `j:{}` 标记的认证绕过）：利用请求就是在受影响安装状态的站点上匿名访问 `install.php` 并提交安装表单，**与全新安装的正常流量完全同构**，取不到 payload/魔数/gadget；唯一锚点是 `install.php` 路径 —— 属安装/管理面接口路径，按全局约束 11 与标准§五.6 **不能作判据**，且 `?q=install.php`/别名/重写即可绕过（Var 给 1）。判否写「无结构性不变量 + 路径不可作判据」，不要写「Drupal 不收录」——`32s1wX` 行 269（CVE-2020-28948/49）、行 565（CVE-2026-9082 SQLi）都是 Drupal 规则，注入类可写、状态类不可写，要按类分层说清。
- **PoC 成熟度新档位实测**：`googlesky/CVE-2026-136716` 有 vuln/guard 双镜像差分 lab + README 写明\"已安装但安装器可达→匿名重跑→user 1 接管\"，但 `poc/poc.py` 只是向模拟 worker `POST /check` 读 JSON 标志（`takeover`/`legit_ok`/`vulnerable`），**不含对真实 Drupal 的请求骨架/载荷** ⇒ 计 8（详细技术分析/Patch Diff 档），`has_poc=true` 但仍不记 12/16。判 POC 分必须读 poc 代码，只看 README 标题会虚高。
- **扫描维度可增补的三段式写法**（本例模板，评审爱看）：① 开源免费可获取（GPL）② 版本边界精确 + 落地锚点（`core/lib/Drupal.php` VERSION 常量 / `composer.lock` 的 `drupal/core`）③ **存在性二元探测**（受影响态 `/core/install.php` 返回安装器页面；修复态 403/404 或跳转 `update.php`）。漏洞依赖运行时状态时，\"版本 + 状态探测\"双条件比单版本命中更能站住脚。
- 覆盖双源：三表 32s1wX/kIqDC3/3qMXRb `cells-search` 全 0（revision 3781），sanity `CVE-2023-36845` 命中 B152/D152/F152（3 条）证明检索有效；TIP `rule_exists=0`/`static=[]` 一致 ⇒ 未覆盖。
- 环境：`drupal.org/sa-core-2026-019` 正文被 Drupal 站点 **Client Challenge（JS 挑战）** 拦住，厂商公告无法逐字核对 → 用 CISA KEV 摘要 + TIP description + POC README 三源交叉，Confidence 记 B 并在报告「数据来源与降级说明」写明。
- 名单自进化建议（待确认，未写入）：`software_lists.json`（updated 2026-11-10）**无 Drupal 条目**，但 DPI 三表有 Drupal 历史规则 ⇒ 建议加白名单 `{"n":"Drupal core","alias":["drupal","Drupal"],"scope":"both","cat":"内容管理/CMS"}`，不要加黑名单。

## 2026-11-28 CVE-2026-129243（GeoServer `service="x/WFS"` 授权绕过，GeoServer 未认证 RCE 链第 2 环）
- **链内单环单独研判的正确落点**：本环本身只是 CWE-863 授权绕过（CVSS v4.0 8.8），但 CISA KEV 2026-11-27 已收录（dueDate 2026-11-30，同批 120705 也入册，129242/129244/129245 **未**入册——链内各 CVE 的 KEV 状态必须逐条查，不能整链套用）⇒ `in_wild=true`、KEV 25 分。
- **计分实测**：KEV 25 + PoC 16（Crypto-Cat/geoserver-unauth-rce-poc 公开 Exploit + 内部链式 L1 复现出 root，跨过 12→16 分界线）+ EPSS 0（FIRST `total=0`、TIP 空，披露 5 天属 Cold Start）+ CVSS v4.0 8.8 = Threat 49.8；Ruleability-DPI 24（5 观测/5 根因/5 可分/4 抗变种/5 可验证）→ 73.8。**base P1，但 Override 1（CISA_KEV ∧ RB≥15）强制 P0**。授权绕过类**不要套 Override 3**（类型限定 RCE/命令注入/反序列化 RCE）。
- **"已有规则"判定的实证方法（本次关键）**：不能只看覆盖表/TIP 台账的规则号，必须 base64 解 `E:\AI-应急响应\rule_create\规则文件\Intrusion_Prevention_Rules.xml` 里 `PayloadFilter2/RuleXMLCLOB` 看判据字面量。本次三条 CVECacheClob=129242 的规则：4000869、4000870 只覆盖环 5（`/rest/security/usergroupservices`+`jdbc:hsqldb:file:`），**4000874 才含本环判据** `service="x/WFS"`/`service=x/WFS`/`service=x%2FWFS`+`xi:include`。
- **台账号错位（需研发复核，已在报告标注）**：覆盖表 `32s1wX` row868 与 TIP static 都把链规则登记为 **4000871**，但规则文件里 4000871 是 `Idunno.AntiCsrf __CSRFTOKEN`(131914)、2026-11-26 发版 map.txt 里 4000871 又是 Mitel 133323 ⇒ 规则号溯源会指错规则。结论不受影响（判据确在库），但研判报告必须写明，且建议以规则体为准修正台账。
- 结论形态：**P0 / vp_addable=false（已有规则）/ scan_addable=false（3qMXRb row8 已生产 2026.11.26）/ has_poc=true / in_wild=true / epss=null**。两维已覆盖时 verdict 仍给 P0（监控+通告级），但下游不会再起飞规则研发。
- 名单自进化（待确认，未落盘）：`software_lists.json` 无 GeoServer ⇒ 建议加白名单 `{"n":"GeoServer","alias":["geoserver","gs-ows"],"scope":"both","cat":"Web应用服务器/中间件"}`。
- 环境：`kevin.gtfkd.com` 仍 530，KEV 一律用 CISA 官方 JSON（本次 catalogVersion 2026.11.27 / count 1808）；GitHub 页面直连返回 HTML 噪声，用 `api.github.com/repos/<owner>/<repo>` 取 created/stars/description 判 PoC 成熟度。

## 2026-11-30 CVE-2026-133469（Xen Orchestra `authenticationToken=j:%7B%7D` 空对象认证绕过，CISA KEV）——应急链路 1/5「增补研判评估」复核实测
- **结论：P0 / 未覆盖 / vp_addable=true / scan_addable=true / Confidence B**。上游（2026-11-26 单编号研判）同结论，本步只做三表+TIP 复核 + EPSS 重算，未重复全量检索。
- **EPSS 是会变的，复用上游结论时必须重取**：上游记录 `0.01101 / 0.65258 (2026-11-25)`，本步（2026-11-30）TIP 与 first.org 双源一致给出 `0.33324 / 0.98761 (2026-11-29)` ⇒ EPSS 计分档位 **10 → 18**，Threat `60.8 → 68.8`，Priority `82.8 → 90.8`，结论从"基础分刚过 P0 线"变成"稳稳 P0"。**只抄上游分数会把报告写旧**；正确做法：结论（P0/可增补）可复用，数字必须重取并写「与上游差异」小节。
- **三表 0 命中必须带检索自检**，否则评审会怀疑「检索失效导致的假未覆盖」：同一会话用已知覆盖样本 `CVE-2026-109618` 复测 → `32s1wX` F796/B796/D796 命中、`3qMXRb` A91 命中，再报本编号 0 命中才可信。本步三表 revision=`3781`（`6QNDLi` modified 2026-11-26）与上游一致 ⇒ 表确实没被补过。
- **TIP 侧判断覆盖的三件套一起看**：`rule_exists=0` + `latest_rule_create_time=null` + `rule_details_v1.static/dynamics/traffic` 全空；只看 static 空可能只是维度填错。
- **KEVin 仍 530（已连续多日）**：KEV 用 TIP `in_the_wild=1` + `reference_list` 里的 CISA KEV 链接 + 上游 2026-11-25 收录日期，并在报告「数据来源」显式写「KEV 收录日期未二次独立确认」，别装作查过。
- **DPI 判据可写性（本例与 136716 的对照价值）**：136716 唯一锚点是 `install.php` 管理面路径 ⇒ 不可作判据、判否；本 CVE 的锚点是 **Cookie 值形态**（`authenticationToken` 取值 = JSON 空对象 `j:%7B%7D`/`%7B%7D`/`{}`），属结构性不变量、正常业务 token 恒非空 ⇒ 可写。**同样是"认证/安装类漏洞"，一个有语义标记一个只有路径，结论可以相反，别按 CVE 分类一刀切。**
- **两维度独立性要各写各的短板**：DPI 怕 HTTPS/反代重写（加密面不可见），扫描不怕；扫描怕无 Agent（黑盒外部不可判版本），DPI 不怕。写在同一段里互相顶替会被打回。
- **给下游（部署及复现）的输入提前备好**：受影响版本 5 条区间、修复 6.9.2/6.10.1（xo-server 5.211.2/5.213.1）、利用入口 `GET /rest/v0/users/me/authentication_tokens` + `Cookie: authenticationToken=j:%7B%7D`、成功判据（未认证 200 且返回 token 列表 / 修复版 401）、复现需补 attack+fixed 双 PCAP 才能把 Verifiability 从 3 升到 4–5。
- 产物结构沿用三段式：`intel.json`（侦察，含 coverage.source_a/b + self_check + judge）→ `00-outline.md`（骨架）→ `研判报告-<CVE>-<日期>.md`（一次成稿，17 列模板表 + 无占位残留 + 无 Key 明文）。

## 2026-11-30 CVE-2026-133303 扫描不可增补（仿真≠真实环境）
- 结论：`scan_addable=false`，理由「商业软件暂不支持（Mitel MiCollab 按 license 分发，无公开免费安装介质）」。
- 关键口径：Linux 侧的 `cve133303-vuln/fixed` 是 `php:8.2.36-apache` 高保真**仿真端点**，Windows 侧是 `stub_version_json.py` 的 HTTP **夹具**，都不是官方 MiCollab 真实安装。
- 因此：仿真/夹具跑通扫描脚本，只能证明脚本渠道与版本判据可执行，**不能证明真实环境可增补**。扫描可增补必须以真实环境部署 + 真实执行器验证为前提。
- 硬性规定：商业闭源且无法真实部署 → 扫描不增补，不进入扫描开发流程（route 不插 scan 泳道）。

## 2026-11-30 CVE-2026-116779（FreeSWITCH SIP MESSAGE 命令注入，CISA KEV）——应急链路 1/5「增补研判评估」实测
- 结论：**P0 / 未覆盖 / vp_addable=true / scan_addable=true / Confidence B**（Threat 64.8 + Ruleability 21 = 85.8）。三表 32s1wX / kIqDC3 / 3qMXRb 与 TIP 
ule_details_v1.static 全空，双源一致。
- **三表 0 命中必须带对照自检**（沿用 133469 口径）：同会话用 CVE-2026-109618 复测 → 32s1wX B796/D796/F796、kIqDC3 F9334/9343/9352/9356、3qMXRb A91 均命中，再报本编号 0 命中才可信；另用裸数字 116779 复检排除格式差异。表 revision=3781（与 133469 步一致，说明这两周表没被补过）。
- **SIP/文本协议类漏洞的 DPI 判据范式**：不要用版本串/UA（可伪造），取「协议方法 + 受影响参数的结构形态」。本条钩子是 sofia_presence_handle_sip_i_message() 把 To user 按 + 拆、左侧当 chat proto 选择器且无白名单 ⇒ 判据 = MESSAGE 方法 + To/Request-URI userinfo 前缀 pi+（pi 是固定字面量，且只有 api 会落到 switch_api_execute）。变体覆盖：%2B、大小写、%20 空格编码、TCP 拆包按 Content-Length 重组。
- **误报边界写在报告里给研发**：必须入向限定（服务端内部 chat plan 可能合法发出 pi+ 出向流量），且只认 pi，不含 event/json 等其它 proto ⇒ 所以 Separability 给 4 而不是 5。
- **扫描判据双路径**（两者独立可写）：①OPTIONS 响应 Server: FreeSWITCH-mod_sofia/1.10.x 版本串；②主动发 MESSAGE To: <sip:api+status@t>，1.11.3+ 回 **403**（enable-chat-api-proto gate）而受影响版回 2xx/401 ⇒ 结构性响应差异，比版本串硬。信噪要求：两路都中才算确认，单路标疑似。
- **PoC 成熟度只给 12 分不虚高**：7 条公开 PoC + nuclei 模板 + 完整请求骨架，但未内部实机复现（12→16 的分界线就是复现），复现由后续「部署及复现」步补，成功后升 16、Confidence 升 A。
- **一个容易漏的利用细节（影响复现脚本）**：switch_core_chat_send() 入队异步、sofia 立刻回 202，**2xx 不等于命令执行成功**，必须带外（DNS/反连）确认；To user 因 char proto[512] 上限约 500 字节，长命令要分两步；命令内 + 必须 %2B。抓 attack pcap 时这些都会影响"命中"判读。
- EPSS 双源同取（TIP 与 first.org 均 0.43693 / 0.99051，date 2026-11-29），不抄上游数字。

- **2026-11-30 应急链路「增补研判评估」CVE-2026-133303（Mitel MiCollab AWV XML 注入 CWE-91，CVSS 9.8，CISA KEV 2026-11-25）复跑**：上游 verdict 已给 P0/vp_addable=true/scan_addable=false，本步只补覆盖复核即出稿 —— lark-cli sheets +cells-search 三表 32s1wX/kIqDC3/3qMXRb 	otal_matches=0（revision 3781），自检 CVE-2023-36845→32s1wX B152/D152/F152、CVE-2026-109618→3qMXRb A91 证明通道有效；TIP 
ule_exists=0/static=[] 一致 ⇒ 未覆盖。要点：①**TIP poc_exists 会在两次调用间漂移**（上游记 1，本次实测 0/pocs=[]，但 is_has_exp=1/is_exploitable=1），报告必须留痕口径差异，PoC 面按「有 Exploit Primitive 技术分析、无公开 exp」计 8/20，不改 P0；②CWE 是 **CWE-91 XML Injection** 不是 CWE-611，判据不能照抄 XXE 模板，要写 <?xml/<!DOCTYPE SYSTEM|PUBLIC/<!ENTITY 指向 file:/http:/php:/expect: 并叠加 AWV URI 前缀；③6QNDLi 用 +workbook-info 取 sheet_name=说明 后 +csv-get --range 说明!A1:D20 一次读全 A11 口径（比 --find 不收录 更完整），末句「软件需容易获取而非商业软件」是扫描判否的唯一硬依据；④Accenture 报告（accenture.github.io/cyber-intelligence/micollab-exploitation/）给的是入侵时间线不是 URI 字面量，/awcuser/cgi-bin/ 仍需复现确认，禁止直接写进规则；⑤结论稳定 P0 / Threat 50.8 + Ruleability 20 = 70.8 → base P1，Override 1（KEV 且 RB≥15）强制 P0，下次发版 2026.12.03。