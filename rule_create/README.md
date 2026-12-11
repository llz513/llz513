# rule_create 工作目录说明

> 本目录工作流已固化为可复用 skill：`ds-dpi-rule-create`（含"用户提供 POC 时第二阶段必须先做根因验证"约束）。会话中给出漏洞编号或增补表格即可触发。

DPI 漏洞规则（虚拟补丁）生产线，三阶段流水线：

```
第一阶段                第二阶段                      第三阶段
根因分析+POC提取   →   规则编写+对抗/误报漏报分析   →   工具校验 + 格式化产出
(AI 查情报/通告)      (AI 依据语法参考)              (validator → 飞书增补表格 → rules_create.py)
产物: 根因分析文档      产物: 规则分析文档              产物: 平台规则 XML + attack.pcap
```

## 目录结构

```
rule_create\
├── rules.xlsx                      【已废弃】旧台账，止于 2026-11-05 批次；进料单已改为飞书增补表格
├── rules_create.py                 【第三阶段】规则+PCAP 生成脚本（1922 行）
├── rule_number.ini                 【状态】dpi_vul 拆分起始编号，脚本自动维护，当前 232
│
├── 分析文档\                        【第一/二阶段产物】{编号}_根因分析.md、{编号}_规则分析.md、{编号}.rulexml
├── tmp\                            【中间产物】批次 xlsx、构建脚本、writes.json；兼作校验器 TEMP 重定向目录
│
├── DPI编写参考\                     【第二阶段依据】
│   ├── 规则内容\                    811 个往期规则 dpi_vul_202500001 ~ 202600378（风格模仿对象）
│   └── 规则语法\                    Beginner Guide - DPI Language（译）.md（507 行官方语法手册：
│                                  pat/state/distmax/distmin/case/drop/寄存器/if/break/算术位运算）
│
├── 规则文件\                        【第三阶段输出①】CVE-*.xml 单规则
│                                 + Intrusion_Prevention_Rules.xml 合并总表
│                                 + dpi_vul_2026{NNN}_{厂商}.xml 拆分结果（发版命名格式）
│
├── pcap文件\                        【第三阶段输出②】{编号}.attack.pcap 攻击流量包
│
└── dpi-rule-validator-1.5.14-windows-x64\   【第三阶段】官方校验工具 1.5.14
    ├── validate_and_compile_rule.cmd   一体入口：静态检查(--fail-on warning) + DSC 编译
    ├── validate_rulexml.cmd            仅静态检查（.rulexml 裸规则片段）
    ├── validate_rules.cmd              仅静态检查（PayloadFilter2 导出格式）
    ├── validate_rule_set.cmd           仅静态检查（规则集/合并总表）
    ├── dsc_compile_rule.cmd            仅 DSC 编译（单规则）
    ├── dsc_compile_folder.cmd          仅 DSC 编译（整个目录）
    ├── offline_pcap_validate.cmd       规则 × PCAP 离线语义推演（验证规则能否命中攻击包）
    ├── schema\dpi-filter.xsd           规则 XML 的 XSD 约束
    ├── docs\offline-pcap-validation.md 离线推演原理与退出码说明
    └── examples\                       输入格式样例（.rulexml 裸片段/PayloadFilter2/VSU）
```

## 第一阶段：根因分析 + POC 提取（AI 执行）

**输入**：一个漏洞编号（CVE/AVE/CNVD/CNNVD）。

**信息来源**（按可信度排序）：
1. 官方安全通告、厂商补丁 / Commit diff（根因定位最可靠）
2. 公司 MCP 漏洞库、TIP 威胁情报（内部数据，含 AVE 编号）
3. CNNVD/CNVD、NVD、CISA KEV 等公开库
4. 公开 POC/EXP（GitHub、nuclei-templates、Exploit-DB 等）

**分析内容**：受影响组件与版本、漏洞类型、代码级根因（触发点、可控输入、缺失校验）、攻击向量与前置条件、网络层可利用特征。

**POC 提取**：一般为 HTTP 请求包原文（非 HTTP 协议则保留原始字节流说明）。

**产物**：`分析文档\{编号}_根因分析.md`，含完整 POC。

## 第二阶段：规则编写 + 攻防对抗/误报漏报分析（AI 执行）

**输入**（二选一）：
- 第一阶段的根因分析文档 + POC → 从零编写 DPI 规则；
- 用户直接提供 POC + 已有规则 → 只做对抗与误报漏报分析并修订。

**编写依据**：
- 语法：`DPI编写参考\规则语法\Beginner Guide - DPI Language（译）.md`
- 风格：`DPI编写参考\规则内容\` 往期 811 条规则——典型结构为
  "方法+URI 锚定 state → 请求行闭合 `|20|HTTP/` → 头体分界 `|0d 0a 0d 0a|` → 攻击特征 `drop; stateset 0;`"

**攻防对抗性分析**（逐项给出规则是否稳健的结论）：
- 编码绕过：URL 编码/双重编码、Unicode、大小写混合、分块传输
- 路径变形：多余斜杠、`./`、路径参数、可选前缀
- 协议层：参数污染、Content-Type 伪装、方法改写、HTTP 版本差异
- 特征变异：等价 payload 替换、注释/空白插入

**误报漏报率分析**：特征字节在正常业务流量中的出现概率、锚点（URI/参数名）独特性、state 链长度与性能开销、过宽/过窄特征段的修订建议。

**产物**：`分析文档\{编号}_规则分析.md`，含**完整最终规则内容**（`<rule ...>` 片段全文）。

## 第三阶段：工具校验 + 格式化产出

进料单 = **用户当次指定的飞书增补表格**（wiki 链接的电子表格；列：漏洞编号/规则内容/POC 链接/POC/date/requirements）。本地 rules.xlsx 已废弃。

### 1. 语法校验（先过这关再生成）

第二阶段的规则片段存为 `.rulexml`（裸规则片段即可，校验器直接支持，见 `examples\dsc-input-decoded.rulexml`）：

```powershell
cd E:\AI-应急响应\rule_create\dpi-rule-validator-1.5.14-windows-x64
$env:TEMP='E:\AI-应急响应\rule_create\tmp'; $env:TMP='E:\AI-应急响应\rule_create\tmp'   # dsc.exe 写 %TEMP% 会被 ACL 拒，必须重定向
.\validate_and_compile_rule.cmd "E:\AI-应急响应\rule_create\分析文档\CVE-XXX.rulexml"
```

- 静态阶段固定 `--fail-on warning`，有 warning 即不通过。
- 不通过 → 回第二阶段修订，重新校验。

### 2. 规则回写飞书增补表格

校验通过后，把最终规则（去注释）写入飞书表格对应行的**规则内容**列（`+cells-set --writes` 逐格写入，回读验证）；POC/链接/date/requirements 用户已填则不动、缺则补齐。

### 3. 拉取本批行，跑生成脚本

从飞书表格只拉取**本批漏洞行**构建 `tmp\rules_batch_yyyyMMdd.xlsx`（禁止整表重跑：旧行会重新 enrichment 且重占编号），备份旧合并总表后：

```powershell
cd E:\AI-应急响应\rule_create
cmd /c "echo y| python rules_create.py tmp\rules_batch_yyyyMMdd.xlsx"
```

脚本自动完成：漏洞信息 enrichment（AVE→公司 MCP；其他→CNNVD→TIP→MCP→兜底）→ DeepSeek/Kimi 翻译中英分离（Name/Desc 纯英文、ZhName/ZhDesc 纯中文）→ 输出：
- `规则文件\{编号}.xml`（单规则 Export/PayloadFilter2 格式）
- `规则文件\Intrusion_Prevention_Rules.xml`（合并总表）
- `规则文件\dpi_vul_2026{NNN}_{厂商}.xml`（按 rule_number.ini 起始编号拆分，结束后交互确认更新编号）
- `pcap文件\{编号}.attack.pcap`（scapy 生成，完整 TCP 握手/响应/挥手，自动校正 Content-Length；五元组在脚本顶部配置，当前 10.28.194.124:45678 → 10.22.16.77:80）

POC链接 与 POC 报文填错列时脚本按内容自动归类（http(s):// 开头=链接；GET/POST 开头带 HTTP/=报文）。

### 4. 命中复核（可选）

```powershell
.\offline_pcap_validate.cmd "E:\AI-应急响应\rule_create\规则文件\CVE-XXX.xml" `
  "E:\AI-应急响应\rule_create\pcap文件\CVE-XXX.attack.pcap" --output ".\output\pcap.json"
```
退出码：0=模型命中 / 1=可判定未命中 / 2=输入或工具错误 / 3=语义或流量不完整无法判定。缺 TCP 握手默认 `--midstream auto` 自动评估，无需补造 SYN。

## 注意事项（已知坑）

1. **编号撞车**：`规则文件\` 下 dpi_vul_202600220~225 存在两批不同厂商的文件（10/28 的 Plex 系 + 11/5 的 Adobe/DedeCMS/sgl/vLLM 等），是 rule_number.ini 未及时更新导致的重号。发版取号段时务必按修改时间甄别，取最新一批。
2. **Token 时效（已解决）**：CNNVD 业务接口实测不校验 token（X-Sign 游客签名为真校验，每次现场生成），CNNVD_TOKEN 已留空置灰，无需再更新；TIP 长期使用建议申请开放平台长效 token 填入 `TIP_API_TOKEN`（一次性）；MCP 的 X-API-KEY 长效。
3. **pcap 追踪不到 HTTP 流**：先查 `%APPDATA%\Wireshark\disabled_protos` 是否误禁用了 `http`（2026-11-11 实机案例，删除该行即恢复）；再确认端口在 Wireshark 默认 HTTP 端口表（脚本默认目标端口已固定为 80）；脚本生成的 pcap 自带完整握手与校正后的 Content-Length，结构本身不是问题源。
4. **scapy 为可选依赖**：未安装时只跳过 PCAP 生成，不影响 XML。安装：`pip install scapy`。
5. **pcap 命名**：脚本统一产出 `*.attack.pcap`；目录中 `CVE-2026-83542.pcap`（11/10）为手工放入的外部抓包，非脚本产物。
6. 校验工具的"静态通过+DSC 接受+离线命中"不代表真实引擎装载结果，生产结论以匹配版本的隔离环境回放为准。
