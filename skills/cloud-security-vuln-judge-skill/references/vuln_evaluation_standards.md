# 漏洞研判标准（v2.5.0）

> 与 `SKILL.md` Step 2 配套。按本文顺序执行（黑白名单 → 已有规则 → POC/虚拟补丁 → 漏洞扫描 → Threat + Ruleability + Override）。优先级评定与可增补性相互独立。详细情报源调用见 `INTEL_SOURCES.md`。

## 一、基本事实确认

- **远程漏洞**：CVSS 向量为 AV:N 或 AV:A，或描述确认可远程利用。来源：亚信漏洞库查询 MCP / API。
- **利用协议**：攻击流量为 TCP 或 UDP。来源：亚信漏洞库查询 MCP / API、联网搜索。
- **明文流量**：攻击流量必须原始即为明文（TCP/UDP 明文，非 TLS/HTTPS/SSH 等加密封装），虚拟补丁才能提取特征。

## 二、黑白名单匹配

将影响软件与 `references/software_lists.json` 各条目按 `n`/`alias` 做大小写不敏感匹配：

- 命中**白名单**：对应 `scope` 维度视为在收录范围，继续该维度研判。
- 命中**黑名单**且 `scope` 覆盖当前维度（`both` 或对应维度值）：该维度直接判定"不可增补"，原因取条目 `r` 字段。
- 命中黑名单但 `scope` 不覆盖当前维度：不影响该维度。如 `scope: scan` 仅禁止漏洞扫描增补，虚拟补丁仍可研判。
- 未命中任何名单：正常研判，完成后按 SKILL.md「黑白名单自进化」征询是否收录。

## 三、已有规则判定

检查 `rule_details_v1.static`（含 `type`、`details`）：

| `type` | 条件 | 结论 |
| :--- | :--- | :--- |
| `dpi_trend` / `dpi_custom` | `details` 含有效规则编号 | 虚拟补丁记为"已有规则"，跳过增补分析 |
| `emergency` | `details` 含有效规则编号 | 漏洞扫描记为"已有规则"，跳过增补分析 |

流量规则与 DPI、漏洞扫描规则无关，不评估。

## 四、POC 判定（虚拟补丁前提）

读取 `poc_exist` 字段：

| `poc_exist` | 处理方式 |
| :--- | :--- |
| `1` / `true` | 逐条验证 POC/参考链接可用性（可访问、内容与漏洞相关、含可利用细节或请求特征），≥1 条可用即满足 |
| 空 / 缺失 / `0` / `null` | 不得直接判定无 POC。按参考链接推断：指向 GitHub、Exploit-DB、PacketStorm、Nuclei 模板、Metasploit、Seebug 等利用库，或标题/摘要含 exploit、POC、RCE、利用等关键词，或文章含可提取的攻击请求/流量特征 → 满足；仅为厂商公告/补丁说明/邮件列表 → 无 |

从 POC/博客提取流量特征时，须确认该流量为明文（见「基本事实确认」）；若 POC/博客仅给出加密流量且无法得到明文，视为无法提取特征，虚拟补丁不可增补。
推断仍无 POC 时，联网补充检索（GitHub、Exploit-DB 等）；最终无有效 POC/技术参考链接 → 虚拟补丁"不可增补"。

## 五、虚拟补丁增补标准

准入前置条件（全部满足）：

1. 远程漏洞（CVSS AV:N / AV:A）
2. 攻击流量协议为 TCP 或 UDP
3. 影响 OS 在 DS Agent 支持范围内（跨平台通用软件默认覆盖）
4. 软件在收录范围 / 云主机安全场景内（按黑白名单匹配结果判定）

规则编写条件（全部满足）：

1. 可从 POC/EXP/分析报告中提取与漏洞根因或利用步骤直接相关的 payload 或关键 TCP/UDP 流量特征（请求/响应字段、二进制/文本载荷、魔数、命令结构、反序列化 gadget 链标识等）
2. 检测方向明确（请求侧 client→server 或响应侧 server→client）
3. 攻击流量特征与正常业务流量可区分，误报漏报可接受
4. 攻击流量原始即为明文（非 TLS/HTTPS/SSH 等加密封装）
5. 相对已有通用规则（SQLi、命令注入、路径穿越、文件上传等）有明确新增检测价值，针对该漏洞特有利用路径/函数/参数/协议字段
6. 不以产品名（Server/X-Powered-By）、User-Agent、版本字符串等通用字段作为唯一检测依据

任一不满足即判定"不可增补"，注明具体原因。

## 六、漏洞扫描增补标准

准入前置条件（全部满足）：

1. 软件非商业软件，可免费获取和下载
2. 软件在收录范围 / 云主机安全场景内（按黑白名单匹配结果判定）
3. 影响 OS 在 DS Agent 支持范围内

## 七、漏洞规则研发优先级模型

本模型用于回答两个问题：这个漏洞有多值得优先关注？当前检测引擎是否值得立即投入规则研发？

采用 **Threat Score + Ruleability + Override Rules** 的 100 分制，而不是单纯依赖 CVSS 或 EPSS。

### 7.1 数据字段准备

研判前须尽量采集以下字段，缺省时按对应规则取默认值：

```text
cve
epss, epss_percentile, epss_date
cisa_kev, vulncheck_kev, canary_hit, ransomware_use, confirmed_exploitation, scanning_only
poc_level, poc_reproduced
cvss_version, cvss_base
attack_vector, privileges_required, user_interaction, vulnerability_type
ruleability_observability, ruleability_root_cause, ruleability_separability,
    ruleability_variant_resistance, ruleability_verifiability
```

### 7.2 评分结构

| 模块 | 满分 | 作用 |
| :--- | ---: | :--- |
| KEV / 在野利用 | 25 | 衡量真实攻击证据 |
| PoC / Exploit Maturity | 20 | 衡量利用成熟度 |
| EPSS | 20 | 衡量未来 30 天利用概率 |
| CVSS Base | 10 | 衡量技术严重性 |
| Ruleability | 25 | 衡量当前检测引擎的规则化价值 |
| **总计** | **100** | |

公式：

```text
Threat Score = KEV Score + PoC Score + EPSS Score + CVSS Score
Priority Score = Threat Score + Ruleability Score
```

### 7.3 EPSS 评分（20 分）

只使用 EPSS probability 计分；EPSS Percentile 不重复计分，仅用于同分排序。

| EPSS probability | 分数 |
| ---: | ---: |
| ≥ 0.50 | 20 |
| 0.20 - 0.4999 | 18 |
| 0.10 - 0.1999 | 16 |
| 0.05 - 0.0999 | 14 |
| 0.02 - 0.0499 | 12 |
| 0.01 - 0.0199 | 10 |
| 0.005 - 0.0099 | 8 |
| 0.001 - 0.00499 | 5 |
| < 0.001 | 2 |
| 无数据 | 0 |

须保存：`epss`、`epss_percentile`、`epss_date`、`epss_points`。

### 7.4 KEV / 在野利用评分（25 分）

| 状态 | 分数 | reason code |
| :--- | ---: | :--- |
| CISA KEV | 25 | `CISA_KEV` |
| VulnCheck KEV + Canary / Ransomware / 多来源确认 | 23 | `VULNCHECK_KEV`、`CANARY_HIT`、`RANSOMWARE_USE` |
| VulnCheck KEV | 20 | `VULNCHECK_KEV` |
| 厂商或可信安全机构确认真实在野利用 | 15 | `CONFIRMED_EXPLOITATION` |
| 仅扫描 / 探测活动 | 8 | `SCANNING_ONLY` |
| 无在野利用证据 | 0 | — |

### 7.5 PoC / Exploit Maturity 评分（20 分）

| PoC 状态 | 分数 |
| :--- | ---: |
| 无 PoC / 理论漏洞 | 0 |
| 私有 PoC、截图或作者声明 | 4 |
| 详细技术分析、Patch Diff、Exploit Primitive、Request Skeleton | 8 |
| 公开 PoC，可人工构造触发 | 12 |
| 公开 Exploit，且内部或多来源复现成功 | 16 |
| 成熟、低门槛、武器化 Exploit / Exploit Framework | 20 |

内部复现成功是 12 → 16 的核心分界线。

### 7.6 CVSS 评分（10 分）

直接使用 CVSS Base：

```text
CVSS Score = CVSS Base
```

优先级：`CVSS v4 Base` → `CVSS v3.1 Base`。不叠加 CVSS Threat / Temporal 分数（PoC、KEV、EPSS 已分别计分）。

### 7.7 Ruleability 评分（25 分）

拆成 5 个维度，每项 0~5 分：

```text
Ruleability = Observability + RootCauseFeature + Separability + VariantResistance + Verifiability
```

#### 7.7.1 Observability（可观测性）

| 分数 | 标准 |
| ---: | :--- |
| 5 | Exploit 核心数据完全可见 |
| 4 | URL decode / Base64 / decompress 后可见 |
| 3 | 需要 TCP / HTTP 重组或状态关联 |
| 2 | 只能看到部分核心特征 |
| 1 | 只有间接行为或弱特征 |
| 0 | 当前检测引擎不可见 |

#### 7.7.2 RootCauseFeature（根因特征）

| 分数 | 标准 |
| ---: | :--- |
| 5 | 可定位 endpoint/function/parameter + exploit semantic |
| 4 | 可定位漏洞入口 + 关键参数 + 攻击结构 |
| 3 | 可定位组件级异常 |
| 2 | 只能依赖若干弱组合特征 |
| 1 | 只有通用攻击字符串 |
| 0 | 无法构造漏洞特异性特征 |

理想特征结构：`URI + Action/Function + Vulnerable Parameter + Exploit Semantic`。

不推荐仅以 `wget`、`curl`、`cmd.exe`、`powershell`、`;`、`||` 等作为唯一检测依据。

#### 7.7.3 Separability（正常/恶意可分性）

| 分数 | 标准 |
| ---: | :--- |
| 5 | 正常业务几乎不会出现该组合 |
| 4 | 多条件组合后误报极低 |
| 3 | 存在一定正常业务重叠 |
| 2 | 误报风险明显 |
| 1 | 很难区分正常与恶意 |
| 0 | 无法稳定区分 |

#### 7.7.4 VariantResistance（抗变种能力）

| 分数 | 标准 |
| ---: | :--- |
| 5 | 基于协议/漏洞语义，覆盖主要变形 |
| 4 | 覆盖常见编码、空白、参数顺序变化 |
| 3 | 覆盖主要公开 PoC family |
| 2 | 强依赖 PoC 具体结构 |
| 1 | Literal IOC，轻易绕过 |
| 0 | 几乎没有泛化能力 |

须重点考虑：URL encoding、double encoding、case variation、whitespace、separator variation、parameter order、chunking、fragmentation。

#### 7.7.5 Verifiability（可验证性）

| 分数 | 标准 |
| ---: | :--- |
| 5 | 漏洞环境 + PoC + PCAP + 正样本 + 负样本齐全 |
| 4 | 已复现 PoC，且有 PCAP / Request |
| 3 | 技术细节足以人工构造 |
| 2 | 有 PoC，但没有实际环境 |
| 1 | 仅 Advisory / 描述 |
| 0 | 无法验证 |

### 7.8 默认优先级

| Priority Score | 优先级 | 含义 |
| ---: | :--- | :--- |
| 75 - 100 | P0 | 紧急增补 |
| 55 - 74.9 | P1 | 高优增补 |
| 35 - 54.9 | P2 | 正常增补 |
| < 35 | P3 / WATCH | 暂不投入，持续监控 |

### 7.9 Override Rules

单纯总分不足以覆盖真实规则研发决策，增加以下强制规则。被覆盖的漏洞仍保留 `base_priority` 与 `forced_priority` 两个字段。

#### Override 1：CISA KEV

```text
IF cisa_kev == true
AND ruleability >= 15
THEN P0
```

#### Override 2：高置信真实利用

满足任一：`VulnCheck Canary`、`Ransomware Use`、`Vendor Confirmed Exploitation`、`Multiple Credible Exploitation Sources`，且 `ruleability >= 15`，则 `P0`。

#### Override 3：Pre-auth Network RCE

```text
Network reachable
AND Privileges Required = None
AND User Interaction = None
AND vulnerability_type in {RCE, Command Injection, Deserialization RCE}
AND poc_points >= 12
AND ruleability >= 20
=> Priority 至少为 P1
```

#### Override 4：极高 EPSS

```text
IF epss >= 0.50
AND ruleability >= 15
THEN Priority 至少为 P1
```

#### Override 5：不可规则化

```text
IF ruleability <= 7
THEN:
    不建议当前引擎强行研发规则
    标记 ROUTE
```

即便 `CISA KEV = Yes`、`CVSS = 10`、`EPSS = 90%`，也应优先转向其他 Detection Layer：DPI、IOA、YARA、Memory、File、Log、Vulnerability Scanner。

#### Override 6：新漏洞 Cold Start

新披露漏洞如果满足 `Pre-auth + Network RCE + Public PoC + High Ruleability`，不得仅因 EPSS 暂时较低而自动降为低优先级。

### 7.10 Engine-specific Ruleability

建议将 Ruleability 按引擎拆分：

```text
ruleability_dpi
ruleability_ioa
ruleability_yara
ruleability_memory
```

同一 CVE 可针对不同引擎分别评分：

```text
Threat Score = 60
DPI Ruleability = 4  => DPI Score = 64  => 不适合 DPI，ROUTE
IOA Ruleability = 23 => IOA Score = 83  => P0
```

`recommended_engine` 取 Ruleability 最高的可用引擎；若所有引擎 Ruleability 均 ≤7，则 `route_required = true`。

### 7.11 Data Confidence

该字段不参与 100 分，但用于控制自动化决策可信度。

| 等级 | 定义 |
| :--- | :--- |
| A | 官方 + 多源一致 + 内部复现 |
| B | 权威来源，但存在版本/细节差异 |
| C | 单一第三方来源或未经验证 |

规则：`Confidence == C AND final_priority == P0` 时，进入人工复核队列。

### 7.12 推荐数据结构

```text
cve

epss
epss_percentile
epss_date
epss_points

cisa_kev
vulncheck_kev
canary_hit
ransomware_use
confirmed_exploitation
scanning_only
kev_points

poc_level
poc_reproduced
poc_points

cvss_version
cvss_base
cvss_points

attack_vector
privileges_required
user_interaction
vulnerability_type

ruleability_observability
ruleability_root_cause
ruleability_separability
ruleability_variant_resistance
ruleability_verifiability

ruleability_dpi
ruleability_ioa
ruleability_yara
ruleability_memory

threat_score
priority_score

base_priority
forced_priority
final_priority

recommended_engine
route_required
reason_codes
data_confidence
```

### 7.13 推荐输出格式

```text
CVE-XXXX-YYYY
Score: 81.0
Priority: P0
Threat: 58.0/75
Ruleability-DPI: 23/25

Reasons:
CISA_KEV
PUBLIC_POC
PREAUTH
NETWORK_RCE
HIGH_RULEABILITY

Confidence: A
Recommended Engine: DPI
```

## 八、软件收录范围

以 `references/software_lists.json` 白名单为准，原则覆盖云主机常见服务端组件：Web 服务器/中间件/应用框架、数据库/缓存、容器/编排、操作系统组件、AI 组件与助手。纯客户端、浏览器插件、网络设备、工控/固件、云端 SaaS 不在收录范围。

## 九、DS Agent 操作系统兼容性

支持 x86_64 与 ARM64 架构。

### Windows

- **服务器**：Windows Server 2003-2025
- **桌面版**：Windows 7-11

### x86_64

- **Red Hat 系**：RHEL 5.x-9.x、CentOS 5.x-9.x、Rocky Linux 8、AlmaLinux 8.x-9.x、Fedora 31-35
- **Debian 系**：Debian 5.x-12.x、Ubuntu 8-24.04、Deepin 15
- **SUSE 系**：SLES 11.x-15.x、openSUSE Leap 10.x-13.x
- **其他国外常用linux**：Oracle Linux 5.x-9.x、Amazon Linux AMI release 2018
- **信创**：中标麒麟 V7.x-V8.x、中科红旗Redflag 8-9、银河麒麟 V10-V10SP3、Euler 2.0SP5、中兴新支点 CGS V4-V6、统信 V20、BC-Linux V21.10、普华 iSoft Server OS5.1、凝思 V6+、CTyunOS、openEuler 22.03-24.03、AnolisOS V7.9-V8.9、腾讯TOS V2.4-V3.1、Alinux
- **云平台**：Alibaba Cloud Linux 2/3
- **虚拟化**：VMware ESXi 6.5-8.0

### ARM64

- CentOS 7.x
- **信创**：银河麒麟 V10、统信 UOS、中标麒麟 V7.x、普华 V5.x、凝思 V6.x、KylinOS V10、鲲鹏、飞腾、龙芯(LoongArch)
- openEuler 20.03/22.03/24.03 LTS、BC-Linux for Euler 21.x-22.x

### 不兼容（直接排除）

- macOS / iOS / iPadOS / tvOS
- Android
- 网络设备专用系统（Cisco IOS、FortiOS、Junos、ScreenOS 等）
- OpenBSD、PAN-OS、OPNsense、Citrix NetScaler
- 其他嵌入式/工控专用系统

### 兼容性判定

1. 漏洞仅影响不兼容 OS → 虚拟补丁和漏洞扫描均不可增补
2. 漏洞影响兼容 OS（含跨平台软件）→ 进入后续研判
3. OS 未明确但影响软件为跨平台通用软件（Java 应用、Nginx、Tomcat、数据库等）→ 默认覆盖，进入后续研判
