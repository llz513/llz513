---
name: emergency-vuln-response
description: 应急漏洞响应总编排（工作目录 E:\AI-应急响应\skills\emergency-vuln-response）：输入一个或多个 CVE/AVE/CNVD/CNNVD/GHSA 编号（可附情报链接或 POC），按「E0 情报采集 → E1 准入研判 → G0 路线确认 → E2 规则生产（DPI/扫描脚本/复现验证，按研判裁剪）→ E3 检测验证 → G1 验证确认 → E4 对外输出（应急文章/订阅号）→ E5 落表归档与知识沉淀 → E6 收尾」流水线执行，G0/G1/G2 三道人工闸门，固定节点播报，runs/ 目录状态文件支持断点续跑。当用户给出漏洞编号并说「应急」「应急响应」「走应急流程」「漏洞应急」「这个漏洞跟一下」时使用。规则库例行发版不走本 skill（走 ds-*-release / ds-vulnscan-pipeline）；只研判不响应时直接用 cloud-security-vuln-judge-skill。
metadata:
  version: "1.0"
  author: YG
  created: "2026-11-18"
---

# 应急漏洞响应 · 总编排（emergency-vuln-response）
> **全局铁律（先读）**：执行前必须读 E:\AI-应急响应\技能全局约束.md；与本文件冲突时以全局约束为准。


**本文件只写编排、节点播报、闸门与收尾**。每个节点的细则一律以对应子 skill 为准，
**本文件不复制规则**——副本必然漂移，改细则请改对应 skill。

## 〇 子 skill 路由表（调用契约）

子 skill 分两等，**目录级 skill 不会被关键词自动触发，必须先 read 其 SKILL.md 再执行**：

| 节点 | 子 skill | 级别 | 入口（目录级 = 先读的文件） | 输入 | 产物 |
|---|---|---|---|---|---|
| E0 情报 | `aistip`（TIP 情报） | 目录级 | `E:\AI-应急响应\skills\aistip\SKILL.md` | 编号 | IOC/家族/在野情报 |
| E1 研判 | `cloud-security-vuln-judge-skill` | 注册级 | 关键词自动触发 | 编号 | `runs/<任务>/漏洞研判报告-*.md` |
| E2a DPI 规则 | `ds-dpi-rule-create` | 注册级 | 关键词自动触发（工作目录 `E:\AI-应急响应\rule_create`） | 编号+POC | 规则 XML + 测试 pcap + 增补表行 |
| E2b 扫描脚本 | `vulscan-script` | 目录级 | `E:\AI-应急响应\vulscan-script\SKILL.md` | 编号 | 双平台 vuls.py + 复测指令（P4.5/P6 自带人工确认） |
| E2c 复现验证 | `vul-verify` | 目录级 | `E:\AI-应急响应\vul-verify\SKILL.md` | 编号+靶机/「本地起环境」 | `cve-<id>/` 归档包（pcap+截图+报告） |
| E3 检测验证 | `cloudeyes-detection` | 注册级 | 关键词自动触发 | 编号清单 | 任务详情/检出截图 + report.md |
| E3 检测验证 | `dpi-dsm-cve-deploy` | 目录级 | `E:\AI-应急响应\dpi-dsm-cve-deploy\SKILL.md` | 编号 | DSM 下发 + PoC 验证截图 + poc_report.docx |
| E4a 应急文章 | `emergency-vulnerability-article` | 目录级 | `E:\AI-应急响应\skills\emergency-vulnerability-article\SKILL.md` | 编号+研判结论 | 本地 md + 飞书文档 |
| E4b 订阅号 | `订阅号发版` | 目录级 | `E:\AI-应急响应\订阅号发版\SKILL.md`（`node pipeline.mjs --doc <链接>`） | 主通告文档链接 | 订阅号草稿 + 结果截图 |
| E5 落表 | `漏洞研判同步表格` | 注册级 | 关键词自动触发 | 周报链接+Base 链接 | 覆盖表写入 + 往期加固建议回填 |
| E5 沉淀 | `vuln-kb` | 目录级 | `E:\AI-应急响应\vuln-kb\INDEX.md` | 本次坑/环境/打法 | pitfalls/playbooks/envs 新增条目 |

**优先级**：子 skill 专属规则 > 本编排 > 常识；安全红线（§六）永远最高。

## 一 触发语义

- 「应急 CVE-xxx」「应急响应」「走应急流程」「漏洞应急」「这个漏洞跟一下」→ 从 E0 起跑。
- 输入为一个**编号清单**（1 个或多个）+ 可选上下文（情报链接 / POC / 公告截图 / 靶机信息）。
- 「只研判」→ 不进本编排，直接走 `cloud-security-vuln-judge-skill`。
- 「应急 + 发订阅号」→ 流水线包含 E4b；未提订阅号则默认只到 E4a 或 E5。
- 续跑：「接着上次那个应急」→ 读 `runs/` 最新 state.json，从断点节点继续。

## 二 节点表（7 节点 + 3 闸门）

| # | 节点 | 做什么 | 产物 | 出口 |
|---|---|---|---|---|
| E0 | 任务建档 + 情报采集 | 建 `runs/<YYYY-MM-DD>-<主编号>/`；按子 skill 情报源优先级采集（亚信漏洞库 MCP → TIP API → EPSS → KEVin → 联网搜索），aistip 补充 IOC/家族；每字段记来源 | `00-intel.md`（字段+来源表） | 直接进 E1 |
| E1 | 准入研判 | 在**任务目录内**调 `cloud-security-vuln-judge-skill` 出研判报告（16 列汇总表 + P0/P1 清单） | `漏洞研判报告-*.md` | **G0** |
| E2 | 规则生产（按 G0 勾选的路线分支，可并行） | 2a DPI 规则 / 2b 扫描脚本 / 2c 复现验证，各自细则归子 skill；长耗时分支（2b 真机验证、2c 搭环境）用 subagent 后台跑 | 各分支产物（见路由表） | 直接进 E3 |
| E3 | 检测验证 | 有 DPI 规则 → dpi-dsm-cve-deploy 或 cloudeyes-detection；有扫描脚本 → cloudeyes-detection 下发；截图留证 | `03-evidence/` 截图 + 任务报告 | **G1** |
| E4 | 对外输出（按需） | 4a 应急文章（飞书文档）；4b 订阅号发文（先确认文档终稿再跑 pipeline.mjs） | 飞书文档链接 / 订阅号草稿截图 | **G2**（仅对外发出前） |
| E5 | 落表归档 | 有周报上下文 → 漏洞研判同步表格（先审后写）；任何路线 → vuln-kb 沉淀本次坑与环境 | Base 记录 / vuln-kb 新条目 | 直接进 E6 |
| E6 | 收尾清理 | 固定清单清中间产物（**81/83 靶机环境默认保留，不删容器/不卸载**）；state.json 标记 done；**跑 `dashboard\build.ps1` 刷新指挥台看板** | 删除清单 + 看板已刷新 | 收工 |

### E0.1 AVE 编号申请（2026-12-01 用户定：必须人工确认后才提交）

- 适用：漏洞没有 CVE 编号（GHSA 标注 pending / 只有第三方编号 LDYVUL 等），需先建一条 AVE 记录才能进入后续流水线。
- 步骤（两段式，缺一不可）：
  1. E0 情报落盘后，把拟提交字段写成 ave-create.json（name/description/risk/vendor/category/product/platform/affected_versions/fixed_version/reference_link/publish_time/attack_vector/trigger_condition/patch_info）。
  2. 跑 python scripts/ave_create.py --payload ave-create.json —— 默认 dry-run，只打印字段清单，不提交。
  3. 把字段清单逐项给用户确认（名称/风险/厂商/产品/受影响与修复版本/公开时间/触发条件/参考链接/描述）。
  4. 用户明确确认后才加 --confirm 提交。
- 禁止未经确认直接 POST 创建 AVE；API Key 只从环境变量 AVE_API_KEY 读取，禁止写进 skill/脚本/文档。
- 提交成功后在 state.json 记录 ave_id，并用该编号跑后续研判/规则/文章。

**字段清单（dry-run 必须逐项给用户确认）**

| 字段 | 必填 | 说明 |
|---|---|---|
| name / description / risk | 是 | risk 仅 低危/中危/高危/严重 |
| vendor / category / product / platform | 否 | |
| affected_versions / fixed_version | 否 | 版本区间用「4.4.0 <= 版本 < 4.4.1」格式 |
| **cwes** | 否 | 如 `["CWE-306"]`；漏传平台为空 |
| **score** | 否 | CVSS 数值；漏传平台为 0 |
| **cvssMetricV40 / V31 / V2** | 否 | 完整向量 JSON；漏传平台为空 |
| reference_link / publish_time / attack_vector / trigger_condition | 否 | attack_vector 仅 remote/local/adjacent/physical |
| patch_info | 否 | patch[] + mitigation[] |

**已知踩坑（AVE-2026-120741）**
- 漏传 `cwes` / `score` / `cvssMetricV40` → 平台 CVSS 为空、score=0，影响研判 Threat 分与周报口径；
- `patch_info` 提交后平台记录回显为空（提交时确实带了 patch+mitigation），需向平台确认是否落库；
- 重复申请同一 CVE 返回 HTTP 409 + 已有 id（operation=exists），不会重复建。
- 平台自动写入、请求勿传：`id` / `status` / `update_time` / `rule_exists` / `rule_details_v1`。

**任务目录约定**：`E:\AI-应急响应\skills\emergency-vuln-response\runs\<YYYY-MM-DD>-<主编号>\`

```
runs/2026-11-18-CVE-2026-xxxxx/
├── state.json            # 断点续跑状态（见 §五）
├── 00-intel.md           # E0 情报字段+来源
├── 漏洞研判报告-*.md     # E1 产物（研判 skill 要求落当前目录，故先 cd 进任务目录再调）
├── 02-rules/             # E2 各分支产物索引（真实产物留在子 skill 自己的工作目录，此处放链接/路径清单）
├── 03-evidence/          # E3 截图与验证报告副本
└── 04-output/            # E4 文章 md 与链接记录
```

**编号传递**：E0 确定的编号清单是全流水线唯一事实源，后续节点一律从 `state.json` 读，不重新手抄。

## 三 分支决策表（E1 结论 → E2 路线）

| E1 研判结论 | 默认路线 | 说明 |
|---|---|---|
| 已有规则覆盖 | 跳过 E2–E4，直奔 E5 登记 + 输出「已覆盖」回复口径 | 省时最高优先级，不重复造规则 |
| 虚拟补丁可增补 | E2a → E3 | POC 为加密流量且无明文特征时按研判 skill 判否，不硬上 |
| 扫描可增补 | E2b → E3 | P4.5 人工复核闸门保留在子 skill 内，本编排不重复设闸 |
| P0 且 POC 可得 | 追加 E2c（与 2a/2b 并行） | 复现证据供 E4 文章与对客户口径使用 |
| `route_required=true`（ROUTE） | 不进 E2，G0 时给出目标引擎建议（IOA/YARA/Memory），转人工分派 | 不强行用当前引擎出规则 |
| 不可增补 | 不进 E2–E4，E1 报告即终态；按研判 skill §4 建议黑名单沉淀 | 报告写清具体原因 |

批量输入时：E0/E1 一次跑完所有编号，G0 确认卡**逐漏洞一行**列建议路线，用户一次性勾选；
E2 起按漏洞并行，**每个 subagent 最多负责 3 个漏洞**。

## 四 闸门定义

- **G0 路线确认（必停）**：E1 后播确认卡——逐漏洞列「结论 / 优先级 / 建议路线 / 预计产物 / 预估耗时」，
  用户勾选或回「按建议走」才进 E2。**C 级数据 + P0 的漏洞必须在卡片上标红提示人工复核**。
- **G1 验证确认（必停）**：E3 后核对——①规则/脚本与编号一一对应 ②截图齐全且与任务对得上
  ③检出结果与预期一致。用户回「验证通过」才进 E4/E5。
- **G2 对外确认（仅对外输出前）**：E4a 文档终稿链接 + E4b 订阅号草稿截图发用户，回「发」才提交/发布。
  订阅号发版内部的登录预检与封面逐字校验归其自身硬规则，本编排不重复。
- 用户一句话「应急 XXX 然后发订阅号」**不免除** G0/G1/G2，除非当场写明「不用问我，一路做完」。

## 五 状态文件与断点续跑

`state.json` 每节点结束即时更新：

```json
{
  "ids": ["CVE-2026-xxxxx"],
  "phase": "E3",
  "gates": {"G0": "passed@2026-11-18T16:40", "G1": "pending", "G2": "na"},
  "routes": {"CVE-2026-xxxxx": ["dpi", "cloud-eyes", "article"]},
  "artifacts": {"intel": "00-intel.md", "judge": "漏洞研判报告-2026-11-18-16-30-00.md"},
  "subagent_jobs": [],
  "updated": "2026-11-18T16:55:00+08:00"
}
```

- 「接着上次」= 读 `runs/` 内 `updated` 最新的非 done 状态，从其 `phase` 继续；闸门状态为 pending 的先补闸门。
- 数值（EPSS/期数/MD5/条数）一律现读现算，禁止沿用缓存。

## 六 安全红线（继承各子 skill，汇总置顶）

1. **先审后写**：落 Base、发飞书文档、发订阅号，一律先审核稿等「确认/发」。
2. **API Key 只读环境变量**（`ASIAINFO_TI_API_KEY`），禁止落盘进任何文件。
3. KEVin 限速 2 req/s，批量串行不并发。
4. vulscan-script 的 P2/P4.5/P6 人工确认、vul-verify 的环境清理确认，由其自身执行，本编排不越权跳过。
5. 研判报告与文章中不写内部密钥、不写真值 cookie。

## 七 节点播报（固定格式）

每节点开始一行、结束一行；一次只播一个节点；闸门行单独播。

```text
【E0/7 · 情报采集】✅ 完成 | 产物：runs/2026-11-18-CVE-2026-xxx/00-intel.md | 数字：CVSS 9.8，EPSS 0.42(0.95)，KEV 命中 | 异常：TIP API 无环境变量已降级 | 下一节点：E1 准入研判
【E1/7 · 准入研判】✅ 完成 | 产物：漏洞研判报告-2026-11-18-16-30-00.md | 数字：P0×1，DPI可增补 | 异常：无 | 下一节点：G0 路线确认
【G0 · 路线确认】⛔ 待你确认 | 需你核对：①结论与优先级 ②建议路线（DPI规则+云眼验证+应急文章） ③预估产物清单 | 你回「按建议走」我才进 E2
【E2a · DPI规则】▶ 开始 | 子skill：ds-dpi-rule-create | 编号：CVE-2026-xxx
```

失败即停：`❌ 失败 | 原因：… | 未落盘/已回滚：… | 需要你：…`，不静默重试、不跳节点。
播报只在对话框，不写进任何交付文件。

## 八 收尾清理（E6，固定清单）

**清**：runs/<任务>/ 下临时脚本、`__pycache__`、重复截图（MD5 比对去重）、调试中间 json。
**留**：state.json、00-intel.md、研判报告、03-evidence 全套、04-output 全套。
**收尾固定动作**：state.json 标记 `"phase": "done"` 后，执行 `powershell -ExecutionPolicy Bypass -File E:\AI-应急响应\skills\emergency-vuln-response\dashboard\build.ps1` 刷新指挥台，并在播报里给出 dashboard.html 路径。
**runs/ 保留最近 10 个任务目录**，更早的先列清单（路径+大小+日期）报用户后归档删除。
子 skill 自己工作目录的清理（rule_create、cloudeyes artifacts 等）归各子 skill，本节点不代劳。

## 九 已知坑

- **目录级 skill 不会自动触发**：到对应节点必须先 read 其 SKILL.md（路径见 §〇），再按其规则执行。
- 研判报告落盘位置 = 调用时的工作目录：**调 E1 前先 cd 进任务目录**，否则报告散落到别处。
- 「已有规则覆盖」是最容易漏判的路线——E1 的 `rule_details_v1.static` 与已有规则查询必须走完再下结论。
- 订阅号发文依赖豆包登录态：E4b 起跑前检查（其子 skill 已内置预检，失败会弹扫码，不视为流水线失败）。
- 应急文章与研判是两级产物：文章 skill 内部会再调一次研判，**以本流水线 E1 报告为准**，文章侧研判只做引用，不重复落盘。
- 本编排与发版流水线（ds-vulnscan-pipeline 等）边界：**应急产出的规则要进例行发版时，转对应发版 skill**，本编排不管发版通告。

## 知识沉淀（每轮必做，2026-11-25 用户定）

每轮应急响应结束前，必须把本轮新增的可复用经验写回知识库，**不写 = 本轮未完成**：

| 新增内容 | 写到哪里 |
|---|---|
| 该 CVE 的复现方法/坑/DPI 特征 | `E:\AI-应急响应\漏洞复现知识库\CASES\<编号>.md` |
| 新的环境/通道坑（如 Windows WinRM、抓包、截图） | `E:\AI-应急响应\漏洞复现知识库\DEPLOY.md` |
| 新的规则判据模式/字面量陷阱 | `E:\AI-应急响应\skills\ds-dpi-rule-create\KNOWLEDGE.md` |
| 新的误报漏报案例或量化结论 | `E:\AI-应急响应\skills\误报漏报分析\KNOWLEDGE.md` |
| 流程/引擎层面的失败模式与改进 | `E:\AI-应急响应\skills\emergency-vuln-response\KNOWLEDGE.md` |
| 研判口径变化（KEV/链式/优先级） | `E:\AI-应急响应\skills\cloud-security-vuln-judge-skill\KNOWLEDGE.md` |

判定标准：写进去的必须是**本轮实际踩到并验证过**的（带日期、带现象、带正确做法），不要写通用套话。

## G0 方向闸门（route）硬规则（2026-12-02）

1. `route`（选择开发方向）是**必须给出选择**的决策步，三选一：**都开发（虚拟补丁+漏洞扫描）/ 仅虚拟补丁 / 仅漏洞扫描**：`/api/confirm` 对带 options 的决策步，choices 为空会被拒绝（返回 `needChoices`），不允许「空确认」直接完成。
2. 若看到某任务 route 已 done 但 `note` 为空、且没有 dpi_/scan_ 开发步骤 → 说明是历史空确认 bug：把 route 置回 `waiting`，再按研判结论勾选方向确认（研判说双维可增补就 dpi+vulscan），引擎会把开发步骤插到 article 之前。
3. 前端面板：任务详情「⏳ 审批」页签与「⏳ 待我处理」收件箱里，带 options 的步骤会渲染方向勾选框，按钮是「✓ 确认选择并继续」（不是「通过」）。
4. 复现步（dpi_deploy / reproduce）终端取证按 `vul-verify/SKILL.md` 的「终端取证标准」执行：必须含提示符+命令行、服务端日志另拍，展示名 终端PoC取证 / 服务端日志取证。

## 扫描链路步骤合并（2026-12-02 用户定）

- 原「版本号提取逻辑 → 编写扫描脚本 → 环境验证」三步重叠（同一链路重复读环境），已合并为**一步**：`scan_build`「编写扫描脚本及环境验证」。
- 产物：版本提取逻辑、各平台扫描脚本（linux/vuls.py 必有；Windows 有原生形态才产出）、自测记录（绝对路径+命令/输出）、各平台自测截图。
- 新任务扫描链路 = `scan_deploy`（部署环境）→ `scan_build`（合并步）；在跑的老任务仍按旧三步走完，不回溯改。

## 链路合并与复用（2026-12-02 用户定，全做）

| 项 | 变更 |
|---|---|
| 环境 | `dpi_deploy` 改为「环境部署及复现（Linux+Windows 共享，含 pcap）」，两条泳道共用；扫描泳道不再单独 `scan_deploy` |
| 根因 | `dpi_rulegen` 不重做环境/抓包，**但必须完整解析 attack.pcap（tshark 全量 / scapy 逐包），禁止只读摘要，read_file 不设上限** |
| 对抗 | `dpi_adversarial` 不跑平台回放（实测归 `dpi_ruleverify` 回填），**但必须完整重读 attack.pcap 并与 benign.pcap 逐包对照** |
| 文章 | `article` 复用 01-judge 的 verdict.json/intel.json/研判报告，禁重查情报与三表、禁重跑复现 |
| 订阅号 | `subscribe` 不再产发群文字（article 已产），只做草稿+封面+发布图+回执 |
| 扫描 | `scan_deploy` 已移除，扫描链路 = `scan_build`（复用共享环境） |

预期节省：prompt 总量 40%–50%（基准：单任务 12–14M prompt）。

## 环境验证证据形式（2026-12-02 用户定）

- 扫描/部署链路的环境验证：**终端实况记录即可**（`launcher/scripts/term_transcript.py`，逐条命令+输出+退出码），不强制截图。
- 复现步骤（dpi_deploy）的 PoC 取证仍必须真实终端截图；两者可同时交。
