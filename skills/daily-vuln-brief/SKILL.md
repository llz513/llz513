---
name: daily-vuln-brief
description: 每日漏洞巡检（工作目录 E:\AI-应急响应\skills\daily-vuln-brief）：定时或手动唤起，按「飞书预警群 → TIP 周报 → CISA KEV 新增 → EPSS 补充」分层拉取情报，对比上次快照识别增量，产出《今日关注漏洞》（默认 3-5 条，含编号/软件/威胁信号/规则覆盖建议/下一步动作），推送到飞书本人并落盘 daily-brief/，最后更新快照。当用户说「今日漏洞」「每日巡检」「今天有什么漏洞」「晨会前看一下」或定时提醒触发时使用。只做情报汇总与建议，不自动发起研判/规则生产；需要行动时提示走 emergency-vuln-response。
metadata:
  version: "1.0"
  author: YG
  created: "2026-11-18"
---

# 每日漏洞巡检（daily-vuln-brief）

**定位**：每天早上 5 分钟，知道今天该关注什么、该走哪条流水线。只读情报、只出建议，
不自动发起研判、不自动写规则、不自动发文——那些是 `emergency-vuln-response` 的事。

## 一 数据源与降级链（按顺序，前一级不可用降下一级）

| 级 | 来源 | 调用方式 | 取什么 |
|---|---|---|---|
| L0 | **watch 已研判结论**（近实时监听，见 §七） | 读 `watch\state\results.jsonl` + `seen_ids.json` | 预警群近实时研判结论（优先级/可增补/理由）；`analyzed` 编号**禁止重复研判**，只补覆盖核查与排序 |
| L0.5 | 无 CVE 告警（GHSA / OSV） | `python watch\scripts\collect_nocve.py --hours 24`：GHSA `/advisories?updated=` 过滤 `cve_id` 为空 + OSV `modified_id.csv` 增量（目标生态），按热点词/生态/受影响区间打分 | 无编号漏洞（GHSA-only、Erlang CNA、OSS-Fuzz 等），详见 [`references/nocve-monitoring.md`](references/nocve-monitoring.md) |
| L1 | 飞书 Predict 预警群 + HW 情报群 | 按 `cloud-security-vuln-judge-skill/references/INTEL_SOURCES.md` 的群聊检索命令（lark-cli im +search / chat 消息拉取） | watch 未覆盖的日粒度预警、同事/厂商推送的新漏洞通告 |
| L2 | 亚信 TIP（**仅漏洞查询**） | `GET https://api.tip.asiainfo-sec.com/ti_platform/api/v1/vuln/query?id={编号}`，Header `X-API-KEY`（key 见 `E:\AI-应急响应\launcher\ti-key.txt` 或环境变量）。**周报接口 `weekly_reports` 无权限（403），已废弃该用法**，L2 只做单编号详情补全（CVSS/EPSS/POC/在野/规则状态） | 单编号字段补全；热点改由 L1 群 + L3 KEV 承担 |
| L3 | CISA KEV 新增 | `GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`（全量 JSON，本地对比快照取新增） | 昨日/近 3 日新增在野利用漏洞 |
| L4 | 亚信漏洞库 MCP（可选） | 工具 `query_vulnerability_by_id`，对 L1/L2/L3 命中的编号逐个补 `epss`/`cvss`/`poc_exist`/`is_in_wild` | 单编号详情补全 |
| L5 | EPSS 补充 | `GET https://api.first.org/data/v1/epss?cve=<id>` 精确查（不拉全量榜单；若确需 Top 榜用 `?date=latest&limit=50&order=!epss`，接口不支持 order 时降级为本地排序） | 概率/百分位 |
| L6 | 联网搜索 | 兜底：L1-L5 都空时搜「CVE 今日」「漏洞预警 今日」 | 应急性质的新事件 |

**降级必须注明**：报告里写「数据源：L1 命中 / L2 降级（TIP 无 key）」这样的来源标记。

## 二 执行步骤

```
D1 读快照 → D2 分层拉取 → D3 增量识别 → D4 评级排序 → D5 出报告+推飞书 → D6 更新快照
```

- **D1 读快照**：`E:\AI-应急响应\skills\daily-vuln-brief\state\last-brief.json`（不存在则视为首次，全部算新增，但报告里标「首次运行」）。
- **D2 分层拉取**：按 §一 顺序，L1 命中 ≥2 条即可停止向下拉（预警群是人工筛过的，质量最高）。
  **先读 L0**：`watch\state\results.jsonl` 里已研判的编号直接引用结论；
  `seen_ids.json` 里 `analyzed` 的编号不在 L1 重新研判。
- **D3 增量识别**：与快照的 `seen_ids` 对比；新增 = 快照里没有的编号。命中过 3 次以上的老编号不再重复进报告（除 KEV/在野状态变化）。
  **P0 去重**：watch 已私聊提醒过的 P0（`p0_notified.json`），报告里只写一行「已于 HH:MM 私聊提醒」，不再重复推送卡片。
- **D4 评级排序**：**第一优先 = 虚拟补丁（DPI）可增补的 P0/P1 未覆盖漏洞**——
  未覆盖（覆盖情况表三表核查）+ 威胁高（KEV / 在野 / 有公开 POC）+ DPI 可写
  （明文协议、可提取流量特征：HTTP / IRC / 明文 TCP / 文件上传 / SQL 注入类）。
  其余排序：`KEV 命中 > 预警群点名 > 有公开 POC > EPSS≥0.1 > 其余`；
  同日超过 5 条时按此序截断，其余进「附：其他动态」一行带过。
  标记口径：符合第一优先的标【建议增补】；HTTP/2 二进制 / TLS 加密 / 配置强依赖的
  标【DPI 不可写·扫描可增补】；已覆盖的写规则编号+发版日期，只进「附」。
- **D5 出报告+推送**：
  - 落盘 `E:\AI-应急响应\skills\daily-vuln-brief\daily-brief\YYYY-MM-DD.md`
  - 推送到飞书本人：`lark-cli im +messages-send --as bot --user-id <open_id> --msg-type text --content @<json>`；**默认机器人身份**（`watch/config.json` 的 `push_identity=bot`，2026-12-02 用户定），仅当 `push_identity=user` 时才用本人身份（`im:message.send_as_user`）
  - 对话里同步一份摘要（≤6 行）
- **D6 更新快照**：`state/last-brief.json` 写入 `{date, seen_ids: {...}, pushed: true}`；同一编号累计命中次数加 1。

## 三 报告模板（严格按此输出）

```markdown
# 今日关注漏洞 · YYYY-MM-DD

> 数据源：L1 预警群 2 条 + L3 KEV 新增 1 条（TIP 无 key 降级）

## 建议关注（按优先级）

| # | 编号 | 软件/组件 | 威胁信号 | 规则覆盖 | 下一步 |
|---|---|---|---|---|---|
| 1 | CVE-xxxx-xxxxx | xxx | KEV 新增 / 预警群点名 / POC 公开 | 未覆盖（需研判） | 走应急 → emergency-vuln-response |
| 2 | ... | ... | EPSS 0.42 | 已有 DPI 规则 | 观察即可 |

## 附：其他动态
- CVE-xxx-xxx（EPSS 0.08，无 POC）等 3 条，未达关注线。

## 今日建议动作
- ①…；②…
```

**「规则覆盖」列怎么填**：巡检阶段**不做完整研判**，只做快速对照——
查 `E:\AI-应急响应\rule_create` 与研判存档（`E:\AI-应急响应\漏洞研判存档`）里是否已有该编号的规则/结论；
查不到就写「未覆盖（需研判）」，**不臆断**。

## 四 硬规则

1. **只读不改**：本巡检不写飞书文档、不改 Base、不碰 GitLab、不动规则库。
2. **API Key 只读环境变量**，报告与快照中不出现真值。
3. KEV JSON 全量拉取一天最多 1 次（本地缓存到 `state/kev-cache.json`，当天复用）。
4. 推送只发本人（open_id 从 `lark-cli auth status` 或通讯录解析，取当前登录用户），不发群。
5. 报告不列超过 5 条主线，避免把巡检做成噪音；老编号不重复刷屏。
6. 巡检命中且判断需要行动的，**只给建议不给动作**；用户回「应急 xxx」才进流水线。

## 五 已知坑

- TIP 无 `ASIAINFO_TI_API_KEY` 时 L2 直接跳过并在来源标记降级，不要报错中断。
- KEV 官方 JSON 字段是 `vulnerabilities[].cveID` + `dateAdded`，按 `dateAdded` 取近 3 日。
- 预警群消息可能含图片/卡片：优先取文本，图片类消息标记「需人工查看」不强行解析。
- 快照文件损坏时重建（把读取失败当作首次运行），不要中断当日巡检。
- 定时触发时如果当天已有报告且 `pushed: true`，只做增量补充播报，不重复发消息。

## 六 2026-11-20 实战补强（必读）

### 6.1 推送：必须走 `--text @file`，绝不在 argv 里带换行

2026-11-20 踩坑：用 `--markdown "多行内容"` / `--text "多行内容"` 直接传字符串，
经 `lark-cli.cmd`（cmd.exe 转发）时**参数在第一个换行处被截断**，
飞书里只收到标题一行，正文全丢（`msg_type=post` 时 `content` 只剩首行；
`msg_type=text` 时 `len=32`）。事后无法撤回（`DELETE /im/v1/messages` 返回 `230026` 无权限）。

正确姿势：

```powershell
# 1) 正文先落文件（UTF-8 无 BOM）
# 2) --text @<绝对路径>
lark-cli im +messages-send --as bot --user-id <本人 open_id> `
  --text "@E:\AI-应急响应\skills\daily-vuln-brief\state\push-YYYY-MM-DD.txt" --format json
# 3) 发送后回读校验长度，确认不是只有一行
lark-cli api GET /open-apis/im/v1/messages/<message_id> --format json
```

- 校验标准：`body.content` 的 `len` 应接近正文长度（几百字符），只有几十字符说明又被截断了。
- 身份：**user 身份发不了 1v1**（缺 `im:message.send_as_user`），统一 `--as bot --user-id <open_id>`。
- 本人 open_id 用 `lark-cli auth status` 的 `identities.user.openId`。

### 6.2 规则覆盖列：直接查《DS漏洞规则覆盖情况》台账，不要写"未覆盖（需研判）"

巡检阶段也能拿到准确覆盖结论，成本极低（3 次 `+csv-get` 拉全列后在本地做set比对）：

| `sheet_id` | 名称 | 拉哪一列 |
| :--- | :--- | :--- |
| `32s1wX` | dpi—自定义规则 | `F2:F860`（cve） |
| `kIqDC3` | dpi-趋势规则 | `F2:F9378`（cvecacheclob） |
| `3qMXRb` | 漏洞扫描规则 | `A2:A1614`（漏洞编号） |

`spreadsheet_token=ZTEpsiz8AhPV41tdOglczmPOn8c`（wiki `LFMHwySeOiuwXOonMcJ5LXn8f` 需 `wiki +node-get` 换 obj_token）。
命中后按行号回读 `A:H` 拿 `Rule-Id` / `rule-ver` / `Release Date` 写进报告。
2026-11-20 实测：115560 命中趋势 `1012754`（26-065.dsru / 2026.10.23，与 109618/109619 同族）；
30208/29306 命中自定义+扫描；其余未命中。

### 6.3 L2 / L1 实测状态

- L2 TIP 周报接口 `.../ti/intelligence/weekly_reports` **返回 403**（key 对 `vuln/query` 正常）。
  不要再试多个路径变体浪费轮次，直接在来源标记「L2 降级：接口 403」。
- L1 预警群每天 16:00 与 20:00 前后有集中推送；早上 08:30 左右会有**批量摘要**（几十条历史漏洞一起推，
  `披露日期` 可能是 2021/2024 年）——必须按消息里的「披露日期」字段判新鲜度，不能按推送时间判。
  例：2026-11-20 08:33 那批 35 条，真正的今日新增只有 11-19 23:02 之后的 PHP 系列。
- 消息是 `interactive` 卡片：正文在 `body.content` 的 JSON 里，要递归取 `tag=text` 的 `text` 字段拼起来，
  再正则抓 `CVE-\d{4}-\d{4,7}` 和 `披露日期`。

### 6.4 `lark-cli` 参数传 JSON 的坑（PowerShell）

`--params '{"a":"b"}'` 在 PowerShell 里会被拆引号，报 `--params invalid format`。
**改用 Python `subprocess.run([...])` 直接传 list 参数**（不经 shell），或一切 JSON 走 `@file`。

---

## 七 近实时监听（watch，原 vuln-watch 已并入本 skill）

预警群除每日 09:00 汇总外，还有一条 **30 分钟一轮的近实时监听**（定时提醒驱动），
负责"新漏洞刚进群就研判、P0 立即私聊王蓉"。所有资产在本 skill 目录下：

```
watch\
  config.json        群 id + 通知人（王蓉 ou_8a43285a73773ef12f8d936febe6f569）
  scripts\pipeline.py  collect / sync / status 三个子命令
  state\
    seen_ids.json      去重基线（与日报共享，analyzed 不得重研）
    last_collect.json  采集水位（message_id + create_time epoch ms）
    pending.json       本轮待研判消息
    results.jsonl      研判结果（L0 数据源）
    sync_offset.json   sync 游标
    p0_notified.json   P0 已通知去重
```

**每轮流程**（定时提醒触发后严格执行）：

```
1. python watch\scripts\pipeline.py collect   → 拉新消息、抽编号、去重，写 pending.json
2. 无 pending → 一行汇报，结束
3. 有 pending → 对每条（≤3，积压 >10 临时提额 5）：
     按 cloud-security-vuln-judge-skill 完整流程研判，
     契约 JSON（message_id/create_time/ids/result{...}）追加到 watch\state\results.jsonl
4. python watch\scripts\pipeline.py sync      → P0 卡片私聊王蓉（不落表）+ 更新游标
5. ≤6 行汇报：新增 N / 研判 M / P0 提醒 K
```

**P0 卡片**：红头「🚨 P0 紧急漏洞预警（预警群）」+ 编号/优先级/产品/可增补四宫格 +
判断摘要 +「👉 回预警群查看原文」按钮；`priority=P0` 且（`vp_addable` 或 `scan_addable`）时发，
同一 message_id 只发一次；发送失败自动降级 `--as bot`。

**契约字段**（result 对象）：cve_id / vuln_name / vendor_product / vuln_type / priority /
severity / vp_addable / scan_addable / has_poc / in_wild / eps_score / confidence /
intel_sources / report_md / vp_reason / scan_reason / priority_reason。

**排障**：collect 无新消息但群里有 → `last_collect.json` 水位超前，调小 create_time；
研判跑偏 → 以 cloud-security-vuln-judge-skill 为准；日报重复研判 → 检查是否读了 results.jsonl。

### 7.0 无编号漏洞通道（2026-12-01 新增）

```powershell
python E:\AI-应急响应\skills\daily-vuln-brief\watch\scripts\collect_nocve.py --hours 24
```

- 产物：`watch\state\pending_nocve.json`（按分数排序的 top N）+ `nocve_watermark.json`（OSV 增量水位）
- 只收**无 CVE** 的条目（`cve_id` 为空 / OSV aliases 无 CVE-），已剔除恶意包 `MAL-*` 与 withdrawn
- 打分 = 厂商严重度 20 + 热点词 20 + 受影响区间 15 + 主流生态 10 + PoC 15 + 引用 5（上限 100）
- **国内源**：安全客 RSS 自动抓（关键词过滤）；**微步/公众号走「转发落盘」**——把文章正文存进 `watch\state\inbox_cn\<日期>-<标题>.md`，下次 `pipeline.py nocve` 自动纳入打分（搜狗微信、FreeBuf、微步官网均已实测不可抓）
- 命中 ≥60 分且属「管理面/认证绕过/默认暴露/中间件」→ 当日报告置顶，必要时走 `emergency-vuln-response`（先按 §E0.1 建 AVE）

### 7.1 全自动一轮（2026-11-26 新增，推荐）

`
python watch\\scripts\\pipeline.py collect      # 群消息 + KEV 增量（已合并）
python watch\\scripts\\autopilot.py judge        # 逐条建「单编号研判」任务并取 verdict.json
python watch\\scripts\\pipeline.py sync         # P0+可增补 → 自动建应急任务 + 红卡私聊
`
或一条命令：python watch\\scripts\\autopilot.py tick

**链路**：KEV/群消息 → pending → judge-one 任务（cloud-security-vuln-judge 完整研判，产出 verdict.json）
→ results.jsonl → sync → P0 自动起 emergency（DPI+扫描双路，autoDecide 免闸门）+ 红卡。

**卡片版式**：红头「🚨 P0 漏洞预警 · 需尽快处理」→ CVE+名称 → 产品/优先级（含 Threat Score 分解）
→ 可增补（虚拟补丁/漏洞扫描）与情报（EPSS、在野、PoC）→ 虚拟补丁判断 → 漏洞判断 → 已自动起应急任务 → 回群按钮。

**为什么 11-25/11-26 的日报没触发**：日报只做「建议」，不产出 verdict、不写 results.jsonl，
sync 没有输入源。现在 KEV 增量会进 pending，必须走 judge 才有 P0 结论。

### 7.2 一键 24 小时监听（2026-11-26）

工作台顶栏「24h 监听」开关，点击即开启/关闭，无需会话在线。

**运行方式**：Windows 计划任务 DS_WATCH_DAEMON，每 5 分钟调 watch\scripts\watchd_run.cmd → guard.py 读开关文件 state/watchd-enabled.json：
- 开：跑一轮（collect 含 KEV → judge 限 3 条 → 发件箱投递 → sync）
- 关：直接退出，零开销

**稳定性设计**：
| 机制 | 作用 |
|---|---|
| PID 锁 state/watchd.pid | 防并发重入（上轮没跑完，下轮直接退） |
| 心跳 state/watchd-heartbeat.json | 每轮写 ts/judged/card_sent，供健康检查 |
| 发件箱 outbox.jsonl + outbox-ack.json | 卡片必达：失败指数退避重试，超 3 次进死信 |
| 日志 logs/watchd-YYYYMMDD.log | 按天落盘，轮次异常不中断循环 |
| healthcheck.py --alert | 心跳 >30 分钟或死信 >0 → 飞书告警 |

**接口**：GET /api/watch/status、GET /api/watch/toggle?enabled=1|0（工作台按钮调用）
