---
name: launcher-executor
description: 系统任务执行引擎（bridge 模式 v3）：引擎负责状态机与派单，dsh 会话用 subagent 接单执行。当定时提醒触发、或用户说「跑队列」「推进任务」「接单」「有什么任务要跑」时使用。
metadata:
  version: "3.0"
  author: YG
  updated: "2026-11-20"
---

# 任务执行引擎（launcher-executor v3 · bridge）

**分工**：引擎（`E:\AI-应急响应\launcher\server.mjs` + `engine/`）只管**状态机**；真正干活的是**你（dsh 会话）派的 subagent**。
这样 worker 天然继承 dsh 的全套能力（完整项目指令、skill 自动加载、grep/glob/edit、lark-cli、MCP、web），不再是一个只有 4 个工具的迷你模型。

```
引擎 tick：扫任务 → 找当前步骤 → gate 步标 waiting 等人工 / AI 步写接单文件标 dispatched
     ↓（20 分钟内）
你：拉 pending → 取 prompt → 派 subagent 执行 → 回写 result → 引擎合并推进下一步
     ↓（超时不接单）
引擎回落：内置 worker（deepseek-chat + 8 工具）兜底，不让队列停摆
```

## 一 引擎地址与状态

- 服务：`http://127.0.0.1:18080`（启动：`E:\AI-应急响应\launcher\start-launcher.ps1`；日志在服务端控制台）
- 任务：`E:\AI-应急响应\任务\<id>\status.json`（**只由引擎写**）
- 步骤结果：`E:\AI-应急响应\任务\<id>\steps\<idx>.result.json`（执行者写）
- 接单文件：`E:\AI-应急响应\任务\<id>\dispatch\<idx>.json`（引擎写，含完整 prompt）
- 步骤状态：`todo | dispatched | running | pending-approval | waiting | done | failed`
  - `dispatched` = 已派单等 dsh 接单（超时回落内置 worker）
  - `running` = 内置 worker 正在跑
  - `pending-approval` = **approval 类 AI 步已出产物，等人工审批通过后推进**（v4 新增）
  - `waiting` = 人工闸门（decision 类决策步 / 旧遗留态），等看板「确认继续」或 `bypass.json` 全局豁免
- 全局豁免：`E:\AI-应急响应\launcher\bypass.json` = `{"until":"ISO时间"}`，未过期时所有 gate 视为 false
- 模式开关：`E:\AI-应急响应\launcher\bridge.json` = `{"enabled":false,"timeoutMs":1200000}`
  - **默认 `enabled:false`（local 模式）**：下发任务 3 秒内立即由内置 worker（deepseek-reasoner）执行，不等 dsh 接单。这是默认，保证「下发即运行」。
  - `enabled:true`（bridge 模式）：走 dsh 接单（subagent，能力强），但需要 dsh 会话在线接单，否则 20 分钟超时回落 local。仅当需要 dsh 完整能力（subagent/连续上下文/MCP）时才开。
  - 切换：`GET /api/bridge/config?enabled=0`（回 local）或 `?enabled=1`（走 bridge）。

### 执行内核与审批开关（正交，别混淆）

| 开关 | 管什么 | 默认 |
|---|---|---|
| `bridge.json.enabled` | **执行内核**：local 内置 worker（立即/弱）vs bridge dsh 接单（等接单/强） | `false` = local 立即 |
| `bypass.json` | **审批闸门**：要审批 vs 免人工 | 无 = 要审批 |

- local 内置 worker 用 **deepseek-reasoner**（思考版），不是旧的 deepseek-chat，质量已明显提升。
- 免人工（bypass）只免审批，不换内核；内核由 bridge.json 单独决定。

### 步骤类型（v4 gate 语义分化，接单前先分清）

引擎按 `stepKind()` 判定每一步属于哪类，**执行方式完全不同**：

| kind | 判定条件 | 执行方式 |
|---|---|---|
| `decision` | `output === 'none'`（route/review 等人工决策步） | **不派 AI**，引擎直接标 `waiting`，等用户在看板做决策（多选 route 会追加开发步骤） |
| `approval` | `gate === true` 且 `output !== 'none'`（judge/dsmverify/append 等 AI 步+写前审批） | **照常派 AI**，执行完停 `pending-approval`，等用户审批通过才推进下一步 |
| `ai` | `gate === false` | 派 AI，完成后直接推进下一步 |

**接单方（dsh）只处理 `dispatched` 状态的步骤**；`pending-approval` / `waiting` 都等用户在看板操作，不要派 subagent。

## 二 接单流程（每轮固定动作）

### 1. 拉待接单

```powershell
$b='http://127.0.0.1:18080'
$p = Invoke-RestMethod "$b/api/bridge/pending"
$p.pending | Format-Table jobId, stepIndex, stepKey, stepName, skill
```

返回项含：`jobId / stepIndex / stepKey / stepName / skill / resultFile / artifactsDir / promptFile`。

### 2. 取这一步的完整提示词

```powershell
$d = Invoke-RestMethod "$b/api/bridge/prompt?job=<jobId>&step=<stepIndex>"
$d.promptSystem   # 系统提示（职责/工具/质量门禁/结果登记格式）
$d.promptUser     # 用户提示（任务参数/上游产物摘要/skill 全文）
```

### 3. 派 subagent（**用 subagent 工具，每次一条**）

subagent 提示词 = `$d.promptSystem` + "\n\n" + `$d.promptUser` + 下面这段交接约定：

```
## 执行约定（覆盖上面提示里的登记方式）
1. 产物写到 <artifactsDir>。
2. 完成后不要改 status.json；用 write（或引擎 API）写结果：
   文件：<resultFile>
   内容：{"status":"done|failed","artifacts":[{"name":"","path":"","type":"md|png|xml|docx|pcap|json|link"}],"note":"≤80字","summary":"给下一步的输入，1-3句"}
3. 决策/复核类步骤（output=none）不要求文件产物，artifacts 可为 []，但 note 必须写清结论。
4. 没有真实产物就写 status=failed 并写清卡点，禁止假完成。
```

- 一条 pending 一个 subagent，**不要并发超过 3 个**（引擎 MAX_CONCURRENT=3，多派会撞状态）。
- subagent 是独立上下文，把 skill 全文放在 prompt 里（`$d.promptUser` 已含），不要指望它自己去翻。
- 验证类步骤（key ∈ ruleverify / envverify / dsmverify / test）派**独立复测 subagent**：只复核不开发，结论给 通过/失败/存疑。

### 4. 回写结果

subagent 直接写 `<resultFile>` 即可；也可以：

```powershell
$body = @{ job='<jobId>'; step=<idx>; status='done';
  artifacts=@(@{name='分析文档'; path='E:\AI-应急响应\任务\<id>\artifacts\x.md'; type='md'});
  note='一句话结论'; summary='给下一步的输入' } | ConvertTo-Json -Depth 6
$bytes=[Text.Encoding]::UTF8.GetBytes($body)
Invoke-RestMethod "$b/api/bridge/result" -Method Post -Body $bytes -ContentType 'application/json; charset=utf-8'
```

POST 成功会**立即推进下一步**（不等 3s 轮询）。

### 5. 报进度

一轮结束回 ≤5 行：接了几条、各自结论、失败卡点、下一步。

## 三 引擎侧的硬规则（别在 dsh 侧违反）

1. **status.json 只由引擎写**。执行者写它会造成读-改-写覆盖，产物丢失、步骤重跑（v2 时代的病根）。
2. **产物必须真实存在**：引擎合并时会校验路径，不存在的直接剔除；标 done 但无有效产物 → 判「假完成」→ failed。
3. `optional:true` 的步骤（如 article）可跳过；跳过时在 result 里写 `status:"done", note:"跳过：<原因>"`。
4. 任务被 `pause/stop` 后引擎不再合并 worker 结果，别硬写。
5. 单轮最多推进 3 条 pending，防止把自己上下文吃爆。

## 四 人工闸门

- `waiting` 步（decision 类）被引擎标 waiting 时，**不要派 subagent**，等用户在看板点「确认继续」（`/api/confirm`）或全局豁免。
- `pending-approval` 步（approval 类 AI 已出产物）同样等用户看板「审批通过」；要驳回重跑，用户点「↻ 驳回重跑」（走 `/api/task/retry`）。
- `route` 步带 `options`（dpi / vulscan），用户多选后引擎会把对应开发链步骤插到 `article` 之前。
- 需要一键放行：`GET /api/bypass?hours=4`，撤销：`/api/bypass?off=1`。

## 五 常用端点

| 端点 | 用途 |
|---|---|
| `GET /api/bridge/pending` | 待接单列表 |
| `GET /api/bridge/prompt?job=&step=` | 某步完整 prompt |
| `POST /api/bridge/result` | 回写结果并推进 |
| `GET/POST /api/bridge/config` | 看/改 bridge 开关（`?enabled=1&timeoutMin=20`） |
| `GET /api/jobs2` | 全部任务（看板数据源） |
| `GET /api/events` | SSE 事件流 |
| `POST /api/task/retry?id=&step=` | 重试某步 |
| `GET /api/confirm?job=&step=` | 人工闸门放行 |

## 六 边界

- 队列空 / 无 pending：回「空」，不展开。
- 引擎没起（连不上 18080）：提示用 `start-launcher.ps1` 启动，不要自己另起服务。
- `status.json` 损坏：引擎会跳过该任务；标 failed 并注明，不中断其他任务。
- **孤儿 running**：进程重启后遗留的 `running` 步骤（worker 已死、无 inflight 记录）引擎会打印 `orphan-reset` 并自动重置为 `todo` 重派；看到这个事件不用手改状态。
- `status.json` 的实际写入点只有两处，都在引擎进程内、Node 单线程同步段完成，不会与你抢写：`scheduler.mergeResult/dispatch` 和 `server.mjs` 的 `/api/confirm`、`/api/task/*`。执行者（你 / subagent）永远只写 `steps/<i>.result.json`。
- 已知坑：PowerShell 5.1 的 `Invoke-WebRequest -Body <字符串>` 会用 ANSI 编码发中文 → 必须 `[Text.Encoding]::UTF8.GetBytes($json)` 传字节。

## 七 终端取证与产物命名（2026-12-02 新增）

- **终端 PoC 取证**：`python launcher/scripts/linux_term_shot.py --host <靶机> --workdir <目录> --cmd "<命令>" --out <png> --title "<CVE> POC" --wait 30`
  - 默认先回显 `user@host:cwd# 命令` 再执行（取证标准要求可见）；xterm 130x42 约 40 行可见，输出长要 `tail` 精简。
  - 画面要素：提示符+命令、逐条 `[+]`、结论、`[verify done]`；服务端日志另拍真实终端。
  - 命名：`shots/term-poc-<版本>.png`、`shots/term-<组件>-log.png`；展示名 终端PoC取证 / 服务端日志取证。
- **canon 展示名**：截图类产物必须有独立名（终端PoC取证/服务端日志取证/浏览器验证（漏洞版|修复版）），否则两张图都叫「截图」，看板分不清。
- **改 STEP_GUIDES 禁反引号**：worker.mjs 里是模板字符串，正文出现反引号会导致 worker 语法错误、server 起不来。
- **reload 偶发失败**：`/api/system/reload` 后 18081 无监听时，手动 `Start-Process node E:\AI-应急响应\launcher\server.mjs`（工作目录 launcher），再确认端口。

## 八 插队引导（2026-12-02）

- 侧聊现在的档位只剩两类：🔒 只读顾问、📮 **插队引导**（原「排队引导」，语义改为**立即插队当前步骤**，不是等任务结束）。
- dsh 侧接单执行时：**每轮工具调用前检查 `jobs/<任务id>/mailbox.json`**，存在则把内容当作用户即时指令纳入当前步骤、执行后删除该文件（消费即删）。别等这一步结束再看。
- 内置 worker 已实现：`runWorker` 每轮循环开头 `consumeMailbox()` 注入 user 消息（事件类型 `steer`）。
- 原「⚡ 闸门意见」通道已删除：审批/驳回统一走任务详情「⏳ 审批」页签或「⏳ 待我处理」收件箱。

## 九 引擎治理红线（2026-12-02 复盘沉淀）

这些是引擎侧已实现、执行者必须知道的硬行为，遇到异常先对照本表，不要手改 status.json 绕过：

1. **步骤插入会挪文件**：`/api/confirm` 按 route 选择插入开发步时，会把 `steps/<i>.result.json|trace|usage` 与 `dispatch/<i>.json` 整体后移（`shiftStepFiles`）。所以索引永远跟着步骤走；若看到结果串步，说明是插入前后手工改过状态。
2. **过期结果会被拦**：结果文件 mtime 早于该步 `dispatchedAt` 2 秒以上 → 判 failed 并 emit `stale-result`，不合并。别用旧 result.json 冒充完成。
3. **孤儿 running 自动回收**：`running` 且无 inflight、且无 `dispatchedAt` 或超 30 分钟 → 重置 todo 重派；同时把「误标 done 但还有 todo」的任务拉回 running。
4. **完成判定看全终态**：所有步骤 ∈ done/skipped/failed 才允许任务 done。若任务显示已完成但还有 todo/running，是异常，不要继续往下走。
5. **无分钟级步预算**（2026-12-02 用户定，已取消）：步骤可以跑任意时长。约束只有两条：迭代上限 maxIter（默认 150 轮）、同签名连续调用的卡死检测。发现任务长时间无进展，先看轨迹判断是真干活还是空转，不要靠超时砍。
6. **两个人工闸门语义**：`preGate`（article/subscribe）= 做之前确认（waiting→确认→todo→派单）；`gate`（approval）= 做完审产物（pending-approval）。route 是决策步：三选一（both/dpi/vulscan），空 choices 被拒（needChoices）。
7. **模型绑定**：角色 `model` 走 llmpool 的 profile；deepseek 4.1 flash 的真实模型名是 `deepseek-flash`。`createLLM` 单实例不认 profile，别用它验证绑定。
8. **浏览器/终端证据**：环境验证可用 `term_transcript.py`（提示符+命令+脚本输出）；复现 PoC 仍必须真实终端截图。

## 十 步骤结构（2026-12-02 起）

- 应急链路：`judge → dpi_deploy（环境部署及复现，Linux+Windows 共享，含 pcap）→ route → [dpi_rulegen → dpi_adversarial → dpi_create → dpi_ruleverify] → [scan_build] → article → subscribe`
- 扫描只有一步 `scan_build`「编写扫描脚本及环境验证」，复用 `dpi_deploy` 备好的双平台环境；不再有 `scan_extract/scan_script/scan_envverify`。
- 历史任务已统一迁移，仅保留 `scan_deploy` 作为真实部署证据。
