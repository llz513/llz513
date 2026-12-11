---
name: cloudeyes-detection
version: 1.1.0
description: "云眼（CloudEyes）应急检测任务下发 + 截图留证：登录 → 按 CVE/AVE/CNVD/CNNVD 编号批量下发检测任务 → 轮询到检测完成 → 无头浏览器自动截取前台证据图（任务详情/检出漏洞/检测项/应急漏洞库）→ 输出阶段报告；需要人工看页面时才打开多标签浏览器（可选飞书提醒）。当用户只给出一串漏洞编号而没有其他描述，或说「下发扫描」「应急检测」「截图留证」「开任务页」时使用。"
---

# 云眼应急检测 · 下发 · 截图留证

**范围**：登录（如需）→ 下发应急检测 → 轮询直到检测完成 → **无头截图留证** → 阶段报告；
需要人工界面时再 `--open-browser` 打开一个窗口多标签（可选飞书）。

**触发判定**：用户只给出一串漏洞编号（`CVE-xxxx-xxxxx` / `AVE-xxxx` / `CNVD-xxxx-xxxxx` / `CNNVD-xxxxxx`），
且没有其他多余描述时，立即识别为「下发云眼应急检测扫描任务」并按本流程执行。
**不要反问**任务名、目标主机、账号等已固定信息。

```text
CVE-2026-97229、CVE-2019-16928
CVE-2026-1111 CVE-2026-2222
下发扫描 CVE-2026-3333
```

## 工作目录与环境（已固定，不要询问）

- 工作目录（工具包根）：`E:\AI-应急响应\发版\漏洞扫描\tools`
  （与漏洞扫描发版同根：`E:\AI-应急响应\发版\漏洞扫描\`，输入包在 `..\输入物\`，中间件在 `..\tmp\`）
- 环境常量在 `config/app.local.json`，已带默认值（host `10.22.16.61`、`code`、`server_ids`、账号）。
  该文件**已配置好**，不要向用户索要；确需变更时用户会显式说明。
  `server_ids` 会失效（测试环境主机会重建）：下发阶段已内置**预检**，失效会立即报错并列出在线主机。
- **本机是 Windows + PowerShell**，入口用 `run.ps1`。

## 任务名（自动生成，不询问用户）

- 规则：`<下发当天日期 YYYY-MM-DD> 新增应急漏洞测试`
- 例：2026-10-29 下发 → `2026-10-29 新增应急漏洞测试`
- 重名（接口 `code 3006`）**已自动处理**：脚本自动追加 `-HHMM` 后缀重试，共 3 次；
  汇报里说明最终使用的任务名即可。

## 一键流程

```powershell
cd 'E:\AI-应急响应\发版\漏洞扫描\tools'
./run.ps1 --name "<任务名>" --no-feishu <CVE列表>
```

一趟做完 8 个阶段（**默认不再弹浏览器**，检测完成即无头截图，约 1–2 分钟）：

```text
00-input → 01-login → 02-library(可选) → 03-map → 04-preflight(主机预检)
→ 05-dispatch(自动改名/自动重登) → 06-wait → 07-shots(无头截图) → report.md
```

每阶段产物落在 `artifacts/run-YYYYmmdd-HHMMSS/`：

| 文件 | 内容 |
|---|---|
| `00-input.json` | 本批编号 / 任务名 / 目标主机 |
| `03-map.json` | 编号 → emergencyId 映射、未命中清单 |
| `04-preflight.json` | 目标主机 id/IP/在线状态 |
| `05-dispatch.json` | taskId、最终任务名、是否改名 |
| `06-wait.json` | 检测完成耗时 |
| `07-shots.json` | 截图文件清单 |
| `report.md` | 一张表看全流程（直接贴给用户/写飞书） |

> `run.sh` 仅适用于 Git Bash / WSL；在 PowerShell 下不要用 `./run.sh` 或 `chmod +x`。
> `run.ps1` 已自动处理三件事：venv 识别、首次自动建 venv 装依赖、
> UTF-8 输出（否则中文日志在 936 代码页下会乱码）。
>
> **venv 不在项目目录里**：默认 `%LOCALAPPDATA%\cloudeyes\venv`
> （可用环境变量 `CLOUDEYES_VENV` 覆盖），所以工具包目录只有约 1 MB、可安全分享。
> 需要直接调 Python 时，统一这样取解释器：
>
> ```powershell
> $PY = if ($env:CLOUDEYES_VENV) { Join-Path $env:CLOUDEYES_VENV 'Scripts\python.exe' }
>       else { Join-Path $env:LOCALAPPDATA 'cloudeyes\venv\Scripts\python.exe' }
> ```

## 流程说明（与脚本一致）

1. **登录**：无 `config/session_tokens.json` 时执行 `login.py`；会话过期由下发阶段**自动识别并重登**
   （响应返回登录页 HTML 即判定失效，login 偶发失败会自动重试 3 次）。
2. **应急库**：`--refresh-emergency` 才同步 `data/EmergencyInfos.csv`；否则复用缓存。
3. **编号 → emergencyId**：`saveDetectionTask.py` 匹配并校验缺失。
4. **主机预检**：调 `findServerInfoPage` 校验 `server_ids` 是否存在且在线，失效立即报错并给出在线候选。
5. **下发**：`saveDetectionTaskNew`；重名自动加 `-HHMM` 后缀。
6. **等完成**：轮询 `findRiskDetectionTaskInfo`，`state=2` / `endTimeStr` 判定完成；
   任务已创建但 90s 内从未开始执行（无 `startTimeStr`、`scope` 为空）会**快速失败**并提示主机问题，
   不再空等 2 小时。
7. **无头截图**：`capture_task_shots.py` 用 Playwright 无窗口截 4 张：
   `01-任务详情-执行结果`（相关主机）/ `02-任务详情-检出漏洞` / `03-任务测试-编辑检测任务`
   （编辑检测任务页：任务名 + 检测漏洞默认滚动区 + 主机范围，**不展开全部编号**）/ `04-应急漏洞库-漏洞数量`，
   存 `artifacts/shots/`，并写 `index.json`。
   写飞书/截图留证文档时通常用 **3 张**：03（任务测试）、04（前台漏洞数量）、01（执行成功）。

   **截图留证文档（覆盖写入）**：`https://asiainfo.feishu.cn/docx/RBDudSLlqoiw6axj2iVch6Pungb`
   （配置项 `config/app.local.json` → `shot_doc_url`）。文档固定五节：
   `1、后台更新记录` `2、查看记录` `3、前台漏洞数量` `4、任务测试` `5、执行成功`。
   一键覆盖（自动上传新图 → 移到节标题后 → 删旧图）：

   ```powershell
   & $PY scripts\publish_shots.py            # 用 config.shot_doc_url + artifacts 最新截图
   & $PY scripts\publish_shots.py --dry-run  # 只看计划
   ```
8. **可选开浏览器 / 飞书**：`--open-browser` 才弹窗口多标签；飞书默认 `--no-feishu` 关闭。

## 常用参数

| 参数 | 说明 |
|------|------|
| `--no-feishu` | **默认加**：不发飞书；用户明确要求时去掉 |
| `--open-browser` | 检测完成后额外打开可见浏览器（3 标签，前台阻塞，需后台跑） |
| `--no-shots` | 跳过无头截图（只下发+等待） |
| `--server-ids 29,28` | 临时覆盖目标主机（多个用逗号） |
| `--refresh-emergency` | 下发前强制刷新应急库 |
| `--skip-login` | 跳过登录 |
| `--no-wait-detection` | 不等待检测完成（只下发） |
| `--allow-missing` | 忽略在应急库中找不到的编号 |

## 单独补跑某一步

```powershell
cd 'E:\AI-应急响应\发版\漏洞扫描\tools'
$PY = if ($env:CLOUDEYES_VENV) { Join-Path $env:CLOUDEYES_VENV 'Scripts\python.exe' }
      else { Join-Path $env:LOCALAPPDATA 'cloudeyes\venv\Scripts\python.exe' }

& $PY scripts\check_servers.py --online-only          # 看在线主机，确认真实 server_ids
& $PY scripts\wait_detection_complete.py --task-id <id>
& $PY scripts\capture_task_shots.py --task-id <id>    # 只补截图（无头，不弹窗）
& $PY scripts\open_task_browser.py --from-last --tabs emergency,detail,edit --foreground  # 只在需要人看时
```

## 完成汇报

汇报：**任务名（含自动后缀）、taskId、检测是否完成、检出条数、截图路径、report.md 路径**，
以及任何异常（应急库缺编号、主机预检失败、会话重登等）。语气简洁、结果如实。

## 故障与重试

| 现象 | 处理 |
|------|------|
| `失败: 目标主机预检未通过：主机 id=xx 不存在/离线` | 已快速失败；用 `scripts\check_servers.py --online-only` 选在线 id，改配置或加 `--server-ids` |
| `已创建但 90s 内始终未开始执行` | 同上（主机不可用）；配置 `detection_not_started_timeout_seconds` 可调 |
| 会话失效（此前会报 `Expecting value`） | 已自动重登重试；仍失败则手动 `scripts\login.py` |
| `code 3006 名称已存在` | 已自动改名为 `<任务名>-HHMM` |
| 编号不在应急库 | `./run.ps1 --refresh-emergency --skip-login` |
| 截图缺失/空白 | 看 `artifacts/shots/index.json` 里的 `error`；确认 `playwright` 与 `channel=chrome` |
| 中文输出乱码 | 确认走 `run.ps1`（已设 `PYTHONUTF8=1`）；直接调 python 时手动设该变量 |

## 打包分享勿带

`session_tokens.json`、`login_pending.json`、真实口令的 `*.local.json`、`artifacts/*.log`、
`artifacts/run-*`、`artifacts/shots`。

venv 已在项目外（`%LOCALAPPDATA%\cloudeyes\venv`），不在打包范围内；
用本目录的 `pack.ps1` 打包（白名单制，会自动排除上述敏感文件与缓存）。

## 与发版流水线的衔接

当本流程是「漏洞扫描规则库发版」的前置测试（用户说「先测试再发版」「整条流水线走一遍」）时，
走总编排 skill `ds-vulnscan-pipeline`：S1 SMT 升级 → S2 下发检测 → S3 留证回填 → **G1 测试通过** →
发版两阶段 → 收尾清理。本文件只负责下发与截图，不产出任何通告文档。
