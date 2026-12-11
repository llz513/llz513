import sys
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout.reconfigure(encoding='utf-8', errors='replace')

ADD = """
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
  --text "@E:\\AI-应急响应\\每日漏洞巡检\\state\\push-YYYY-MM-DD.txt" --format json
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
"""

for p in [str(ROOT / 'skills' / 'daily-vuln-brief' / 'SKILL.md'),
          str(ROOT / 'skills' / 'daily-vuln-brief' / 'SKILL.md')]:
    try:
        t = open(p, encoding='utf-8').read()
    except FileNotFoundError:
        print('skip missing', p)
        continue
    if '2026-11-20 实战补强' in t:
        print('already patched', p)
        continue
    open(p, 'w', encoding='utf-8', newline='').write(t.rstrip('\n') + '\n' + ADD)
    print('patched', p, 'chars', len(t))
