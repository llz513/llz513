---
name: kev-fullscore-daily
description: KEV 与 CVSS 10.0 漏洞清单日更（工作目录 E:\AI-应急响应\skills\kev-fullscore-daily）。每天拉取 CISA KEV 与 NVD CVSS 10.0 增量，批量研判后写入飞书主清单，再生成总漏洞/符合业务场景两套友商对比；业务对比取最终可增补集合（当前 KEV 842、满分 74），仅对「P0 + 未覆盖 + 可增补」发卡并走应急。
metadata:
  version: "0.2"
  author: YG
  created: "2026-11-30"
  updated: "2026-11-30"
---

# KEV / 满分漏洞日更（kev-fullscore-daily）

> 全局铁律：执行前读 `E:\AI-应急响应\技能全局约束.md`；写 Base 前先 `--dry-run`，写后必须回读。
> 2026-11-30 口径：批量研判、标准 17 列报告、已覆盖即满足、DPI 已覆盖必有 POC、不满足不填 DPI 增补情况、业务对比取最终可增补数、应急跳过已有任务且走链路 B。

## 一、目标表

| 用途 | Base / Table | 写入字段 |
|---|---|---|
| KEV 主清单 | `Y0qEbYakcaTTg1srbRhccbPZnkg / tbl1mgJLIGUnv3TQ` | 漏洞编号、Name、影响软件、POC、有无POC、VectorString、覆盖来源、是否覆盖、DPI增补条件、DPI备注、DPI增补情况、漏洞扫描增补条件、漏洞扫描不满足原因、判断人 |
| 10 分主清单 | `Y0qEbYakcaTTg1srbRhccbPZnkg / tblU9oiTAM7xGfgU` | CVE ID、影响软件、Description、Vector String、POC、有无POC、覆盖来源、是否覆盖、DPI增补条件、DPI备注、DPI增补情况、漏洞扫描增补条件、漏洞扫描备注、判断人 |
| 友商原始总表 | `QowWbROL4aBRZAsN7txcIVwJn1d / tbl7d2SmnCHkaiFj` | 只读，CVE → 友商/KEV |
| KEV 总漏洞对比 | `Y0qEbYakcaTTg1srbRhccbPZnkg / tblZo93Yi2WTXWg7` | 总漏洞编号、KEV、友商 |
| KEV 符合业务场景对比 | `Y0qEbYakcaTTg1srbRhccbPZnkg / tblsuDhWZyKcEUXB` | 符合业务场景编号、KEV、友商 |
| 10 分总漏洞对比 | `Y0qEbYakcaTTg1srbRhccbPZnkg / tblLq0Lk90pjwZaz` | 总漏洞编号、KEV、友商 |
| 10 分符合业务场景对比 | `Y0qEbYakcaTTg1srbRhccbPZnkg / tblYOldCpbFMpkRA` | 符合业务场景编号、KEV、友商 |

## 二、每日流程（顺序不可颠倒）

```text
D1 collect.py：KEV + NVD 10.0 增量 → state/pending.json
D2 批量研判：复用 watch 结果 → cloud-security-vuln-judge-skill → judged.json
D3 写主清单：KEV 表 / 10 分表
D4 友商对比：总漏洞全量 + 符合业务场景取最终可增补集合
D5 P0 应急：跳过已有任务、链路 B、发红卡
D6 日报 + 飞书本人推送
D7 更新 state
```

### D1 采集

```bash
python E:\AI-应急响应\skills\kev-fullscore-daily\scripts\collect.py --days 7
```

- KEV：按 `cveID` 与主清单差集；不按日期截断，首次可补全历史缺口。
- 10 分：NVD `pubStartDate` + `lastModStartDate` 两窗口，`max(baseScore)==10.0`；v3.1/v4.0 取最高。
- 输出 `state/pending.json`，含 `kev.items`、`full.items`。

### D2 批量研判

> 批量研判，**不要逐条建 judge-one 任务**。每批 10–15 个 CVE；KEVin 2 req/s，串行，批间 sleep。

1. 先查 `daily-vuln-brief/watch/state/results.jsonl`、`seen_ids.json`；已研判直接复用，不重复。
2. 未研判走 `cloud-security-vuln-judge-skill` 批量模式，产出 `state/judged.json`。
3. 每批输出一份报告；最终用 `scripts\render_report.py` 生成 17 列标准汇总表（一行一个 CVE），禁止用自定义章节替代。
4. 映射到主清单：

| 字段 | 规则 |
|---|---|
| DPI增补条件 | 覆盖来源含 `dpi-趋势`/`dpi-自定义` → **满足**；否则按 `vp_addable` |
| DPI备注 | `vp_reason`，无论满足/不满足都写 |
| DPI增补情况 | **DPI增补条件=不满足时留空**，不填“无法增补”；满足时才按研判结果写 |
| 漏洞扫描增补条件 | 覆盖来源含 `漏洞扫描` → **满足**；否则按 `scan_addable` |
| 漏洞扫描备注 | `scan_reason`；KEV 表写「漏洞扫描不满足原因」列，满足也写 |
| 有无POC | **只要覆盖来源含 DPI，一律写“有”**；否则按研判：明确有→有、明确无→无、未知留空 |
| 判断人 | **AI** |
| 是否发布 | **留空** |
| 覆盖来源 / 是否覆盖 | 用研判的三表 + TIP 结论 |
| POC / VectorString / 影响软件 | 研判/NVD 原值 |

> DPI 覆盖判定必须同时满足：覆盖来源含 DPI + 有无POC=有 + DPI增补情况≠无法增补。DPI 已覆盖即视为有 POC。

### D3 写主清单

- 先读全表 CVE 集合；只 append 差集。
- 字段名必须用 Base 真实字段名，select 值用数组。
- 写后 `+record-list` 回读：CVE 数量、关键字段值（含两列原因非空、DPI不满足时状态为空）。
- 已有行只补空字段，不覆盖人工判断。

### D4 友商对比

1. 读 `tbl7d2` 全部记录；
2. 按 `CVE` 分组；
3. 每组取**第一个非空** `友商`、`KEV`；
4. 主清单每个编号查 lookup：命中写 `友商`/`KEV`，未命中留空；
5. `友商` 有 MY/TY/BAS 就写对应值；不按规则状态过滤；
6. `KEV` = CISA / Vulncheck / 两者。

写入四张对比表：

- KEV 总漏洞：`tblZo` 的 `总漏洞编号 / KEV / 友商`（全量 1808）
- KEV 符合业务场景：`tblsu` 的 `符合业务场景编号 / KEV / 友商`（**842**）
- 10 分总漏洞：`tblLq` 的 `总漏洞编号 / KEV / 友商`（全量 714）
- 10 分符合业务场景：`tblYOld` 的 `符合业务场景编号 / KEV / 友商`（**74**）

**符合业务场景口径（2026-11-30 用户确认）**：

> 取最终可增补集合：DPI 已覆盖（含 POC）+ 有 POC 待增补，去重；当前 KEV **842**、满分 **74**。

- 不再使用 `DPI增补条件=满足 且 DPI增补情况≠无法增补` 的 855/92 口径。
- 新增 CVE 若属于最终可增补集合，自动进入业务场景对比表。
- 业务表行数必须与 842/74 对齐，多余行删除、缺失行补建。

### D5 P0 应急与发卡

- 条件：`priority == P0` **且** `未覆盖` **且** `(vp_addable 或 scan_addable)`；
- 先跑 `scripts/start_emergency.py`：
  - **同一 CVE 已有任意状态应急任务（done/running/failed/paused）→ 直接跳过，不重复开发；**
  - 新任务走 emergency **链路 B（直接开发，跳过 judge）**，挂 verdict `preArtifacts`；
  - 不允许再走链路 A 重研判。
- 再发红色卡片私聊王蓉；卡片写应急任务 ID/状态；其余（P1/P2、不可增补、已覆盖）不发卡。

### D6 日报

`daily/YYYY-MM-DD.md`：

- 新增 KEV / 新增 10 分 / 交集；
- 每条：CVE、产品、CVSS、KEV 日期、覆盖、友商、建议；
- 应急任务：新建/跳过（已有任务）；
- 数据源状态（KEV/NVD/TIP/EPSS 降级）；
- 飞书本人推送用 `--text @file`，不群发。

## 三、已知约束

- NVD API 无 key 时限流；用 `curl.exe` 拉 2000/页，`pub` + `lastMod` 两窗口。
- `tblLq` / `tblYOld` 的“友商”原选项只有 MY；用户已确认允许自动扩展 TY/BAS。
- `tbl7d2` 只读，不写；友商判断只看 `友商` 列是否有值。
- 初始全量研判量大（当前 KEV 42 + 10 分 61，去重 102），必须批量研判。
- 写 Base 是高风险操作：先 dry-run，再写，再回读。
- 规则提升总结里的 `193` / `225` 取虚拟补丁/漏洞扫描发版覆盖的累计 KEV 增补量，不从 KEV 清单反推；DPI 表格当前覆盖率按最高口径（当前 99.76%，840/842）。

## 四、定时

每天 08:30 Asia/Shanghai，`target=new_once`，由调度器唤起本 skill。
