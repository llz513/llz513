# 威胁周报研判落表（judge-sync）参考

> 本文件是 `cloud-security-vuln-judge-skill` 的延伸模式：把一份周报的高危 TOP10 逐条研判完，
> 再把结论按两套不同口径分别落到「周报文档」和「多维表格」。
> 所有规则均来自实战返工结论（2026-11 第 46 期全流程），照做即可一次过。

---

## 1. 一句话目标

《安全威胁情报周报》高危 TOP10 漏洞 → 逐条研判 DS 覆盖情况（DPI 虚拟补丁 + 漏洞扫描）→
回填周报第 5 节「往期漏洞加固建议」第二张表（覆盖情况表）+ 多维表格研发明细。

---

## 2. 两个落点角色不同，口径不同，绝不互相复制

| 落点 | 读者 | 内容口径 |
| :--- | :--- | :--- |
| **周报文档**第 5 节第二张表 | 周报读者（领导/外部） | 只写结论：已覆盖的写覆盖 + 版本；未覆盖的写原因 + 预计版本。**DS 与扫描都未覆盖且不满足增补的，不写进这张表** |
| **多维表格**「安全威胁周报漏洞」 | 研发/评审 | 一个 CVE 一行，全量明细（含满足增补的研发待办） |

已知资源：

- 周报文档：`docx` token 形如 `FBB5d28nvoVByKxaQiWc3rDVnXe`（每期不同，从任务参数取）
- 多维表格：`base_token=Y0qEbYakcaTTg1srbRhccbPZnkg`，`table_id=tblqZ5QffIhowMoU`
- 多维表格是**跨期长表**（已 300+ 行），只增当期的行，绝不改往期行
- **覆盖判定源 A（首选）**：《亚信安全规则研发组-DS漏洞规则覆盖情况》
  `spreadsheet_token=ZTEpsiz8AhPV41tdOglczmPOn8c`，关键 sheet：`32s1wX`（DPI 自定义）、
  `kIqDC3`（DPI 趋势）、`3qMXRb`（漏洞扫描）、`6QNDLi`（说明 / 增补范围口径）
- **覆盖判定源 B**：TIP `rule_details_v1.static`（见 §3）

---

## 3. 覆盖判定的权威数据源（两个源，必须交叉验证）

### 3.0 源 A：规则覆盖情况表（首选，最快最全）

**《亚信安全规则研发组-DS漏洞规则覆盖情况》**

- wiki 节点：`https://asiainfo.feishu.cn/wiki/LFMHwySeOiuwLHkOonMcJ5LXn8f`
- `spreadsheet_token`（`obj_token`）：`ZTEpsiz8AhPV41tdOglczmPOn8c`
- 这是规则研发组自己维护的全量规则库台账，**DPI 自定义 / DPI 趋势 / 漏洞扫描 / 系统漏洞 / 容器漏洞**都在里面。

工作表地图（`+sheet-list` 可取到最新，下表为 2026-11 实测）：

| index | `sheet_id` | 名称 | 行数 | 覆盖维度 |
| :-: | :--- | :--- | --: | :--- |
| 0 | `6QNDLi` | 说明 | 177 | **增补范围口径原文**（见 §3.3），判定前必读 |
| 1 | `ZvGjcf` | 近期关注热点漏洞 | 109 | 热点跟踪，不作为覆盖依据 |
| 2 | `32s1wX` | **dpi—自定义规则** | 860 | DPI 自定义（虚拟补丁） |
| 3 | `kIqDC3` | **dpi-趋势规则** | 9378 | DPI 趋势（虚拟补丁） |
| 4 | `3qMXRb` | **漏洞扫描规则** | 1614 | 漏洞扫描（应急 + 一般） |
| 5 | `0ktWDh` | linux系统漏洞 | 54393 | 系统漏洞库 |
| 6 | `1KVoZn` | windows-x64系统漏洞 | 1006 | 系统漏洞库（KB 形式，无 CVE） |
| 7 | `2hPmRY` | windows-x86系统漏洞 | 946 | 同上 |
| 8 | `4kVPYd` | 容器安全系统漏洞 | 94480 | 容器漏洞库 |
| 9 | `PNbBSp` | 系统漏洞规则支持操作系统清单 | 209 | 适配系统清单 |

列结构：

| sheet | 关键列 |
| :--- | :--- |
| `32s1wX` dpi—自定义 | A=`Rule-Id`、B=`Name-en`、D=`Name-cn`、**F=`cve`**、**G=`rule-ver`**、**H=`Create-Rule-Time`** |
| `kIqDC3` dpi-趋势 | A=`Rule-Id`、D=`Name-cn`、**F=`cvecacheclob`（CVE）**、**G=`Dsru-Version`**、**H=`Release Date`** |
| `3qMXRb` 漏洞扫描 | **A=`漏洞编号`（就是 CVE）**、B=`CVE关联`、**C=`最新修改版本号`**、**D=`规则生产时间`** |

查一条 CVE 的覆盖（三步）：

```powershell
# 1) 在目标 sheet 里定位命中单元格（返回 data.matches[].address）
lark-cli sheets +cells-search --spreadsheet-token ZTEpsiz8AhPV41tdOglczmPOn8c `
  --sheet-id 3qMXRb --find CVE-2026-109618
# 2) 按命中行号读那几行的版本/时间列
lark-cli sheets +csv-get --spreadsheet-token ZTEpsiz8AhPV41tdOglczmPOn8c `
  --sheet-id 3qMXRb --range A67:D68
# 3) 三个 sheet 各查一遍：32s1wX（自定义DPI）、kIqDC3（趋势DPI）、3qMXRb（扫描）
```

实测校验（第 46 期）：

```
dpi-自定义规则 32s1wX : CVE-2026-109618 → F796 命中，Rule-Id 4000799，rule-ver 2026.10.22
dpi-趋势规则   kIqDC3 : CVE-2026-109618 → F9334/9343/9352/9356 命中
漏洞扫描规则   3qMXRb : CVE-2026-109618 → A67 命中，最新修改版本号 2026.10.22
未覆盖样本（123039 / 123007 / 123633 / 115731 / 129448 / 119618）三表全部 0 命中
```

### 3.1 源 B：TIP `rule_details_v1.static`

```http
GET https://api.tip.asiainfo-sec.com/ti_platform/api/v1/vuln/query?id={CVE}
X-API-KEY: $ASIAINFO_TI_API_KEY
```

| 字段 | 含义 | 判定用法 |
| :--- | :--- | :--- |
| `type` | `dpi_trend` / `dpi_custom` / `emergency` | 决定是 DPI 覆盖还是扫描覆盖 |
| `details` | `dpi规则编号：4000799` / `漏洞扫描规则编号：CVE-2026-109618` | 规则编号写进结论 |
| `release_time` | 发版日期 | 写进「支持的版本」列 |
| `release_version` | `2026.10.22` / `26-064.dsru` | 优先取日期形态 |

### 3.2 判定规则

- **两个源一致 → 直接落结论**，规则编号 + `release_time` 一起写。
- **两个源冲突 → 以覆盖情况表为准**（它是研发组台账，TIP 可能未同步），并在产物里标「TIP 未同步，待情报侧补录」。
- 两个源都查不到 ⇒ **未覆盖**（即使有 POC、有文章、有复现）。
- 对外表格统一用 `YYYY.MM.DD`，不要用 `26-064.dsru` 这类内部版本号。
- Windows 系统漏洞以 KB 补丁形式提供、产品界面不关联 CVE ⇒ `windows-x64/x86系统漏洞` 查不到 CVE 属正常，不要因此判「未覆盖」，要回落到 `3qMXRb` 与 TIP。

### 3.3 增补范围口径（来自「说明」sheet 原文，判定「满足/不满足」用）

漏洞扫描规则增补范围：

- 影响软件必须能装在 **DS Agent 支持的操作系统**里；
- **常见收录**：Web 应用服务器、应用框架、中间件、数据库和缓存组件、容器和容器编排平台、操作系统的系统组件；
- **常见不收录**：浏览器和浏览器插件、终端软件、网络设备、工控和固件；
- 专项范围：KEV（已知被利用）、CVSS 10 分、勒索相关、AI 组件漏洞、紧急重大漏洞（CVSS>7）；
- 影响软件要**容易获取而非商业软件**（能提供商业软件适配也可增补）。

其它约定：

- `SDVD-xxxx-xxxx` 是原安全狗团队对未获公开编号漏洞的内部编号，等价于 CVE；
- 扫描表里也可能出现 `CNVD` / `CNNVD` 编号，有关联 CVE 时看 B 列「CVE关联」；
- DPI = 虚拟补丁，含自定义规则（可改）+ 趋势规则（**规则团队不可改**，误报要走邮件找产线）。

---

## 4. 周报文档操作（只许动第二张表）

定位与替换：

```powershell
# 1) 拉全文（不要用 --keyword 片段，片段拿不到表格）
lark-cli docs +fetch --doc <DOC_TOKEN>            # 返回 data.document.content（整篇 XML）+ revision_id
# 2) 在 content 里定位：找 "往期漏洞加固建议" 后面的第二张 <table>
# 3) 只有这一张表的 block 允许 block_replace
lark-cli docs +update --command block_replace --block-id <TABLE_BLOCK_ID> --content @table.xml
```

硬约束（踩过的坑，违反会被要求回滚）：

- **除第 5 节第二张表外，文档任何内容一律不许改**：包括「行动建议」段落格式、空表格、加粗、标题层级。
  历史上曾把「行动建议」并入列表 3 次、删掉空表格，被要求 `docs +history-revert --history-version-id <id>` 回滚到 rev149。
- `block_replace` 会**重建 block**，`block-id` 每次都变 ⇒ 二次编辑前必须重新 `+fetch` 定位，不能用缓存 id。
- 用户明确说过「表格我改好了，我改的才是对的」：用户手工改过的表格以用户版本为基准，只按新口径补差异，不整表重写。
- 写表格用 `<table><colgroup>…</colgroup><tbody><tr><td><p>…</p></td>…`；`vertical-align` 保持原样，不要额外加背景色。

---

## 5. 多维表格填写口径（本 skill 的核心返工点）

字段（`tblqZ5QffIhowMoU`）：

| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `CVE 编号` | text | **注意列名带尾随换行**，实际 key 是 `"CVE 编号\n"` |
| `漏洞名称` | text | 同样带尾随 `\n`；同一组漏洞复用同名，不要每条写不同名字 |
| `DS是否支持` | select | `是` / `否` |
| `dpi是否覆盖` | select | `是` / `否` |
| `dpi规则状态` | select | `已覆盖` / `已增补` / `不满足` / `满足` |
| `dpi规则支持的版本` | text | 版本号或 `暂无` |
| `漏洞扫描是否覆盖` | select | `是` / `否` ← **承载覆盖与否的唯一列** |
| `漏洞扫描状态` | select | 旧的"满足/不满足"列，新口径下**留空** |
| `漏洞扫描规则支持的版本` | text | 已覆盖写实际版本；未覆盖写 `预计YYYY.MM.DD版本` |
| `漏洞扫描规则状态` | text | **写具体原因**（见下） |
| `判断人` | select | 按表格既有 AI 列如实填（AI / wr / cyx），不要批量预填 |

### 5.1 填写规则表（务必背下来）

| 场景 | 漏洞扫描是否覆盖 | 漏洞扫描状态 | 漏洞扫描规则状态（原因） | 漏洞扫描规则支持的版本 |
| :--- | :---: | :---: | :--- | :--- |
| 扫描**已覆盖** | `是` | 留空 | **留空**（不写任何文字） | 实际发版日期，如 `2026.10.22` |
| 扫描**未覆盖但满足增补** | `否` | 留空 | **写具体原因**（可判定依据 + 可增补扫描规则） | `预计YYYY.MM.DD版本`，如 `预计2026.11.26版本` |
| 扫描**不可增补**（范围外/黑名单/无 POC） | `否` | 留空 | **写具体原因**（不支持理由） | `暂无` |

第三行是 2026-11-20 复核补的：「不收录类型」（网络设备/终端软件/浏览器插件/工控固件，见 §3.3）和黑名单
scope=both 的软件，**扫描维度同样判否**，不要写"预计下个版本"——不会增补的东西不写预计日期。

补充：

- `DS是否支持` **以 DS 研判结论为准**：DS 判未覆盖就是 `否`，哪怕扫描侧满足增补。
  典型：HTTP/2 二进制协议漏洞（CVE-2026-123007）→ DPI 不可写 ⇒ `DS是否支持=否`、`dpi规则状态=不满足`，
  但扫描侧版本可判定 ⇒ `漏洞扫描是否覆盖=否` + `预计…版本`。
- `dpi规则状态` 与 `dpi规则支持的版本` 同口径：未覆盖但满足增补的，版本写 `预计YYYY.MM.DD版本`；
  DPI 不可写的写 `暂无` + `不满足`。

### 5.2 「原因」怎么写（参考往期口径，禁止写空话）

**禁止**出现这类没有信息量的判断词：`满足增补`、`满足增补，未发版`、`可增补`。

满足增补（扫描能做）写成「可判定依据 + 可增补扫描规则」：

```
开源免费服务端组件，NGINX 修复版本可判定，可增补扫描规则
开源免费 Java 组件，Roller 4.0.0-6.1.4 受影响版本可判定，可增补扫描规则
BIG-IP 修复版本可判定，iRule 配置场景可增补扫描规则
云原生组件修复版本可判定，可增补扫描规则
ADC/Gateway 14.1-73.57、13.1-64.39 之前版本可判定，可增补扫描规则
```

不满足（扫描做不了）写成具体不支持理由（往期原话可直接沿用）：

```
商业软件暂不支持
终端软件暂不支持
硬件设备暂不支持
容器化应用暂不支持
暂不支持容器扫描
网络设备，不在收录范围
系统漏洞已覆盖
暂无补丁暂不支持
无有效 POC 信息，无法提取流量特征
环境部署需要 GPU/ROCm，目前没有合适的环境能够安装
```

### 5.3 行与名称

- **一个 CVE 一行**；同一组补丁同步发布的（如 4 个 TeamCity CVE）也各占一行，名称复用同一个。
- 只新增当期行；往期行与被用户手工改过的行不动。
- 批量写用 `+record-batch-update`，`--json` 里 `update_records` 按 record_id 映射字段。

### 5.4 写入前先看基线

```powershell
# 先读当期已有行，别凭印象覆盖
lark-cli base +record-list --base-token Y0qEbYakcaTTg1srbRhccbPZnkg --table-id tblqZ5QffIhowMoU --page-size 100 --offset <N>
```

返回的是 `format: ndjson`：`record_file` 给出落盘路径，字段在**顶层**（没有 `fields` 包裹），
key 带尾随 `\n`。用 Python 解析：

```python
rec = json.loads(line)
cve = rec.get("CVE 编号\n") or rec.get("CVE 编号")
```

---

## 6. 下次发版日期怎么算

- 发版节奏：**每周四**（已核对 2026.07.09 / 08.13 / 09.03 / 09.10 / 11.12 / 11.19 全部为周四）。
- 本期发版日**当天已消耗**，不能写本期日期 ⇒ 下次发版日 = **下一个周四**。
- 例：本期 `2026.11.19`（周四）→ 下次 `2026.11.26`（周四）。
- 文稿里统一写 `预计2026.11.26版本`（这是用户定的写法，不是 `预计下个版本 2026.11.26`）。

---

## 7. 命令速查

```powershell
# 文档
lark-cli docs +fetch  --doc <DOC_TOKEN>
lark-cli docs +update --command block_replace --block-id <ID> --content @table.xml
lark-cli docs +history-revert --doc <DOC_TOKEN> --history-version-id <VID>   # 越权改动时救命

# 多维表格
lark-cli base +record-list          --base-token <BASE> --table-id <TBL> --page-size 100 --offset <N>
lark-cli base +record-batch-update  --base-token <BASE> --table-id <TBL> --json @update.json --dry-run
lark-cli base +record-batch-update  --base-token <BASE> --table-id <TBL> --json @update.json
lark-cli base +record-batch-create  --base-token <BASE> --table-id <TBL> --json @create.json
```

---

## 8. 坑清单（全部实际踩过）

1. **flag 写错直接失败**：`docs +fetch` 是 `--doc`（不是 `--document-id`）；`base` 族是 `--base-token`（不是 `--app-token`）。
2. **`+record-search` 必须带 `--keyword` + `--search-field`**；只想全量读就用 `+record-list` 分页。
3. **`+record-batch-update` 不校验 record_id 是否存在**，写错也没报错 ⇒ 写完必须 `+record-list` 回读核对。
4. **`--dry-run` 必跑**：先看请求体字段名/类型对不对。
5. **类型别搞混**：select 是数组 `["是"]`，text 是字符串；写错的 select 值会**新建选项**污染表。
6. **清空单元格用 `null`**（`"漏洞扫描状态": null`），不是空字符串。
7. **多行单元格别用 CSV 批量写**：行内换行会把 CSV 解析打乱 ⇒ 逐行 `+csv-put`；`+cells-clear` 必须带 `--yes`。
8. **PowerShell 5.1 没有三元运算符**，且默认按 ANSI 读 UTF-8 ⇒ 中文会乱码成 `鐮斿垽`。
   处理飞书返回 JSON、写中文 payload 一律走 **Python**（`sys.stdout.reconfigure(encoding='utf-8')`）。
9. **`status.json` 不能带 BOM**：scheduler 读取时 `^\uFEFF` 会让 JSON 解析失败、任务被忽略。
10. **product 假完成**：步骤标 `done` 但没有 artifacts ⇒ 引擎会强制判 `failed`。
    每步必须真的产出并登记产物；只读资料不算完成。
11. **越权编辑文档**：见 §4，除第二张表一律不动。
12. **状态列写空话**：见 §5.2，必须写具体可判定依据或不支持理由。
13. **把本期日期当下次发版日期**：见 §6，本期日期当天已消耗。
14. **已覆盖行仍写状态文字**：新口径下已覆盖**不写状态**，只写支持版本。
15. **DS 与扫描结论混用**：DPI 不支持 ≠ 扫描不支持；两个维度分别判定、分别落列。
16. **`+cells-search` 的返回结构**：命中在 `data.matches[].address`（不是 `matched_cells`），
    写脚本时先打一次原始 JSON 再解析，别猜 key。
17. **`+csv-get` 的行号以 `[row=N]` 前缀为准**，不要自己数行、不要用「序号/ID」列的值推导，
    这些列可能跳号，一错全盘错位。
18. **`+csv-get` / `+sheet-list` 落盘的文件带 BOM**：Python 读取用 `encoding='utf-8-sig'`，
    否则报 `Unexpected UTF-8 BOM`。
19. **wiki 链接不是 sheet token**：`/wiki/<token>` 必须先
    `lark-cli wiki +node-get --node-token <token>` 取 `obj_token` 才是 `spreadsheet_token`。
20. **windows-x64/x86系统漏洞 表里没有 CVE**（产品以 KB 补丁展示），查不到不等于未覆盖，
    要回落到 `3qMXRb` 漏洞扫描规则表 + TIP。
21. **判定前先读「说明」sheet**：增补范围（收录/不收录类型、专项范围、商业软件例外）写在那里，
    脱离它判「满足/不满足」会跟评审口径打架。
22. **趋势规则不可改**：`dpi-趋势规则` 命中的规则团队无权修改，写结论时不要承诺「改规则降误报」，
    只能建议走产线邮件。

---

## 9. 交付前自检

- [ ] 每个 CVE 都查了「规则覆盖情况表」三个 sheet（32s1wX / kIqDC3 / 3qMXRb）+ TIP `static`，两源交叉验证
- [ ] 覆盖结论与规则编号/发版日期能对上，冲突时以覆盖情况表为准并标注
- [ ] 周报文档只改了第 5 节第二张表，其余零改动（对比 revision 与 diff）
- [ ] 表内不含「DS 与扫描都未覆盖且不满足」的漏洞
- [ ] 已覆盖行：状态列空、版本列实际日期
- [ ] 未覆盖行：状态列有具体原因、版本列 `预计YYYY.MM.DD版本`
- [ ] `DS是否支持` 与 `dpi规则状态` 一致（未覆盖 ⇒ 否 / 不满足或满足）
- [ ] 多维表格写完 `+record-list` 回读，逐条核对 `漏洞扫描是否覆盖`/版本/原因
- [ ] 判断人列按表格 AI 列如实填，没有批量预填
- [ ] 结论与用户手工确认过的版本无冲突
