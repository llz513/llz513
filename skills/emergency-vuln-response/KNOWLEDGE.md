# 应急漏洞响应 · 流程知识库

> 工作台「应急漏洞响应开发」流程的实战经验。最近更新 2026-11-25。

## 一、流程结构（13 步 / 双泳道）

```
judge（研判）
  → dpi_deploy（环境部署及复现，含实测 pcap）
  → route（决定补丁/扫描）
  → 泳道并行：
       dpi 道：dpi_rulegen（根因）→ dpi_adversarial（对抗）→ dpi_create（规则生成）→ dpi_ruleverify（验证+导入+发包）
       scan 道：scan_deploy → scan_extract → scan_script → scan_envverify
  → article（生成六节文章+飞书文档）→ subscribe（订阅号发版 pipeline 建草稿）
```

要点：

- **实测 pcap 在部署复现步就抓完**，不要单开一步（2026-11-25 已合并，省一步且避免重抓）
- **发版整理（命名/ID/author/提交说明）不属于应急流程**
- **文章必须由 emergency-vulnerability-article 生成**：六节正文+飞书文档；订阅号必须跑 `E:\AI-应急响应\订阅号发版\pipeline.mjs --doc <文章链接> --track release --engine ark` 建草稿。旧“只登记链接”口径已废弃（2026-11-30）。
- 产物目录按步骤 key 命名：`02-dpi_deploy`、`dpi_rulegen`、`dpi_adversarial`、`dpi_create`、`dpi_ruleverify`

## 二、产物命名规范（展示层）

- result.json 的 `artifacts[].name` 必须是**短标签**：≤10 汉字、无扩展名、无时间戳、无括号解释
- 正确：`研判报告` `复测指令` `攻击流量` `流量说明` `规则XML` `对抗分析` `验证报告` `发包合成图`
- 错误：`漏洞研判报告-2026-11-25-12-12-30.md`、`attack.pcap（漏洞版 0.8.5 完整攻击链明文流量，正本）`
- 过程文件归「过程」子目录，展示层只放用户要看的交付物

## 三、发版脚本已知缺陷（2026-11-26 追加，规则库发版链路）

- **`derive_period_data.py:180` 汇总句兜底模板不合 G2**：
  `out.append(('', '%s 类增补 %d 条DPI规则。' % (t, n)))` 会把未命中 G2 分支的类型写成
  「近期高危 类增补 5 条DPI规则。」「安全周报 类增补 1 条DPI规则。」（缺「针对…漏洞常规」）。
  影响面：主通告第二节、邮件正文、公司圈汇总句（三处同源）。
  修法：兜底改 `'针对%s漏洞常规增补 %d 条DPI规则。' % (t, n)`，与 G2 逐字一致；
  下游公司圈/邮件按 G2 书写时会产生「与主通告字面不一致」，需在报告里显式列出差异，不能默认忽略。
- **`add-content` 类改脚本别用 PowerShell 文本回写**：`(Get-Content -Raw) -replace … | Set-Content`
  会按 ANSI 读 UTF-8 → 中文全变乱码（本次 `build_circle.py` 被污染一次，靠整篇重写救回）。
  改脚本一律用 edit/write_file；批量文本处理走 Python（`io.open(..., encoding='utf-8')`）。
- **飞书 markdown 导出会给正文加 `# 文档标题` 前缀**：用 markdown 回读做「首行/空行结构/表情计数」校验会假失败，
  结构校验必须走 `--doc-format xml` 的 `<p>` 块。

## 三、阶段产物的判定口径

| 步 | 完成的硬判据 |
|---|---|
| dpi_deploy | 复测指令（可整段粘贴复跑）+ 复现文档 + 脚本 + 真实截图 + **attack.pcap/fixed.pcap** |
| dpi_rulegen | 根因三层链 + 检测面取舍（哪些环节网络不可见要明说）+ DPI 候选特征 |
| dpi_adversarial | 误报/漏报量化节（FP 实测值、推算公式、FN 已知族、残余边界、工程结论），缺该节 = failed |
| dpi_create | rulexml + 规则说明 + 三件套 pcap，且静态 0 错 0 警、attack 命中 / benign 不命中 |
| dpi_ruleverify | 静态 → 导入 DSM → 回放截图全通过（一条脚本链路，退出码分级） |
| scan_envverify | 按产品平台：Linux 本机 Xvfb 真终端截图 + vuln 检出/patch 阴性 + 原始输出；Windows 仅产品有原生安装形态时才做，Linux-only 产品写 N/A |
| article | 六节文章+飞书文档+发群文字；note 只放发群文字全文，text artifact 与 note 逐字一致 |
| subscribe | pipeline 建草稿并登记草稿链接/截图；只建草稿不提交审批 |

## 四、常见失败模式（工作台实际跑出来的）

| 现象 | 根因 | 处置 |
|---|---|---|
| 某步跑满迭代、最后判"未写 result.json" | 模型反复枚举目录（每次换路径，签名不同） | 已加引导：连续 12 次只读不写即注入"停止枚举、立即落盘" |
| 卡死检测触发但产物齐全却判 failed | stuck 分支曾提前 return 跳过兜底登记 | 已修：stuck/上限/自然结束统一走 autoRegister |
| 复现步无 pcap，下游要重抓 | 抓包不在复现步 | 已修：复现步强制抓 attack/fixed 两侧包 |
| 复核文档只有过程没有一键命令 | 未固化 | 已定：文档首屏放 Linux/Windows 各一条可直接粘贴的复核命令 |
| 模型池 429/403 导致某步 LLM 失败 | 池对限流无冷却 | 换可用模型 + 记录降级 |

## 五、对外口径

- 规则号/规则名一律取上游真实值，禁虚构
- KEV 只在**确实收录**时才写（CVE-2026-129242 不在 KEV，勿写）
- 文章六节固定：漏洞概要 / 受影响版本 / 修复方案（立即处置·临时缓解·检测与监控）/ 漏洞复现 / 信舱(DS)支持情况（虚拟补丁+漏洞扫描）/ 规则问题反馈
- 发群文字两段式：近期威胁情报平台监测到…；规则团队已完成漏洞复现，DS 虚拟补丁、漏洞扫描预计于 YYYY.MM.DD 版本完成支持…

## 六、环境通道与部署探测（2026-11-25 补）

- **Windows 靶机（10.22.16.83）用现成通道，别重摸**：launcher/scripts/win_channel.py（上传/执行，WinRM NTLM via pywinrm）、launcher/scripts/win_selftest_shot.py（交互会话实跑 + 真实截图）。**禁止改本机 TrustedHosts**（当前 shell 非管理员必失败）。
- **部署前先探测**：launcher/scripts/scan_env_probe.py 输出 reuse / incremental / full 三档；目标已有容器时禁止重新 docker run、禁止重装依赖（曾因此单步跑 70+ 分钟）。
- **扫描脚本用探测确认**：容器名/镜像名可能不含组件名（v968-vuln / cve-2026-133968-kit），必须 docker exec 探 *-dist-info 等确定性证据，名字匹配只能用于排序。
- **复核文档首屏放一键命令**（Linux/Windows 各一条可直接粘贴），见 漏洞复现知识库/SCAN_SCRIPT.md。

### 通道速查（照抄即可）

```bash
# Linux：跑扫描脚本（标准落点）
ssh root@10.22.16.81 "/opt/cloudone_agent/sdcc/bin/sdpython /root/vuln-scan/scripts/vuls.py"
```
```powershell
# Windows：管理员 PowerShell（标准落点）
$env:SD_PLUGIN_DIR="C:\Program Files (x86)\AsiaInfo Security\CloudOne Agent\SafeDogUpdateCenter\plugin\sdcommon"; & "C:\Program Files (x86)\AsiaInfo Security\CloudOne Agent\SafeDogUpdateCenter\python.exe" C:\vuln-scan\scripts\vuls.py
```
```bash
# Windows：上传+实跑+真实截图（一条命令，内部走 schtasks /it 交互会话）
python E:\AI-应急响应\launcher\scripts\win_selftest_shot.py
```

判定：vuln 侧必须检出（有输出行），patch 侧无输出；截图必须是真实桌面（能看到控制台文字），文本渲染不算。

## 2026-11-27 · dpi_publish（覆盖登记）只读查重踩坑

- 多维表格 `tblqZ5QffIhowMoU`（漏洞覆盖情况）字段名 **结尾带换行**（`CVE 编号\n`、`漏洞名称\n`），`--search-field "CVE 编号"` 会报 `800030201 not_found`；必须用字段 id（`fldpP5sQly` / `fldIKNU6hn`）。
- PowerShell 传 `--filter-json '{"logic":...}'` 会被剥引号导致 `invalid JSON near byte 2`；改为 `--filter-json "@<绝对路径>.json"`。
- `lark-cli base +record-list --format` 只支持 `ndjson|json`（传 `pretty` 报错）。
- `lark-cli sheets +csv-get --range A1:H2000` 会被裁剪到 `actual_range=A1:H500`（`has_more=false` 即全量），解析时用 `Import-Csv`，多行 description 会让原始行数 ≫ 记录数。

## 2026-11-27 · SMT 上传脚本选择器命中「描述」列导致 30s 超时
- 现象：`smt_upgrade_upload.py` 报 `Locator.set_input_files: Timeout 30000ms exceeded`，等待 `.ui.modal.dialogDiv.visible input[type=file]`，实际弹窗从未出现。
- 根因：脚本用 `row.get_by_text("手动本地更新")` 定位操作列；本期列表「描述」列文本本身含“手动本地更新”，Playwright 命中 `td[field="descr"]`（描述单元格）→ 点击无效 → 弹窗不出现。
- 修复：操作列必须精确 `row.locator('td[field="operation"] a', has_text="手动本地更新")`；更新记录同理 `td[field="operation"] a` + “更新记录”。
- 附带：文件框是隐藏 input `#_file`（`display:none`），`set_input_files` 可直接用；确定按钮在 dialogDiv 内 `text=确定 exact`。
- 复现脚本：任务目录 `artifacts\02-scan_test\smt\smt_upload_shots.py`（含 导入/上传成功/更新记录 三张截图 + index.json）。
- 经验：SMT 通用升级页无 iframe，所有 `.ui.modal` 均在主文档；`.ui.modal` 默认存在但 `offsetParent=null`，判断可见必须过滤 offsetParent。

## 七、2026-11-30 复盘追加（工作台实战）

1. **文章/订阅号旧 guide 已废弃**：worker 曾写“只登记链接”，导致 133303/133323 文章失败、订阅号不跑 pipeline。现改为 article 调 `emergency-vulnerability-article` 生成，subscribe 跑订阅号 pipeline。改 guide 后必须重启工作台，旧 worker 进程会缓存旧 guide。
2. **route 不能默认全选**：route 自动决策必须读 judge 的 `vp_addable/scan_addable`，只插可增补引擎；133303 曾因默认双选，在扫描不可增补时仍跑了 scan 泳道。修复在 scheduler（提交 2204182）。
3. **仿真/夹具 ≠ 真实环境**：MiCollab 的 Linux 容器是 `php:8.2.36-apache` 仿真、Windows stub 是 HTTP 夹具；只能验证脚本渠道，不能证明真实环境可增补。商业闭源且无真实部署 → `scan_addable=false`，不进入扫描开发流程。
4. **Linux-only 产品不造 Windows 扫描脚本**：Xen Orchestra/MiCollab 官方只支持 Linux；`scan_script` 先判平台，Linux-only 只交 `linux/vuls.py`，不要求 Windows 截图。
5. **截图方案**：Linux 用 `launcher/scripts/linux_term_shot.py`（Xvfb+xterm+import，自动非空白校验）；禁止 Windows WinRM + CopyFromScreen 截 Linux 控制台，Session 0 必白屏（133469 实测 5KB 纯白）。
6. **慢的根因**：跨机 Windows→Linux 截图、1200s 长 run_shell、白屏不判失败、npm registry 404。优化：Linux 本机跑、单次 ≤300s、截图后校验 stddev/大小、fixed 版本预置 fixture。
7. **过程文件不能当产物**：autoRegister 曾把 `过程/p1..p43` 登记成 43 个 artifacts；已改为排除 `过程/`、`p*`、`probe_`、`fix-*.patch`，dpi_deploy 缺 pcap/复测指令/复现报告直接 failed（提交 35aae03）。
8. **发群文字前端**：mergeResult 曾丢弃无 path 的 text artifact、note 截断 200 字；已改为 text 带 content 保留、带 path 读文件、note 上限 2000（提交 9e40792）；article note 必须只放两段正文。
9. **重复泳道**：重试 route 会重复插入 dpi/scan 步骤；修复方向是插入前按 key 去重（当前已手动清理 133469 重复步骤，调度器层待补幂等）。
10. **应急文章联系人固定**：研究院规则团队 刘闯 ou_0c04adfb673674a4d3538aa99e442b90；云安全产品 宁茂钦 ou_0dc20fc4ddd8aae0d367840bd674d0e4。回读校验 user-name，两个“刘闯”判 failed（133469 实际错误）。

## 2026-11-30 · 并发同 CVE worker 的失败模式（CVE-2026-116779 实测）

1. **同一 CVE 被两个 worker 同时跑到「部署及复现」步**（run 目录 `CVE-2026-116779_20261130-180714-ni0g` 与另一 run 同 CVE），两者都用 `docker run --name cve116779-vuln`：
   - A 的 `docker rm -f` 把 B 的容器删掉，B 又重建，A 随后 `docker ps --filter name=...` 看到的是**B 的容器**（端口 15060/18121 与 A 的 19590 不一致，日志里出现 `New FreeSwitch password set to 'xxx'` 说明 B 没挂 conf）；
   - A 自己 `docker run` 返回的容器 ID 变成 `no such object`，继续往下走会把 B 的容器当自己的靶机打，证据全部对不上。
   **规则**：并发环境下容器名/宿主目录/端口必须带 run-id 后缀（本步用 `cve116779-ni0g-*` / `/root/cve116779-ni0g` / 1957x·1959x·182xx），并在每步开始先 `docker inspect` 自己的容器核对 IP/端口/挂载。
2. **知识库文件本身也是并发写点**：DEPLOY.md 里已出现另一个 worker 写的「残留容器别乱动：cve116779-ni0g-vuln/fixed 是他人实例」——即它把我的容器当残留。追加知识时只 append、不要整篇重写，避免互相覆盖。
3. **artifacts 目录会被外部清空/干扰的历史记录仍在**（见 DEPLOY.md 2026-11-30 第 10 条）：唯一副本必须先落靶机 `/root/<cve>-<runid>/`，本地只是拷贝。
4. **pcap 交付口径**：本步同时产出 attack/fixed（+benign 误报对照）三份；`traffic_pack.py` 是 HTTP 口径，SIP 类必须人工补 SIP 层特征段，否则下游规则步拿到的是「0 请求」的空骨架。

## 2026-11-30 CVE-2026-116779 应急文章步（11-article）
1. **公开时间字段**：KEV 只给 kev_date，没有披露日；GHSA/NVD 抓取失败时不要拿 KEV 日期冒充公开时间，按模板写「无（权威公开记录未获取到；CISA KEV 收录日 YYYY-MM-DD）」，回读时也能原样留存。
2. **字数限制按总字符算**：根因「≤50 字」与利用原理「≤150 字」在 9.8 分含大量英文 token 的 CVE 上极易超（本例初稿 65/207），先 $str.Length 量一遍再落盘，别靠目测。
3. **cite 固定 open_id 直接过**：刘闯 ou_0c04…、宁茂钦 ou_0dc20… 写进 docs +create 的 XML（user-id + user-name）后，docs +fetch --detail full --doc-format xml 回读即原样返回两个 <cite type="user">，无降级；无需再查询通讯录。
4. **本地图片占位**：md 里的 图片和附件/【…】.png 进飞书会 degrade_code=2119，XML 侧直接改成 <p>【…截图待补充】</p> 文本占位，回读可校验 3 处齐全。