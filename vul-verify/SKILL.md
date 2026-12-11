# vul-verify — CVE 漏洞渗透复现验证编排

输入 CVE 编号 + 靶机凭证（或"本地起环境"），产出**带交叉校验证据的归档包**：
可运行的复现脚本、**明文 pcap**、证据截图、服务日志、归档报告。

## 触发

用户给出 CVE/AVE/CNVD/CNNVD 编号并说「复现 / 验证 / 搭环境打一遍 / 出复现证据」，
或给出靶机地址+凭证要求复现某漏洞时触发。

## 流水线

```
S0 情报采集 → S1 任务规划 → S2 环境构建 → S3 PoC适配执行 → S4 验证取证 → S5 归档报告
```

产物目录约定：`./cve-<id>/`，子目录 `00-intel/ 01-plan/ 02-env/ 03-poc/ 04-evidence/ 05-report/`。
每阶段幂等可断点续跑；每阶段有验收门槛，不达标不进入下阶段。

---

## S0 情报采集（按优先级降级，记录每个字段来源）

| 优先级 | 来源 | 调用方式 |
|---|---|---|
| 1 | 亚信漏洞库 MCP | 工具 `query_vulnerability_by_id`，参数 `id`。取 epss/cvss/KEV/poc_exist/is_in_wild/rule_details_v1.static/影响版本 |
| 2 | 亚信威胁情报助手（API） | `GET https://api.tip.asiainfo-sec.com/ti_platform/api/v1/vuln/query?id={编号}`，Header `X-API-KEY: $env:ASIAINFO_TI_API_KEY`（**Key 只读环境变量，禁止落盘**）。无环境变量跳过并注明降级 |
| 3 | cvelistv5 / NVD / GHSA | `https://cveawg.mitre.org/api/cve/{id}`（结构化 affected/描述，**攻击面线索富矿**：路由、参数名、协议、认证要求，用正则+关键词提取） |
| 4 | FIRST EPSS | `https://api.first.org/data/v1/epss?cve={id}` |
| 5 | KEVin（CISA KEV） | `https://kevin.gtfkd.com/kev/exists?cve={id}`（限速 2  req/s，禁止轮询） |
| 6 | 联网搜索 | 兜底：PoC 链接可用性、原理分析、友商复现文章（微信/厂商库被反爬时不硬抓，标 confidence 降级） |

产出 `00-intel/intel.json`：受影响版本区间、修复版本、CVSS/CWE、**攻击面线索**（路由、参数名、
认证要求、回显方式）、候选目标版本（取受影响区间最高版，最贴近官方 PoC 环境）、TLS 强制情况初判。

---

## S1 任务规划

生成 `01-plan/taskgraph.md`：节点=阶段任务，带依赖、风险等级、**验收条件**（如"响应含命令输出标记"）、
失败回退边（环境三级回退：已有镜像→产品模板→源码构建；PoC 按 runbook 迭代上限 10 轮）。

---

## S2 环境构建

按序尝试：① 本地镜像/compose 目录/vulfocus/vulhub 资产命中；② 产品模板（`templates/<product>/`）；
③ 源码构建兜底（runbook：JDK 探测、端口冲突扫描改绑、gradle wrapper 缺失用发行版直跑、
下载源 官方→腾讯→阿里 降级、健康检查双条件=端口 LISTEN+关键端点预期码）。

**明文前置（S4 的硬性要求在此落地）**：构建时就确定流量形态——
- 若漏洞触发与 TLS 无关，**直接把环境配置为允许明文 HTTP**（定位 TLS 强制点并关闭：
  路由 https 标志/强制跳转/SSL 配置；如 OFBiz 可把 controller `security https="true"` 置 false
  或直接用 http 端口），攻击全程走明文端口；
- 若漏洞本身依赖 TLS 语义（罕见，如协议层漏洞），记录"必须 TLS"并准备 S4 的降级方案。

产出 `02-env/env.yml`（地址/端口/版本/启动方式/凭证标记敏感/是否明文）。

### S2+ 构建纪律（2026-11-23 起，吸收自 cve-lab-builder，必须遵守）

原独立 skill `cve-lab-builder` 已并入本节，配方知识在 `references/lab-builder/`
（recipe-authoring.md 四类安装形态模板 / safety.md 授权与清理边界 / troubleshooting.md 错误签名表）。

1. **版本不靠猜**：构建版本 = 「NVD/cvelistv5 受影响区间 ∩ 可获得版本」的交集，
   在 `02-env/env.yml` 写明选取理由与来源链接；从官方源/GitHub release 下载并**记录 SHA256/MD5**。
2. **probe 带特征串才算可利用**：`curl --path-as-is` 发攻击包，响应必须含特征串
   （如 `root:x:`、命令回显、特征错误码），**只看 200 不算数**；probe 命令与关键输出写进
   `02-env/DEPLOY.md`。
3. **`DEPLOY.md` 全程留档**：每条部署命令、下载源与哈希、端口、启停方式、probe 输出全部记录
   （vulscan-script 开发直接引用，禁止复现完不留档）。
4. **端口自动分配**：19000+ 递增，部署前 `ss -tlnp`（Linux）/ `netstat -ano`（Windows）查冲突；
   不碰既有服务、不改系统配置、不 `apt upgrade`。
5. **一句话拆除**：每个环境带 `destroy.sh`（或等价命令清单），拆完核对四项——
   进程没了 / 端口空了 / 目录删了 / 用户与计划任务清了，四项全 ok 才算拆完。
6. **下载缓存复用**：大安装包放 `/root/vuln-env/_cache/`（Linux）或 `staging\_cache\`，
   同名文件不重复下载。
7. **新软件先查配方模板**：`references/lab-builder/recipe-authoring.md` 的
   tarball / source / package / war 四类形态选一个套用，不要每次从零想部署方式。

### S2++ 复现分级（2026-11-23 定稿，用户裁定：漏洞证明级优先）

**默认目标是 L1 漏洞证明级**——攻击链路每一环都真实发生，不用人工构造的中间产物充数。
只有内部回归场景才允许 L2，且必须显式降级声明。

| 级别 | 定义 | 允许用于 | 报告措辞 |
|---|---|---|---|
| **L1 漏洞证明级**（默认） | 竞态/中断/时序等前置条件**真实触发**（如真实 `SIGKILL` 掐 `pwrite`、真实并发窗口） | 对外交付、评审判定、定级、友商对比、应急 | `复现级别：L1` |
| **L2 工程回归级（primitive）** | 人工构造中间产物（如已损坏的会话文件、已污染的缓存），只验证主链路（反序列化→命令执行） | DPI 规则回归、扫描脚本验证、主链路取证 | `复现级别：L2（中断/竞态为模拟，主链路真实）` |

**L2 禁止冒充 L1**：写成"真实中断复现"即违规。判据一句话——
中间产物是攻击者行为产生的 → L1；是我们手工造出来的 → L2。

**真实中断/竞态（L1）实现要点**（来源 CVE-2026-126714 双复现对比，详见
`E:\AI-应急响应\vuln-kb\pitfalls\126714-repro-compare.md`）：

1. **先造出能留下旧数据的条件**：写入量必须 > 旧数据（本例新写 81.9MB vs 旧文件 64MB），
   否则实现里的 `ftruncate` 会把尾部清干净，怎么掐都没用。
2. **掐点看内核计数不看时间**：轮询 `/proc/<pid>/io` 的 `write_bytes` 越阈值即 `SIGKILL`
   （等价 OOM/worker 崩溃），禁止用 `sleep` 猜时机。
3. **中断后三校验**：`size < 旧 EOF`、落点**页对齐**（如 2,072,576 = 506×4096）、旧尾部构造记录仍在。
4. **失败重试**：每次重试重建旧数据、清脏状态；记录 attempt 次数与命中参数。
5. **落盘命名对齐应用**：`ci_session<id>` / `sess_<id>`，否则 `session_start()` 读不到。
6. **基线差量做证据**：无污染请求（200/无 marker）vs 污染请求（500/有 marker）。
7. **中断方式必须声明**：SIGKILL / OOM / 容器 kill 都算真实，但报告须写实际用的是哪种。

**L2 正当用法**：直接生成混合内容产物 → 落盘到应用读取位置 → 走**真实 HTTP 消费点**触发。
权限坑：`docker exec` 默认 root 写会话文件，`www-data` 读不了 → 必须 `docker exec -u www-data`。

---

## S3 PoC 适配执行（核心）

循环：执行 → 收集报错/现象 → 查 `E:\AI-应急响应\vuln-kb\playbooks\adaptation-runbook.md` 匹配签名 → 应用对策 → 重试（≤10 轮）。
硬性要求：
- 有 shell 时优先服务端观测（`/proc/<pid>/fd`、日志 tail、临时目录监视）；
- 输出为空/被拦时启动 **payload 阶梯**：无害标记 → 时间延迟 → 回显，逐级定位拦截层；
  沙箱黑名单用候选执行原语逐个真值测试（`.execute()` → `Runtime.exec` →
  `ProcessBuilder.start().getText()` → 反射）；
- 每次适配写入 `03-poc/adaptations.md`（现象/根因/改动）——下轮与同类漏洞的资产。

**复现脚本语言策略**：第一优先级 Python3（依赖最少：requests/http.client/paramiko 内置即可）；
例外按环境与根因：需内存/协议二进制 → Go/C；Windows 注册表/WMI 强相关 → PowerShell；
需与目标同栈（Java 反序列化、PHP 特性利用）→ 与目标同语言或成熟工具（ysoserial 等）。
无论何种语言：单文件、参数化 host/port、无交互依赖、打印固定 RESULT 标记。

验收：响应中取得预定命令输出标记（默认 `id`，标记串 `RCE-OUTPUT[...]`）。

---

## S4 验证取证

### 硬性要求一：pcap 一律明文

按序处理，**不允许直接交付加密 pcap**：
1. 环境已按 S2 配置为明文 HTTP → 直接抓（首选）；
2. 目标强制 TLS 且漏洞与 TLS 无关 → 在靶机本地起明文卸载（nginx/socat 443→80 或直接用应用 http 端口），攻击打明文端点；
3. 前两条不可行（TLS 是漏洞条件本身）→ SSLKEYLOGFILE 客户端密钥日志兜底
   （Python `ssl_ctx.keylog_filename`），pcap+keys 成对归档，报告标注降级原因。

归档前**必须验证明文性**：`tcpdump -A -r attack.pcap | grep -m1 -E 'HTTP/|POST|GET'` 能读到
请求行/响应码才算合格，否则返回上一步。

### 硬性要求二：三向交叉校验

响应标记 ↔ 命令输出 ↔ 服务端日志，全部对上才写 VULNERABLE。

### 固定清单

1. 开抓包前清场重抓（旧包作废）；
2. 原始响应全文落盘（含标记证据页）；
3. 执行端完整 stdout/stderr 日志；
4. 服务端日志切片 + 进程/端口状态快照；
5. 无头浏览器渲染证据页截图（Edge `--headless --screenshot`）。

---

## S5 归档报告

`05-report/` 产出：
- `report.md`（模板见 `templates/report-template.md`）：结论/环境/攻击链/适配记录/证据清单（sha256）；
  **首行必须写复现级别**（`复现级别：L1` 或 `L2（中断/竞态为模拟）`，见 S2++）；
- `repro.py`（或按 S3 语言策略定后缀）：自包含复测脚本；
- `meta.json`：CVE、CVSS、CWE、攻击向量、证据清单、**DPI 候选特征**（供虚拟补丁引用）；
- `复测指令.md`：环境起法 + 复测脚本执行 + 预期输出，可整段粘贴。

**归档包标准**（吸收自同事 PHP-3CVE-Report，详见 `E:\AI-应急响应\vuln-kb\pitfalls\repro-pack-standard.md`）：
- 双格式报告：`report.html`（给人看，截图/pcap 相对路径）+ `docs/repro-*.md`（给检索用）；
- `SHA256SUMS.txt` 全文件校验清单；
- 截图优先**实机实拍**：Linux 用 `E:\AI-应急响应\launcher\scripts\linux_term_shot.py`（目标机 `Xvfb+xterm+ImageMagick`，`xterm -e` 真跑，`import -window` 抓窗口，自动校验非空白），
  不要用 Windows WinRM + `CopyFromScreen` 截 Linux 控制台（Session 0 必白屏）；Windows 仅产品有原生安装形态时才截交互会话控制台。
- **复现边界三行式**必写：官方向量在本环境的实测约束、实际中断/触发方式、补丁是否逐行核对过（没核对就写没核对）。

## 约束

- 每阶段产物落盘才进入下一阶段；失败保留现场不清理。
- 靶机改动最小化；结束输出清理命令但不自动执行。
- 报告与元数据不含真实密钥/内网口令；`ASIAINFO_TI_API_KEY` 只读环境变量。
- 交付前逐项核对：明文 pcap ✓ 复测脚本可跑 ✓ 报告无敏感信息 ✓。

## 复现规范（2026-11-12 用户确立，强制执行）

1. **目录命名与归宿**（2026-12-01 修订）：工作目录用 `复现日期-漏洞编号-漏洞名称`；**工作台任务直接落任务目录 artifacts\；手工/独立复现的成品目录完工后归档到 `E:\AI-应急响应\漏洞复现知识库\materials\<日期-编号-名称>`**，skill 目录内不留工作文件夹（历史 6 个已归档）；知识形态沉淀 CASES + kb_write。
2. **环境主机优先级**：Linux 靶机依次 `10.22.16.81` → `192.168.70.132` → `192.168.70.133`；Windows 靶机依次 `10.22.16.83` → `192.168.70.145` → 本地宿主机。**用本地宿主机（含其 VM）必须先经用户确认**，不得影响宿主机安全性与可用性。
3. **文档具体化**：写清靶机/攻击机分别是谁（IP）、攻击操作顺序、每一步在靶机侧还是攻击机侧执行。
4. **踩坑归类**：每次复现结束把坑按 `E:\AI-应急响应\vuln-kb\pitfalls\repro.md` 的类别（A 环境/B 网络/C 依赖/D 认证/E 工具/F 资源/G 宿主占用）归档，先查库再动手。
5. **环境保持**：复现完成后环境**不关闭**，并单独产出《人工复核手册》（连哪台机、打什么 payload、RCE 关键触发指令、判定标准），交用户人工复核。
6. **环境释放**：用户复核通过后，执行清理（down 环境、删临时文件/镜像、还原主机状态），把资源留给下次复现。
7. **POC 实况窗口（2026-11-18 用户确立，强制执行）**：复现/扫描验证时不能只留后台日志，
   必须**弹出可见窗口**给用户现场确认：
   - PoC 实况：`Start-Process cmd -ArgumentList '/k','title <编号> PoC LIVE && chcp 65001 >nul && python -X utf8 <repro.py> ...'`；
   - 浏览器证据页：`Start-Process msedge --new-window <漏洞端点URL> <修复版对照URL>`（200/403 并排放）；
   - 扫描验证：Linux 靶机弹 cmd 窗跑 `ssh root@<靶机> sdpython .../vuls.py` 实况，截图用 `linux_term_shot.py`；Windows 仅产品原生支持时执行，Linux-only 产品写 N/A，不强制 Windows 截图；
   - 原则：每个参与验证的平台/靶机都要有对应实况窗口，缺一个平台补一个。
   - **弹窗坑（实测）**：① 弹窗命令串里**禁止加 `&& echo ===...===` 之类的包装输出**——窗口里
     只允许出现脚本自身输出，保持与产品口径一致；② `Start-Process xxx.bat` 方式会悬挂，
     一律用 `Start-Process cmd -ArgumentList '/k','<命令>'`；③ 验证窗口是否弹成功用
     `Get-CimInstance Win32_Process -Filter "Name='cmd.exe'"` 看 CommandLine——
     **MainWindowTitle 对 console 窗口不可靠**（`title` 命令设置的标题读不到）。
8. **知识库沉淀**：每个漏洞单独产出一篇《知识库-<编号>.md》（漏洞卡片/拓扑/根因/利用序列/证据/踩坑/检测/复用资产），面向 AI 学习，避免碎片化文件堆砌。
9. **AVE 编号申请**：在 AIS-TIP 申请 AVE 漏洞编号（及关联规则录入）**之前必须经用户确认**。申请前先把以下字段整理好输出给用户，确认无误后方可提交：
   - **漏洞名称**（中文全称，含编号，例：`DataEase 社区版插件加载未授权远程代码执行漏洞`）
   - **漏洞中文描述**（影响组件与版本、根因、利用条件与后果、修复建议）
   - **漏洞英文描述**（同上逐条对应的英文版）
   - **规则更新时间**（与**发版时间保持一致**：一般为每周四发版日，紧急发版除外；禁止未来日期）
   - **版本号**（与规则更新时间一致，格式 `YYYY-MM-DD`）

## 终端取证标准（2026-12-02 用户定，以 AVE-2026-120741 为基准）

### 终端截图铁律（2026-12-03 用户要求，强制）

**截图里必须同时可见「提示符 + 完整命令行 + 该命令的输出」**：

```
root@vuln-scan-env:~# sdpython /root/cve124827/vuls.py
[输出…]
```

- **唯一指定脚本**：`E:\AI-应急响应\launcher\scripts\linux_term_shot.py`（默认打印 `user@host:cwd# 命令` 再执行）。**禁止**用裸 `xterm -e bash script.sh` 直接跑脚本截图，禁止 `--no-cmd-line`。
- 截完自检：图上第一行必须是 `user@host:cwd# <命令>`；只有输出没有命令行的**判不合格，必须重截**。
- 自测/扫描类（`vuls.py`、`selftest_*.py`）同样适用：要能看出在**哪台机器、哪个目录、跑的哪条命令**。

复现成功的终端截图一律照此执行，**缺任何一项都不算取证完成**：

1. **必须可见提示符与完整命令行**：画面首行是 `user@host:cwd# <命令>`，再往下才是输出。只有输出、没有提示符/命令行的截图无效（无法追溯目录/命令/脚本）。
2. **画面要素**：逐条 `[+]` 步骤（请求 → 状态码 → 关键响应字段 → 判定）+ 明确结论（如 `RESULT: RCE_CONFIRMED` / `PATCHED_REJECTED`）+ 结尾 `[verify done]`。
3. **服务端侧另拍一张**：靶机日志/容器状态的**真实终端**（不是复制文本），例如 `docker logs <容器>` 或服务端日志 tail。
4. **命名与展示**：`shots/term-poc-<版本>.png`、`shots/term-<组件>-log.png`；结果登记进 `result.json` 的 artifacts（type=png），展示名固定 **终端PoC取证** / **服务端日志取证**（canon 规则已内置）。
5. **采集工具**：`python E:\AI-应急响应\launcher\scripts\linux_term_shot.py --host <靶机> --workdir <脚本目录> --cmd "<命令>" --out <png> --title "<CVE> POC" --wait 30`（Xvfb + xterm 130x42、Monospace 11、黑底绿字、1174x802、非空白校验；默认会先回显提示符+命令）。
6. **输出行数控制**：窗口约 42 行，输出过长会把提示符顶出可视区——取证脚本要 `tail`/精简（参考 CVE-2026-129514 的 `poc_short.sh`）。
7. **OCR 自检**：截图后 OCR 必须能识别判定字串（`HTTP 200`、`VULNERABLE`、`RCE-OUTPUT` 等），否则视为无效截图。
8. **复现文档**证据表逐图说明「这张图证明了哪一行输出」。

## 环境验证类证据可用实况记录（2026-12-02）

- 环境验证/部署确认这类纯文本场景，可不截图：用 `python E:\AI-应急响应\launcher\scripts\term_transcript.py --host 10.22.16.81 --workdir /root --title "<编号> 扫描脚本验证" --out <目录>/终端实况记录.md --script <vuls.py 绝对路径> --interp sdpython`（Windows 加 `--win --host 10.22.16.83 --script <脚本> --interp python`），产出**验证脚本的输入输出实况**：`root@vuln-scan-env:~# sdpython /root/cveXXXX-scan/vuls.py` + 脚本输出行。
- 本 skill 的**复现取证仍必须真实终端截图**（终端PoC取证 / 服务端日志取证），实况记录不能替代复现截图。
