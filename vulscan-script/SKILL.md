# vulscan-script — CVE 漏洞扫描脚本全流程开发

输入一个 CVE 编号，产出通过**产品支持平台**验证的漏洞扫描脚本 + 手工复测指令。Linux 必有；Windows 仅当产品有原生 Windows 安装形态时才产出。
核心价值：各阶段检查表与坑清单（references/），照表执行跳过 90% 现场推理。

## 触发

用户给出 CVE/AVE/CNVD/CNNVD 编号并要求「写漏洞扫描脚本 / vulscan / vuls.py / 版本比对脚本 /
Linux 扫描脚本；Windows 仅在产品原生支持时」时触发。

## 总流水线（每阶段有验收门槛，不达标不进下一阶段）

```
P1 版本矩阵分析 → P2 真实环境部署（主机优先级）→ P3 脚本编写 → P4 真环境脚本验证
→ P4.5 人工复核（环境保留 + 复现复核文档，对话框发起）→ P5 复测指令/归档（用户确认复核通过后）
→ P6 环境释放清理 + 环境知识库沉淀
```

**关键节点必须弹出对话框确认**（ask_user_question）：
1. P2 部署前：目标主机与部署方案确认；**涉及本地宿主机时必须显式确认**（安全性/可用性优先）；
2. P4.5：验证通过后发起人工复核请求，附复现复核文档；
3. P6：用户确认复核无误后，再确认一次才释放清理环境。

产物目录约定（2026-12-01 修订）：工作台任务落任务目录 artifacts\；手工产物的 `<日期>-<漏洞编号>-<涉及厂商>/` 目录完工后归档 `E:\AI-应急响应\漏洞复现知识库\materials\`，skill 目录内不留工作文件夹（历史 4 个已归档），
**三个固定子目录**：

```
<日期>-<编号>-<厂商>/
├── 01-复现材料/        # 被测脚本（linux/vuls.py；Windows 仅产品原生支持时加 windows/vuls.py）+ 部署物料
├── 02-复现文档/        # 复现复核文档-linux.md（Windows 仅原生支持时加）+ 验证记录.md
└── 03-知识库/          # 环境知识库（部署过程、踩坑、时间卡点、优化方向）
```

**02-复现文档规范**（复核文档必须写清）：部署的主机与系统、所需材料路径（指回 01）、
被测脚本路径（指回 01）、部署过程逐条命令；每条验证命令给出**正常输出**——
输出过长可省略中间，但必须保留能看出操作正常执行的关键行（如检出告警原文/healthy/200）。

**03-知识库规范**：部署过程、遇到的问题与踩坑点、影响部署的时间卡点、下次提速方向——
目标是环境部署越来越快、脚本测试越来越准。

**`emergency-vuls-rules/` 是用户持续维护的只读参考知识库**（往期脚本样板），
新生成的脚本**不写入该目录**，归档在日期目录的 01-复现材料 下；该库仅用于 P1 查先例。

**验证文档必须具体**：写明部署在哪台主机、怎么部署的（逐条命令）、验证脚本的操作指令——
做到第三方照文档可原样复跑。

**踩坑归类**：每次复现/验证结束后，把新坑按「现象/根因/对策/首次出现」归类追加到
E:\AI-应急响应\vuln-kb\pitfalls\ 下对应域文件（env-linux.md / env-windows.md / script.md），下次同类问题先查坑清单再动手。

---

## P0 平台判定（先做，决定要不要写 Windows 脚本）

- 查官方文档/安装包：**产品是否官方支持 Windows 原生安装**。
- 仅 Linux 的产品（Mitel MiCollab、Xen Orchestra 等，官方只有 Debian/源码/Docker）：**只交 linux/vuls.py，禁止造 windows/vuls.py**，不要求 Windows 截图；自测记录写明“Windows N/A：产品仅 Linux”。
- 有 Windows 原生形态的产品：才做 windows/vuls.py，并分别验证。
- 平台判定写进 `env.yml` 与自测记录首段，评审先看这一条。

## P1 版本矩阵分析（决定脚本 80% 结构）

### 第 0 步（最先做）：查往期资产

先查 `references/legacy-script-index.md`（往期 2928 个脚本 + 知识库 7816 条的联合索引，
由 `scripts/build_legacy_index.py` 自动生成）：

- **知识库已有条目**（条目数>0）→ 版本矩阵有先例，直接看影响版本/fixVersion 样例；
- **已有脚本**（CVE数>0）→ 提取逻辑有先例：打开样例脚本，复制 `detect_*` /
  `version_from_*_root` / `is_*_root`，只改版本条件；
- 两库都有 → 最省事：版本矩阵+提取逻辑全套复用。
- 索引过期时重跑：`python scripts/build_legacy_index.py`。

### 情报获取（按优先级降级）

| 优先级 | 来源 | 调用方式 |
|---|---|---|
| 1 | 亚信漏洞库 MCP | 工具 `query_vulnerability_by_id`，参数 `id`。取 epss/cvss/KEV/poc_exist/affected 版本 |
| 2 | 亚信威胁情报助手（API） | `GET https://api.tip.asiainfo-sec.com/ti_platform/api/v1/vuln/query?id={编号}`，Header `X-API-KEY: $env:ASIAINFO_TI_API_KEY`（**Key 只读环境变量，禁止落盘**） |
| 3 | cvelistv5 / NVD / GHSA | `https://cveawg.mitre.org/api/cve/{id}`（**affected 数组是受影响区间的权威来源**） |
| 4 | FIRST EPSS / KEVin | EPSS 补充活跃度；KEV 补充在野利用（限速 2 req/s） |
| 5 | 联网搜索 | 兜底：版本检查方法官方文档、下载渠道 |

### 五问（全部写进 E:\AI-应急响应\vuln-kb\profiles\software-profiles.md 对应条目；已有档案直接复用）

1. **分发形态**：源码包？安装器？包管理器？容器镜像？→ 决定渠道存在性
   （OFBiz 只有源码包+自建镜像 → rpm/dpkg/pip/注册表全 N/A）。
2. **版本锚点**：版本号在哪个文件哪一行？可靠顺序：官方文档 → 解开官方包看 → 装好环境实地 `cat`。
   **锚点必须验证真实内容格式（空格/后缀），禁止凭猜写正则**（OFBiz `VERSION` 实测 ` 24.09.07` 带前导空格）。
3. **进程标记**：运行时命令行恒定字符串（OFBiz：`org.apache.ofbiz`，启动类恒定出现）。
   验证方法：环境跑起来后 `ps aux | grep` / `wmic process get commandline` 实地确认。
4. **受影响区间**：以 cvelistv5 affected 为准，写成 `VULN_CONDITION` 语法
   （`<24.09.08`；多段 `;` 分隔、段内 `,` 连接）；确认版本形态（段数、-pN/-SNAPSHOT/beta 后缀）。
5. **渠道清单**：Linux/Windows 各自 适用/N/A 及原因（CLI、包管理器、注册表、宿主文件、
   /proc 或进程命令行、JAR、容器、WSL）。**N/A 也要写进脚本头注释**——评审会问。

产出：profile 条目 + 环境需求清单（系统、JDK/运行时、端口、下载源）。

---

## P2 环境部署（真实环境，禁止只用假环境充数）

- **验证必须在真实环境进行**（真实安装的受影响版本软件）；假环境/台架只用于逻辑预验证，
  不能替代真环境 T1。修复版 T2 同样尽量真实（真实升级/重装修复版后跑脚本应无输出）。
- **部署优先级 = 最快部署方式优先**（2026-11-13 起，取代固定主机优先级）：
  现成靶机/快照 > 迁移执行器的最快可达主机。**真执行器已实测可迁移**：
  - Linux `tools/sdpy.tar.gz`（49MB，sdpython 3.6.13 + loader libs + sd_vulcheck_util 插件），
    解压到目标机 `/` 后：`sudo env SD_PLUGIN_DIR=/opt/cloudone_agent/sdcc/plugin/command/CommTask/sdcommon /opt/cloudone_agent/sdcc/bin/sdpython vuls.py`；
  - Windows `tools/sdpy_win.zip`（15.9MB，python.exe 3.3.5 + Lib/DLLs + 插件），
    解压后：`set SD_PLUGIN_DIR=<dir>\plugin\sdcommon` 再跑 `<dir>\python.exe vuls.py`。
  - 基准主机仍可用：Linux 10.22.16.81 → 192.168.70.132 → 192.168.70.133；
    Windows 10.22.16.83 → 192.168.70.145 → 本地宿主机（**必须用户显式确认**）；
    但**不要为等某台主机而拖慢部署**——能最快起真实环境的方案就是正确方案。
- 快速选择：现成靶机/镜像 → 直接用；需新建 → Linux 优先（快）。
- 部署 runbook 见 `E:\AI-应急响应\vuln-kb\pitfalls\env-linux.md / env-windows.md`（Linux 6 条 + Windows 7 条全量记录）。
- 健康检查双条件：端口 LISTEN + 关键端点预期码（401/302/200）。
- Windows 远程通道：`E:\AI-应急响应\vuln-kb\playbooks\verification-playbook.md` 决策树（WinRM 不行走 135 WMI/DCOM，
  10.22.16.83 用现成 `scripts/remote-wmi.ps1` 四件套；其他主机复制改 IP/凭证）。
- 记录 env.yml：主机、系统、安装路径、端口、启动命令、凭证（标敏感）。

## P4.5 人工复核（环境保留）

- P4 通过后**环境不关闭**，产出《复现复核文档.md》：连哪台主机（IP/凭证位置）、
  主机上怎么验证（逐条指令）、预期输出原文。
- 对话框告知用户复核入口；**用户确认复核无误后才进入 P5 归档与 P6 释放**。

## P6 环境释放 + 知识库沉淀

- 用户确认后：停止服务/进程 → 删除安装目录与测试账号 → 清理注册表/计划任务/临时文件 →
  回收脚本与日志，释放磁盘留给之后的部署；清理动作逐条记入验证记录。
- 每个部署过的环境产出《环境知识库.md》（供 AI 后续复用）：主机/系统规格、获取与安装方式、
  安装路径、版本锚点实测格式、启动/停止命令、端口、凭证（标敏感）、本次踩坑与对策链接。

---

## P3 脚本编写

**铁律一：格式模板一行不改，只换提取逻辑。** 改/不改清单：

| 段 | 改不改 | 说明 |
|---|---|---|
| 头注释 / APP_NAME / CVE_VUL / VULN_CONDITION | 改 | 条件语法沿用 `<` `>=a,<b` `;` |
| FIND_DIRS / CONTAINER_*_DIRS | 改 | 按软件实际安装位置 |
| print_vul fallback / exec_cmd / extract_image_version | **不改** | |
| re_version | 按锚点格式调 | 必须匹配 P1-2 验证过的真实格式 |
| normalize_*_version | 改名+调 | 输出必须与 VULN_CONDITION 目标可比对 |
| is_*_root / version_from_*_root | 重写 | 根特征（锚文件+标志目录） |
| detect_* | 重写 | rank：宿主文件 10-19、/proc 20-39、JAR 30、容器 40-59、crictl 60 |
| semver 比较全家桶 / main | **不改**/仅改名 | |

**铁律二（2026-11-26 修订）：按命中实例上报 + 零注释。**

1. **按命中实例上报（2026-11-26 用户定，推翻旧「全机只报一条」）**：每个命中实例各调一次 `print_vul`，
   扫出几个就报几次，不聚合、不拼版本串；同一 `(app_path, version)` 去重。
   `app_path` 必须是规范的真实路径：普通组件给安装路径，**JAR 类给 jar 包完整路径（含准确全名）**，
   剥掉 `docker image:` 等渠道前缀。
2. **正文零注释**：代码正文不保留任何 `#` 注释与 docstring（shebang 两行除外）。
3. **头部固定 6 行**，只改这几处：
   ```
   #!/usr/bin/env python3
   # -*- coding: utf-8 -*-
   # name：<编号> <软件名小写> vulnerability scan script     ← 只改编号和软件名
   # developer：wang.rong                                    ← 固定
   # date：<本周发版日期>（周四，YYYY.MM.DD）                 ← 只改日期
   # requirement from：<需求类别>                             ← 按类别取值
   ```
   `requirement from` 类别取值（对照知识库往期，禁止自造）：
   - 应急漏洞（在野利用/厂商确认 actively exploited/应急通告）→ `emergency vuln scan`
   - KEV 已知被利用 → `KEV vuln`（或 `KEV vuls script collection`）
   - AI 组件漏洞 → `AI Components`
   - 高 CVSS（满分/高分专项）→ `high CVSS score vuln`
   - 常规漏洞感知组需求 → `vuln sense group`
   - 护网专项 → `HW vuls script collection`
   同一脚本两个平台（linux/windows）头完全一致，**不写平台后缀**。

渠道实现要点（全是踩过的坑，细节见 E:\AI-应急响应\vuln-kb\pitfalls\script.md）：
- /proc：cmdline 按 \x00 分隔；cwd 用 readlink；容器进程拼 proc_root 双候选。
- JAR：maps+fd 都扫，文件名带版本号才提取。**JAR 类漏洞的影响应用必须是定位到的 jar 包准确全名**（含版本号，如 `log4j-core-2.14.1.jar`），不能写产品名/目录名；`app_path` 给 jar 完整路径，`version` 取 jar 文件名或 MANIFEST 的准确版本。非 JAR 组件（Erlang/Node/Python/二进制）不写 jar 名，按组件路径+版本上报。
- 容器：先镜像 tag，无 tag 才 exec 进容器找锚文件；stderr 一律重定向。
- Windows 进程：wmic 优先，缺失降级 Get-CimInstance；路径 token 向上回溯 ≤4 级。
- WSL：`\\wsl$` 与 `\\wsl.localhost` 双前缀；wsl find 反推 + wsl docker。

---

## P4 脚本验证（T 矩阵，真环境执行）

| 用例 | 构造 | 预期 |
|---|---|---|
| T1 真环境·受影响版本（24.09.07） | 真实安装受影响版 | 检出且 app_path/version 正确 |
| T2 修复版（24.09.08） | 真实升级/重装修复版 | 无输出 |
| T3 区间下限（18.12.14） | 锚文件=下限版 | 检出 |
| T4 清理后 | 删除环境 | 无输出 |

执行器速查与远程通道：`E:\AI-应急响应\vuln-kb\playbooks\verification-playbook.md`。
**环境保留（2026-12-01 用户定）**：81/83 上搭好的受影响版本/修复版本环境**默认保留**，
用户要随时复测脚本；收尾不删容器、不卸载、不删源码树与 fixture。清理只在用户明确要求时做。

**T1/T2 必须真环境**；T3/T4 与多渠道覆盖可用台架补充（真环境装两个版本成本高时，
T2 可用假环境修复版替代并在验证记录注明）。

**一键复核（2026-12-01 用户定，硬要求）**：自测记录**开头第一段**必须是「一键复核」代码块，
Linux / Windows 各一行最简命令，可直接粘贴执行（实测路径按交付环境改）：

```bash
# Linux（sdpython 在 PATH，不需要 export SD_PLUGIN_DIR）
sdpython /root/<cve>-scan/vuls.py
```

```powershell
# Windows（系统 python 在 PATH；需要插件环境时换成 agent python 全路径）
python C:\vuln-scan\<cve>-vuls.py
```

- 不要写成 `export SD_PLUGIN_DIR=...; /full/path/sdpython ...` 这种长形式——用户明确要求最简可用形式。
- 双平台都交付时必须两行都给；单平台交付只给对应平台一行，并在记录里写明另一平台不交付的原因。
- 复核前先确认靶机当前版本：**修复版无输出是正确结果**；记录里要写清「该命令在 vuln 版应输出、fixed 版应无输出」，避免把无输出误判为脚本故障。
- 该段的下一节才写「被测环境/用例矩阵」。

**截图与自测记录（2026-11-30 定）**：
- Linux 一键命令写成 `sdpython /root/vulscan-<cve>/vuls.py`（不要包 ssh/env 前缀，路径按实际部署改），输出原样贴四行/命中行。
- 截图统一用 `E:\AI-应急响应\launcher\scripts\linux_term_shot.py`（Xvfb+xterm+import，自动非空白校验）；不要用 Windows WinRM + CopyFromScreen 截 Linux 控制台（Session 0 白屏）。
- 自测记录按实际平台写：Linux-only 只写 Linux；Windows 有原生形态才写 Windows，并附交互会话真实控制台截图。

---

## P5 复测指令产出

可整段粘贴的指令：假环境构造（锚点三要素缺一不可）→ T1-T4 → 预期输出原文 → 清理命令。
模板：`E:\AI-应急响应\vuln-kb\playbooks\verification-playbook.md` 末节。

## 自进化

- 新软件 → 补 profile；新坑 → 追加对应 pitfalls；验证通过脚本 → 登记产物清单。

## 扫描链路单步化与证据形式（2026-12-02 复盘）

- 应急链路里扫描只有一步：**`scan_build`「编写扫描脚本及环境验证」**，产物 = 版本提取逻辑 + 各平台 vuls.py（Linux 必有，Windows 仅有原生形态时）+ 自测记录 + 自测截图或**终端实况记录**。
- 环境不复用重建：Linux/Windows 环境由前置「环境部署及复现（共享）」步备好，本步**禁止重装/重起容器/重建靶场**，只补 Windows 侧缺失项。
- 证据二选一：`term_transcript.py --host 10.22.16.81 --workdir /root --script <vuls.py> --interp sdpython`（提示符+命令+脚本输出，满足「实测记录」要求）；要图再加 `linux_term_shot.py`。
- 自测判据不变：受影响版本命中（有输出）+ 修复版本不命中（无输出）；缺任一 = failed。
