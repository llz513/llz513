# 漏洞扫描脚本 · 实战知识库（仓库对照沉淀）

> 2026-12-01 建仓。背景：`emergency-vuls-rules` 已替换为**完整漏洞扫描仓库**（只读资产，不改仓库）。
> 本文回答四件事：仓库怎么用、写脚本注意什么、参考哪些样板、工作台产出的脚本入库前被改了什么/为什么。

## 一、仓库结构（emergency-vuls-rules/）

```
code\python\<编号>\linux\vuls.py + windows\vuls.py   ← 脚本主体，1672 个编号目录
code\python\REMOTE-CMD-TODO-CVE.csv                  ← 待办清单
code\python\删除丢弃的脚本\                            ← 废弃脚本归档（参考反面）
docs\规则编写发布说明.md                               ← 官方纳入标准（CVSS≥8 门槛、CWE 清单）
emergency_vul_data.xls                              ← 应急漏洞知识库（版本矩阵单一事实源）
tool-scripts\                                        ← 打包/国际化/版本工具（vuln-tool-verify.py 等）
version\emergencyVersion.dat                        ← 版本记录
dist\ / release\                                    ← 构建产物与发版包
```

**仓库是只读资产**：工作台的脚本产物不直接写仓库；入库（发版）走漏洞扫描发版流水线。

## 二、工作台产出脚本入库前修改对照（根因分析）

对 10 个已入库 CVE 逐一做工作台产物 vs 仓库正式版 diff，**全部都被修改过，无一原样入库**：

| CVE | 平台 | 规模变化 | 修改性质 |
|---|---|---|---|
| 133968 MONAI | linux/win | 20.1KB→18.2KB | 骨架收敛：加 signal/_kill_proc_tree、FAST_SITE_GLOBS、skip-mounts |
| 132165 Drupal | linux/win | 13.7KB→15.1KB | 主体 PEP8 格式化 + 骨架补齐 |
| 129448 Roller | linux/win | 21.7KB→15.7KB | **删掉自造的行为探测函数群**（probe_xmlrpc 等 10 个），回收敛骨架 |
| 111057 Mercury | linux/win | 11.5KB→20.3KB | **骨架大扩容**：_distinfo_version/inspect_site_dir/probe_fast_globs 全套 |
| 83542 OFBiz | linux/win | 16.0KB→11.9KB | 头部规范化（developer: AI生成→wang.rong）+ 收敛 |
| 126714 PHP | linux | 3.8KB→17.3KB | **功能缺陷修复**：工作台版 0 次 print_vul（只探不报），仓库版补齐 Ubuntu 包比对 + print_vul×2 |
| 131914 / 123007 / 123633 / 129242 | — | — | 工作台无独立产物（走 vul-verify 线） |

**未入库**：133323 / 133303 / 114713 / 136716（时间近，待发版）。
**已骨架优化待复验**：116779（linux+windows）、133469（linux）——2026-12-01 按 §三 骨架移植，
产物在各自任务 `artifacts\*-scan_script\optimized\`，检测语义逐项核对无丢失，**入库前需 T1/T2 复验**
（超时与预算参数变了，行为等价性要真环境再证一次）。

### 四类根因

1. **骨架没从仓库样板克隆**：worker 按 `legacy-script-index.md`（2026-11-11 生成）找先例，
   索引旧、路径还是 `python\` 无前缀（现为 `code\python\`），且没有指向最新的硬化骨架
   （signal 处理/扫描预算/skip-mounts/glob 探测都是后加的）。
2. **元数据不规范**：`developer：AI生成, 待人工审核`、日期用 `-` 而非 `.`、name 中英混杂。
3. **功能缺陷**：126714 探测后没有 print_vul 上报（最严重的一类，验证环节没拦住）。
4. **过度发挥**：129448 自造 HTTP 行为探测函数群，超出「版本比对脚本」职责，被砍。

## 三、写脚本必须对齐的仓库样板（最新硬化骨架）

**首选参考**：`code\python\CVE-2026-133968\linux\vuls.py`（最新入库、骨架最全）；
备选：`CVE-2026-111057`（Python 包类）、`CVE-2026-129242`（GeoServer）。

样板固定部件（**不改，只换锚点与版本条件**）：

```python
APP_NAME = "..."; SCRIPT_NAME = os.path.basename(__file__)
CVE_VUL = ["CVE-..."]; VULN_CONDITION = "<x.y.z"
CMD_TIMEOUT = 8
SCAN_BUDGET_SEC = 20.0; FS_WALK_BUDGET_SEC = 6.0   # 扫描总预算，防拖死主机
MAX_WALK_DIRS = 4000; MAX_WALK_DEPTH = 5
FAST_SITE_GLOBS = (...)   # glob 直达 site-packages，不遍历全盘
PRUNE_DIR_NAMES = frozenset((".git","node_modules","__pycache__",...))  # 剪枝
_load_skip_mounts / _is_skipped_mount      # 跳过 /proc /proc/1/root 等挂载点
_now / _kill_proc_tree / signal            # 超时强杀子进程树
```

验收硬指标：

- **JAR 类漏洞的影响应用必须是定位到的 jar 包准确全名**（含版本号，如 log4j-core-2.14.1.jar），app_path 给 jar 完整路径；非 JAR 组件（Erlang/Node/Python/二进制）按组件路径+版本上报，不写 jar 名

- **print_vul 必须 ≥1 次真实调用**（每个命中实例一次；全机聚合写法按当期 SKILL.md 口径）
- 超时三件套齐全（CMD_TIMEOUT ≤8s、SCAN_BUDGET、signal 强杀）
- 头部 6 行严格按 SKILL.md 铁律二（developer 固定 `wang.rong`、date 用 `.` 分隔）
- 正文零注释；PEP8；函数命名与样板一致（detect_*/version_from_*/inspect_site_dir）

## 四、历史教训（逐条对应改过的脚本）

1. **探测不报 = 白干**：任何 detect/probe 的结果必须汇入 print_vul；T 矩阵验证时专门查这一点（126714）。
2. **脚本职责边界**：只做「找实例 → 取版本 → 比对条件 → 上报」；行为探测/利用验证不归扫描脚本（129448 被砍的教训）。
3. **骨架从仓库最新样板克隆**，不从 legacy-script-index 的旧样例克隆；索引仅用于查「这个软件有没有先例锚点」。
4. **Python 包类锚点三件套**：dist-info METADATA 的 `^Version:` 行 → `_version.py` → importlib；探不到就下一轮渠道，不硬猜。
5. **超时是主机安全红线**：FIND/遍历必须有预算上限（FS_WALK_BUDGET_SEC），子进程必须可被强杀。

## 五、与 SKILL.md 的关系

SKILL.md 管流程（P0-P6 + 铁律）；本文管「入库前会被改成什么样」。
写脚本时两份都读：流程别越级，骨架别自造。
