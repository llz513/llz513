# AI 驱动漏洞应急响应系统

> 漏洞应急响应流水线：把情报采集、研判、复现、规则生产、平台验证、发版宣发等
> 十余道串行人工动作，固化为可编排、可审计、可断点续跑的流水线。
> AI 以 7 个角色承担执行，人只在 3 类闸门介入。

---

## 目录导航

### 核心代码与运行

| 目录 | 用途 | 规模 |
|---|---|---|
| `launcher\` | **系统主体**：Web 控制台 + 服务端 + 引擎（调度器/执行器/契约审计） | 182 文件 / 6.3 MB |
| `skills\` | 12 个专项 Skill 包（应急编排、研判、情报、规则生产、验证、发文） | 345 文件 / 11.7 MB |

### 业务执行

| 目录 | 用途 | 规模 |
|---|---|---|
| `任务\` | 历史任务产物（复现截图、pcap、规则 XML、验证报告） | 10,321 文件 / 620 MB |
| `rule_create\` | DPI 规则生产线（根因、对抗、校验、发版打包） | 5,752 文件 / 212 MB |
| `vulscan-script\` | 漏洞扫描脚本与双平台测试环境 | 4,629 文件 / 2.79 GB |
| `dpi-dsm-cve-deploy\` | DSM 平台部署与发包验证 | 2,801 文件 / 184 MB |
| `订阅号发版\` | 订阅号草稿生成流水线 | 8,491 文件 / 1.28 GB |
| `vul-verify\` | 复现验证工具 | 45 文件 / 0.2 MB |
| `应急漏洞文章编写skill\` | 对外通告写作规范 | 28 文件 / 0.3 MB |

### 知识资产

| 目录 | 用途 | 规模 |
|---|---|---|
| `漏洞复现知识库\` | 复现成功判据、踩坑记录、案例库 | 425 文件 / 118 MB |
| `知识留存\` | 阶段复盘与设计取舍记录 | 558 文件 / 12.5 MB |
| `知识库\` | 结构化知识索引 | 1 文件 / 1.6 MB |
| `knowledge\` | 知识条目 | 4 文件 / 0.7 MB |
| `vuln-kb\` | 漏洞情报库 | 13 文件 / 0.1 MB |
| `漏洞研判存档\` | 研判结论存档 | 9 文件 |

### 文档与材料

| 目录 | 用途 |
|---|---|
| `docs\申报材料\` | AI 标杆个体申报相关文档 |
| `docs\设计文档\` | 方案设计、复现说明 |
| `视频脚本\` | 汇报视频/PPT 全套材料（方案、演讲稿、口述稿、PPTX/PDF、脱敏上传方案） |

### 归档与临时

| 目录 | 用途 | 说明 |
|---|---|---|
| `archive\截图\` | 历史临时截图 | 可安全删除 |
| `archive\数据导出\` | 飞书表格导出产物（manifest/ndjson） | 可安全删除 |
| `tmp\` | 运行时临时文件 | 引擎在用，勿删 |
| `_deai\` | 去 AI 味工具产物 | 16 文件 |
| `_tools\` | 辅助小工具 | 26 文件 |

---

## ✅ 路径约定（2026-12-11 已相对化，可直接搬移）

整套代码过去硬编码了 175 处 `E:\AI-应急响应\...` 这类盘符绝对路径，换盘/换目录就整体失效。
现在**所有项目内路径都从文件自身位置推导**，目录整体搬到任何位置都能直接运行：

| 位置 | 解析方式 | 入口 |
|---|---|---|
| JS（launcher / engine / scripts） | `import.meta.url` → 项目根 | `launcher/engine/paths.mjs` 统一导出 `ROOT / P() / JOBS / TMP / SKILLS` |
| Python（launcher/scripts、skills、rule_create 等） | `Path(__file__).resolve().parents[N]` | 每个脚本顶部 `ROOT = ...` |
| 提示词（worker.mjs / agents.json / SKILL.md） | 源码写 `<ROOT>` 占位符，发模型前替换成真实路径 | `worker.mjs` 的 `injectRoot()` |

可选环境变量（一般不用设）：`EMERGENCY_ROOT`（项目根）、`LAUNCHER_JOBS`（任务根）、`LAUNCHER_PORT`、`LAUNCHER_NODE`、`OCR_LIBS`、`LARK_CLI`。

**仍然保留绝对路径的只有「外部依赖」**：Wireshark / Typora / VS Code / 本地 Python 运行时、以及远端 Windows 靶机上的 `C:\Program Files (x86)\AsiaInfo Security\...`。这些不是项目内路径，按机器实际安装位置探测，缺失时相关功能降级。

---

## 🔑 首次运行配置（密钥不入库）

仓库里**不含任何 API Key / Cookie / 内网凭据**（见 `.gitignore`）。克隆后按需补三份配置：

```powershell
# 1) 模型池（多模型；都可用环境变量 DEEPSEEK_API_KEY 单模型兜底）
Copy-Item launcher\models.example.json launcher\models.json
#   然后把 models.json 里每个 apiKey 换成自己的

# 2) 订阅号发版（火山方舟出图）
Copy-Item 订阅号发版\config.example.json 订阅号发版\config.json
#   填 ark.apiKey

# 3) DSM 平台
Copy-Item dpi-dsm-cve-deploy\reference\scripts\config.example.json dpi-dsm-cve-deploy\reference\scripts\config.json
#   填 dsm_base_url / dsm_username / dsm_password_encrypted

# 可选：TIP 情报 key（否则读环境变量 ASIAINFO_TI_API_KEY）
#   launcher\ti-key.txt  ← 一行 key
```

`.gitignore` 已忽略：`launcher/models.json`、`launcher/ti-key.txt`、所有 `config.json`、`*cookie*.json`、`*credential*`、`auth/`、`*.key/*.pem`、运行时 `state/`、任务产物与大数据集。

---

## 常用入口

```powershell
# 启动系统（相对路径，任意位置可跑）
cd .\launcher
node server.mjs          # 默认 http://127.0.0.1:18081

# 一键启动（检测端口→后台起服务→开浏览器）
powershell -ExecutionPolicy Bypass -File .\launcher\start-launcher.ps1

# 看护进程（静默，不弹窗）
wscript.exe ".\launcher\_watchdog.vbs"

# KEV / 满分日更
python .\skills\kev-fullscore-daily\scripts\collect.py --days 7
```

---

## 🎯 DPI 工坊（2026-12-11 新增，对接外部 DPI 工具）

左侧导航「🎯 DPI 工坊」把 `D:\test\DPI` 的能力接进本系统，不用来回切界面：

| 能力 | 说明 |
|---|---|
| 本地情报库状态 | 展示 NVD / exploitdb / metasploit / nuclei / GitHub PoC 的条数与最近同步时间 |
| 一键同步 | 调 `nvd_poc_sync` 的 `sync`（可选跳过 NVD），日志实时回显 |
| 生成 DPI 规则 | 按 CVE 调 DPI 的证据门控生成；**证据不足时只列 POC 链接、不生成规则**，界面显示证据等级与原因 |
| 只预取证据 | 调 `/api/poc/prefetch`（0 LLM），先看证据等级/适用性/POC 数，再决定要不要生成 |
| 结果列表 | 直接扫 `create/` 索引，支持按编号/标签/模型过滤、XML 与报告预览 |
| 标签 / 备注 | 点结果行打开抽屉：打标签（写 `create/.tags.json`）、写备注（写 `<编号>.note.md`），与 DPI 原界面互通 |
| POC 缓存 | 列出/删除单个/清空 DPI 的 POC 仓库缓存（git partial clone） |
| 模型 | 显示当前模型，切换 / 测试当前模型 |
| 送 DSM 验证 | 用 DPI 已生成的规则直接跑「静态校验 → 离线 pcap → DSM 导入+发包+截图」，**不重新生成、0 LLM**；DSM 不可达时自动降级为本地校验并标注 |
| 原界面 / 完整应急 | 需要 DPI 完整功能时跳原界面（可自动拉起）；「送完整应急（会重新生成规则）」会起完整应急流水线（约 20–40 分钟、几百万 token） |

**配置（环境变量，均可选）**：`DPI_HOME`（默认 `D:\test\DPI`）、`DPI_URL`（默认 `http://127.0.0.1:8000`）、`DPI_PYTHON`（默认 `DPI_HOME/.venv/Scripts/python.exe`）。
实现：`launcher/server.mjs` 的 `/api/dpi/*` 只做代理与聚合，DPI 逻辑不重写（升级只需替换 `DPI/Agent/`）。

### 本地情报库（离线研判用）

研判/生成前先查离线 SQLite 库（NVD 44 万 CVE、36 万 POC 制品、KEV 1815 条），命中就以本地为准，缺字段再联网：
- 位置：`data/intel/nvd_poc_sync/data/cve_poc.db`（约 5 GB；整个 `nvd_poc_sync/data` 已从 DPI 搬入，含 POC 正文 `trusted/`，总计约 7.5 GB，见 [data/intel/README.md](data/intel/README.md)）；
- 复制/更新：`python launcher/scripts/intel_db_copy.py [--force]`；
- 换机器：`set LOCAL_INTEL_DB=<cve_poc.db 路径>`，或重新复制；
- 查询工具：`python launcher/scripts/intel_query.py --cve CVE-2021-44228`，worker 工具 `local_intel_query`。

> 注意：该库约 7.5 GB，`.gitignore` 已排除，**不会随仓库上传**（GitHub 单文件上限 100 MB）。克隆后需执行一次复制脚本，或指向已有库；没有库时功能自动降级为联网取证。分发时把 `data/intel/` 一起压缩即可（`D:\test\DPI\nvd_poc_sync\data` 已是指向该目录的 junction，DPI 侧照常可用）。

---

## 相关仓库

脱敏版本的代码托管在：`wangrong3/AI-emergency-response-system`（Private）

脱敏规则见 `视频脚本\代码脱敏上传方案.md`，脚本见 `视频脚本\sanitize_export.py`。
