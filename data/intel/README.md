# 本地漏洞情报库（离线 SQLite + POC 正文）

这个目录是 **DPI 项目 `nvd_poc_sync/data` 的整体搬入**（2026-12-11 从 `D:\test\DPI\nvd_poc_sync\data` 移动到本目录，
并在 DPI 原位置建了 junction 指回来，所以 DPI 侧照常可用、磁盘上只有一份）。

```
data/intel/nvd_poc_sync/data/
├── cve_poc.db          # SQLite：NVD 44万 CVE / 36万 POC 制品 / KEV 1815（约 5 GB）
├── trusted/            # POC 正文（exploitdb / metasploit / nuclei / GitHub PoC，约 421 MB / 7.8 万文件）
├── quarantine/         # 隔离制品（约 1.8 GB）
└── nvd_feeds/          # NVD 增量同步缓存
```

总计约 **7.5 GB**，已 `.gitignore`，**不会随 git 上传**（GitHub 单文件上限 100 MB）。
要发给同事：直接压缩整个项目目录（或用下面命令只压库），对方解压后本项目即可离线研判。

```powershell
# 只打包情报库（约 2–3 GB 压缩包，看 POC 正文取舍）
Compress-Archive -Path data\intel -DestinationPath ..\AI-应急响应-intel.zip
```

## 优先级

`launcher/scripts/intel_query.py` 的查找顺序：

1. `LOCAL_INTEL_DB` 环境变量
2. 本目录 `nvd_poc_sync/data/cve_poc.db`（项目自带，默认）
3. `DPI_HOME/nvd_poc_sync/data/cve_poc.db`
4. 上级目录的 `DPI/nvd_poc_sync/data/cve_poc.db`

POC 正文路径（库里的 `local_path` 是相对 `nvd_poc_sync` 的）由 `intel_query.py` 的
`content_roots()` 多候选解析，本项目布局下天然命中 `nvd_poc_sync/data/trusted/...`。

## 从另一份 DPI 更新库

```bash
python launcher/scripts/intel_db_copy.py --src <另一份>/nvd_poc_sync/data/cve_poc.db --force
```

注意：该脚本只同步 `cve_poc.db`（一致性快照），不搬 `trusted/` 正文；正文要最新就整目录替换。

## 没有这个库时

`intel_query.py` 返回 `ok:false` + 原因，研判摘要会写「本地情报库不可用，按原流程联网取证」，
功能降级但不报错。

## 从零重建（有 DPI 项目时）

```bash
cd <DPI>/nvd_poc_sync
python nvd_poc_sync.py sync     # 全量/增量同步 NVD + 各 POC 源（耗时长、需网络）
python nvd_poc_sync.py status
```
