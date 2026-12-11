# 软件版本信息 Profile 库

每软件一段，五问答案 + 实测锚点格式。编写新脚本前先查本库；命中直接复用，未命中按 P1 流程实测后补录。

## Apache OFBiz（2026-11 实测录入，验证主机 192.168.70.132 / 10.22.16.81 / 10.22.16.83）

**往期资产**：知识库已有 9 条（7 版本比对类）；脚本库已有 4 个 OFBiz CVE 脚本
（CVE-2024-32113 / 38856 / 45195 / 45507，VERSION 锚点 + proc/jar 渠道），
见 references/legacy-script-index.md 的 OFBiz 行。

1. **分发形态**：官方源码 zip（archive.apache.org/dist/ofbiz/）。无安装器、无 rpm/dpkg/pip。
   官方 Dockerfile 在源码包内（runtime WORKDIR=/ofbiz），Docker Hub 无官方镜像，用户自建。
2. **版本锚点**：根目录 `VERSION` 文件，首行即版本号，实测原文 ` 24.09.07`（有前导空格，
   re_version 必须容忍）。可能带 `-SNAPSHOT` 后缀。
   根目录特征三要素：`VERSION` + `applications/` 或 `framework/` 目录（或 `gradlew`/`gradlew.bat`）。
   强锚文件：`framework/base/config/ofbiz-containers.xml`（反推三级到根）。
3. **进程标记**：`org.apache.ofbiz`（启动类 org.apache.ofbiz.base.start.Start 恒定在 java 命令行）。
   实测端口：http 8080、https 8443、ajp 8009。
4. **受影响区间**：`<24.09.08`（cvelistv5: affected 0, lessThan 24.09.08）。
   版本形态 `24.09.xx`（两段数字+补丁序号），normalize 为 major.minor.patch。
5. **渠道清单**：
   - Linux：包管理器 **N/A**（官方无包）；宿主文件 ✓（rank 10/11）；/proc cmdline+cwd ✓（20/25）；
     JAR maps/fd ✓ 兜底（30，源码构建 jar 无版本号，主要覆盖 maven 部署）；容器 ✓（40-50，
     exec 找 `/ofbiz /builder` 下 VERSION）；crictl ✓（60）。
   - Windows：注册表 **N/A**（无安装器）；CLI 仅容器类 ✓；宿主文件 ✓（定点根+驱动器浅扫）；
     进程命令行 ✓（wmic→PowerShell 降级）；WSL ✓（UNC+wsl find+wsl docker）。

## Magento / Adobe Commerce（模板来源，2026-11 录入）

1. 分发：composer 包（product-enterprise/community-edition）、Docker 镜像（bitnami 等）。
2. 锚点：`composer.lock` / `vendor/composer/installed.json`（name+version 对）、
   `bin/magento --version`（CLI）、composer.json 弱锚。
3. 进程标记：`bin/magento`、php 进程 cwd。
4. 区间：多段 `<2.4.6-p15; >=2.4.7-beta1,<2.4.7-p10; ...`，含 -pN 与 alpha/beta 后缀，
   normalize 需四段+阶段号。
5. 渠道：Linux 宿主文件+proc+容器；Windows web 根列表+容器+WSL。

## Adobe Premiere Pro（2026-11-12 录入，AVE-2026-110091 脚本，验证主机 DESKTOP-WHOAMI）

**往期资产**：无 Premiere 先例；桌面软件注册表渠道参考 Plex（CVE-2026-96652）。

1. **分发形态**：Creative Cloud 桌面安装（Windows/macOS）。无 Linux 版、无容器镜像、
   无 rpm/dpkg/pip；安装器不写传统 MSI 产品码，但写 Uninstall 键（子键名不固定：
   GUID/"PREM" 均可能，**必须按 DisplayName 匹配**，正则可排除 Premiere Rush/Elements
   ——二者 DisplayName 不含 "premiere pro" 子串）。
2. **版本锚点**：① `Adobe Premiere Pro.exe` 的 FileVersion（四段精确值，如
   25.6.6.x；ctypes 读 StringFileInfo→fixed info 兜底，注意 MUI 坑 pitfalls-script #11）；
   ② Uninstall DisplayVersion（可能只有两段如 "25.6"）。
   根特征 = 目录内含 `Adobe Premiere Pro.exe`；默认根 `*:\Program Files\Adobe\Adobe Premiere Pro <年份>`；
   自定义安装位靠注册表 InstallLocation / 进程渠道覆盖。
3. **进程标记**：进程名 `Adobe Premiere Pro.exe`（wmic `Name='...'` 取 ExecutablePath，
   降级 Get-CimInstance）。
4. **受影响区间**：`<=25.6.6;>=26.0,<=26.5.2`（APSB26-101；修复 26.5.3 / 27.0，
   25.x 线无补丁只能升 27.0）。版本形态 X.Y[.Z[.build]]，normalize 三段，
   第四段构建号不影响判定边界直接丢弃。
5. **渠道清单**：Windows 注册表 ✓(rank 10，HKLM/HKCU×64/32 四 hive 全枚举)；
   宿主文件 ✓(11)；进程 ✓(20)；CLI/容器/包管理器/WSL **N/A**（桌面应用无此形态）；
   Linux **N/A**（无此平台版本）；macOS 不在引擎范围。
   多版本并排安装（2025/2026 共存）按安装根分别告警，合并优先级 exe FileVersion > DisplayVersion。

## DataEase（2026-11-12 实测录入，验证主机 10.22.16.81 真环境；AVE-2026-110091 脚本）

**往期资产**：脚本库已有 CVE-2025-49001（`dectl version` 单渠道，linux）；本库新增 v3 双平台脚本。

1. **分发形态**：docker 镜像 `registry.cn-qingdao.aliyuncs.com/dataease/dataease:vX.Y.Z`；官方在线/离线安装器（Linux，
   带 `dectl`）；**Windows 无原生服务端版**，官方路径 = WSL2 + Docker（Win10/11）或 Docker Desktop，
   Server 2019 不支持 WSL2 → 天然无命中。无 rpm/dpkg/pip 分发。
2. **版本锚点**：① `dectl version`（安装器形态，rank 10）；② compose 文件 `image:` 行 tag（rank 11/15）；
   ③ docker 镜像 tag（rank 40-50）。v2 分支型号 2.x（同根因 CVE-2026-46684，修 2.10.23，本脚本不覆盖）。
3. **进程标记**：容器内 `java -jar /opt/apps/app.jar`（cmdline 含 app.jar/dataease，宿主 /proc 可见）；
   容器名习惯 `de-*`。
4. **受影响区间**：AVE-2026-110091 = v3 分支 `>=3.0.0,<=3.2.0`（修复 v3.2.1）。版本形态 X.Y.Z，normalize 三段。
5. **渠道清单**：Linux：dectl ✓(10)、宿主 compose ✓(11)、/proc ✓(20)、jar 名 ✓(30)、docker ✓(40-50)、
   crictl ✓(60)；Windows：docker.exe ✓(40-50，Docker Desktop 路径兜底)、宿主 compose ✓(11)、
   WSL（`\\wsl$`/`\\wsl.localhost` + wsl docker + wsl find/cat compose）✓(15/45/55)；
   注册表/包管理器 N/A（无 Windows 原生安装器）；2.3 进程 N/A（java 在 VM/发行版内，宿主不可见）。
6. **坑**：容器/镜像已删但 compose 文件残留 → 文件渠道持续检出（清理必须连 compose 删）；
   多栈共存主机部署前 ss -ltn + free -m + df 三查。

## Mercury（2026-11-18 实测录入，验证主机 10.22.16.81 docker+venv / 192.168.70.145 原生 pip；CVE-2026-111057 脚本）

**往期资产**：无 Mercury 先例；Jupyter Server 系产品首个。

1. **分发形态**：纯 Python 包（PyPI `mercury`，py3-none-any wheel），pip 装入任意 python 环境/venv；
   无官方 docker 镜像（部署多为自建镜像）、无 rpm/dpkg、无 Windows 安装器（不写 Uninstall 注册表）。
2. **版本锚点**：① `pip show mercury` 的 `Version:` 行（rank 10）；② site-packages 下
   `mercury-X.Y.Z.dist-info` 目录名（rank 11）；③ **精准签名**：`mercury_app/block_handler.py`
   中 `/lab` 正则行末无逗号 = CVE-2026-111057 漏洞代码在场（rank 5，与版本脱钩，零误报）；
   ④ 自建镜像 tag（如 mercury-cve:3.2.3，rank 40-50）。
3. **进程标记**：`mercury --ip=... --port=... --working-dir=...`（v3 无 run 子命令，参数透传
   Jupyter ServerApp；容器内需 `--allow-root`）。默认空 token + 无密码时自动 disable XSRF。
4. **受影响区间**：CVE-2026-111057 = `>=3.0.0,<3.2.4`（修复 3.2.4）。版本形态 X.Y.Z，normalize 三段。
5. **渠道清单**：Linux：pip ✓(10)、dist-info find ✓(11)、block_handler 签名 ✓(5)、/proc ✓(20)、
   docker/podman ✓(40-50)、crictl ✓(60)；Windows：pip ✓(10)、dist-info glob ✓(11)、签名 ✓(5)、
   进程（powershell Get-CimInstance，不依赖 psutil）✓(20)；注册表 N/A（pip 不写表）；
   WSL/容器形态归 Linux 脚本。
6. **坑**：Mercury 依赖树大（jupyterlab 全家桶 ~40 包），pip 装 3-5 分钟属正常；
   新版 jupyter_server 的 POST /api/terminals 返回 200 而非 201（PoC 判定需兼容）。

## Drupal core（2026-11-26 实测录入，验证主机 10.22.16.81 docker；CVE-2026-132165 脚本）

**往期资产**：脚本库已有 CVE-2018-7600/7602（Drupalgeddon2，proc_cmdline_cwd 渠道，
锚点同为 core/lib/Drupal.php），见 legacy-script-index.md Drupal 行。

1. **分发形态**：官方源码 tarball（drupal.org）+ 官方 docker 镜像 `drupal:X.Y.Z-apache`；
   无 rpm/dpkg/pip、无安装器、无注册表。容器内 web 根常见 `/opt/drupal/web`（官方镜像）
   或 `/var/www/html`。
2. **版本锚点**：`<web_root>/core/lib/Drupal.php` 第 79 行附近 `const VERSION`。
   实测原文（cat -A）：`  const VERSION = '11.4.12';` —— **行首 2 空格缩进、单引号、
   分号结尾**，正则 `const\s+VERSION\s*=\s*['"]([0-9]+\.[0-9]+\.[0-9]+(?:-dev)?)['"]`。
   辅助根特征：`core/`、`sites/default/`、`modules/`、`autoload.php`。
   镜像 tag 可作容器渠道锚点：`drupal:(\d+\.\d+\.\d+)`（实测 drupal:11.4.12-apache）。
3. **进程标记**：web 服务器进程 `apache2 -DFOREGROUND`（官方镜像 PID1，实测）/ `httpd` /
   `nginx`（nginx 解析 conf root）；宿主裸装 apache2 → /proc/<pid>/cwd 即 web 根。
4. **受影响区间**：CVE-2026-132165 = `<10.6.22;>=11.0.0,<11.3.22;>=11.4.0,<11.4.13`
   （TIP）。版本形态 X.Y.Z 三段数字，drupal.org 开发版可能 `-dev` 后缀（剥后缀后比对）。
5. **渠道清单**：Linux：宿主文件 ✓(10)、/proc cmdline+cwd ✓(20)、docker ✓(40-50)、
   crictl ✓(60)；CLI/包管理器/JAR **N/A**（无版本 CLI、无原生包、PHP 应用）。
   Windows：宿主文件 ✓(10，inetpub/xampp/wamp/nginx 根)、进程 wmic/psutil ✓(20)、
   docker.exe ✓(40)、WSL ✓(50)；注册表/包管理器/JAR **N/A**（解压即用不写表）。

## 新软件 profile 空模板

```markdown
## {软件名}（{日期}录入，验证主机 {host}）
1. 分发形态：2. 版本锚点（实测原文格式）：
3. 进程标记（实测命令与输出）：
4. 受影响区间与版本形态：
5. 渠道清单（✓/N/A 及原因）：
```

## Mitel MiCollab（AWV 组件）（2026-11-30 录入，验证主机 10.22.16.81 仿真靶场）

1. **分发形态**：商业授权一体化 UC 平台，运行在 Mitel Standard Linux(MSL，RPM 系) 上，
   Web + CGI（`/awcuser/cgi-bin/*.cgi`）。**无公开免费安装介质、无公共镜像** → 扫描覆盖受限。
2. **版本锚点**：仿真环境实测 `/var/www/html/version.json` = 69 字节
   （`{"product":"Mitel MiCollab","version":"10.3.0.18","component":"AWV"}\n`，UTF-8 无 BOM，
   值无前后空格，HTTP 侧 `Content-Type: application/json`）。
   提取式（写成免转义形态）：`"version"[ ]*:[ ]*"[^"]*?([0-9]+(?:[.][0-9]+){2,3})`，
   兜底取最后一个 3-4 段版本号。**真实产品路径（rpm 包名 / MSL release 文件 / Server-Manager 页）
   无官方介质未验证，禁止凭猜写正则。**
3. **进程标记**：Apache + `awv_cgi.log`（`/var/log/awv_cgi.log`）；cmdline 不含版本号，只作存在性旁证。
4. **受影响区间**：CVE-2026-133303 `<=10.3.0.18`（公告 "10.3 (10.3.0.18) and earlier"；
   TIP versionEndIncluding 10.3.0.18 一致）。版本形态 4 段数字；公告展示形 `10.3 (10.3.0.18)`。
   **重要**：厂商补丁针对 10.3.0.18 且不升 build → 同版本号下补丁状态不可由版本区分（假阳性已知）。
5. **渠道清单**：Linux：宿主文件 ✓(10)、远程 HTTP `/version.json` ✓(15)、docker exec 锚文件 ✓(40)、
   挂载/WSL 路径 ✓(50)；CLI / JAR / dist-info **N/A**（PHP-CGI，无版本 CLI、无 jar）；
   rpm **条件性·待验证**（MSL 为 RPM 系但包名未知）；/proc **辅助不给版本**。
   Windows：远程 HTTP ✓(15，唯一主力)、WSL 双前缀 ✓(50)；注册表 / 宿主文件 / 包管理器 / JAR **N/A**
   （产品不发布 Windows 版）；/proc **N/A**。

### 补充实测（CVE-2026-133323 脚本 P1，2026-11-30，同一产品，补齐渠道 N/A 依据）

**往期资产**：`references/legacy-script-index.md` 无 MiCollab/Mitel 条目（0 条）-> 本产品首次建条目。
**靶场性质**：按 MISA-2026-0012 复刻的仿真靶场（php:8.2.36-apache），真实设备锚点未逐条核对 -> 脚本「多候选 + 找不到即静默」。

- **锚点字节级实测**（补上条 2 未写的字节细节）：Linux 容器 `/var/www/html/version.json` **69 字节，末尾恰好 1 个 `\n`**；
  Windows 侧同名文件 **68 字节，末尾无换行**；两者 head 均为 `0x7B`（`{`），**无 UTF-8 BOM**。
  `od -c` 确认冒号后无空格、键序 product→version→component。
  `/etc/micollab-release`、`/etc/mitel-release`、`/usr/local/micollab/VERSION`、`/opt/micollab/version.txt`、
  `/var/www/html/micollab/version.txt` 五条候选**实测 MISS**（留作候选，有则试）。
  `/usr/local/bin/awv_admin_ctl`(71B)、`nupoint_import`(72B) 实测存在，但 `grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+'` **零命中** -> 仅组件存在性。
- **提取式（实测验证版）**：`"product"\s*:\s*"[^"]*MiCollab[^"]*"\s*,\s*"version"\s*:\s*"(\d+(?:\.\d+){1,3})"`（product 门 + 抗空格）；
  兜底 `MiCollab(?:\s+Release)?\s+v?(\d+(?:\.\d+){1,3})`（覆盖 `MiCollab Release 10.3.0.18` 形态，实测 26 字节无换行）；
  裸 4 段**仅在同文本含 MiCollab 字样时**兜底。15 例自测全 PASS（含 2/3 段补零、10.3.0.9、10.10.0.1、OFBiz 负例）。
- **比较语义铁律**：4 段整型元组比较。字符串比较把 `10.3.0.9 < 10.3.0.18` 判 False（漏报）、`10.10.0.1 < 10.3.0.18` 判 True（误报）。
- **容器渠道实测**：镜像 tag 为语义标签 `cve-2026-133323-lab:vuln|fixed`、`Labels=null` -> **不能靠 tag/label 反推版本**，
  必须 `docker exec` 读锚文件；容器名 `cve133323-*` 不含产品名（禁止按名字猜）。
- **Windows 渠道实测补齐**：注册表 `HKLM\…\Uninstall\*` + `WOW6432Node` 匹配 mitel|micollab **零命中**；
  服务、进程名匹配**零命中**；`C:\Program Files[( x86)]\Mitel`、`C:\Program Files\MiCollab`、`C:\ProgramData\[Mitel|MiCollab]` 全 **MISS**；
  `wsl.exe` **不存在**（WSL 属未测而非测过不命中）；无 Docker -> 容器渠道 N/A。
- **rpm 口径澄清**：MSL 为 RPM 系（上条 1），但包名/版本文件**无介质未核实**，仍记「条件性·待验证」，脚本不实现；dpkg N/A。

## FreeSWITCH（2026-11-30 实测录入，验证主机 10.22.16.81 docker 双容器 + 官方 MSI 解包；CVE-2026-116779 脚本）

**往期资产**：`references/legacy-script-index.md` 无 FreeSWITCH 条目（0 条）-> 本产品首次建条目。
**取证方式**：Linux 侧 `docker exec` 读真容器（1.10.12 与 1.11.3 双版本）；Windows 侧 `msiexec /a` 解包官方 MSI（不写注册表、不装服务），两版本各取一遍。

1. **分发形态**：源码包（signalwire/freeswitch，configure/make）、发行版包（deb/rpm，官方仓库 `freeswitch.org/repo`）、
   官方 Windows MSI（`files.freeswitch.org/windows/installer/x64/FreeSWITCH-<ver>-Release-x64.msi`）、社区 docker 镜像
   （如 `safarov/freeswitch:1.10.12`）。**无官方 Windows 容器镜像**；无 pip/JAR 形态（C/C++ 产品）。
   生产常见形态：容器 / deb-rpm 原生 / 源码 `/usr/local/freeswitch`。
2. **版本锚点（实测原文）**：① Linux 二进制内嵌串 `/usr/lib/libfreeswitch.so.1.0.0`（4,766,152 B）
   `1.10.12-release-10222002881-a88d069d6f+git~20240802T210227Z~a88d069d6f~64bit` / 修复版 `1.11.3-release-33213556856-ef32e20529~64bit`；
   ② CLI `/usr/bin/freeswitch -version` → `FreeSWITCH version: 1.10.12-release-…`（前缀大写 + 一个空格）；
   ③ Windows `FreeSWITCH\FreeSwitch.dll` `FileVersion=1.10.12`（**3 段**；MSI File 表写 4 段 `1.10.12.0`），
   CLI `FreeSwitchConsole.exe -version` → `FreeSWITCH version: 1.10.12-release~a88d069d6f~64bit (a88d069d6f 64bit)`
   （Windows 后缀是 `-release~<sha>`，Linux 是 `-release-<build>-<sha>`，故正则须 `-release[-~]`）。
   提取式：`re.search(rb'(\d+\.\d+\.\d+)-release[-~]', libbytes)`；CLI `FreeSWITCH version:\s*(\d+\.\d+\.\d+)`。
   根特征：`conf/freeswitch.xml`（`/etc/freeswitch`）+ `lib*/libfreeswitch.so*`；`/usr/share/freeswitch` 下无 `sounds_version.txt`。
3. **进程标记**：`/usr/bin/freeswitch -nc -nf -nonat`（`/proc/<pid>/cmdline` 独立 token `freeswitch`，`exe -> /usr/bin/freeswitch`）；
   Windows 主程序是 `FreeSwitchConsole.exe`（**没有 `freeswitch.exe`**）。
4. **受影响区间**：CVE-2026-116779 = `<=1.10.12`（修复 1.11.3，补丁 commit 7015f6a7 / PR #3135）。
   版本形态 `X.Y.Z`，normalize 三段；`1.11.0~1.11.2` 保守判受影响（未发布/无样本）。
5. **渠道清单**：Linux：宿主文件 ✓(10)、CLI ✓(15)、/proc ✓(20，仅定位 prefix)、docker ✓(40-45，纯容器宿主的唯一实路径)、
   crictl ✓(60，untested)；包管理器容器内 **N/A**（`dpkg/apk` MISSING、**`rpm` 二进制在但 `rpm -qa`=0 包**、无 `/etc/os-release`），
   发行版包格式待真机回填；JAR **N/A**。
   Windows：文件版本 ✓(10)、CLI ✓(15)、进程 ✓(20，untested)、Uninstall DisplayVersion 辅助(18，未真机取证)、WSL ✓(50，untested)；
   **厂商自有键 `HKLM\SOFTWARE\FreeSWITCH\FreeSWITCH` 只有 `installed=#1`（MSI Registry 表实证，无版本值）→ 不作判据**；
   包管理器/choco/winget、JAR、Windows 容器、MSI 缓存均 **N/A**。
   **坑**：两个 MSI 版本 ProductCode 相同 `{B004A325-…}`（不能靠 GUID 区分版本）；同目录 `mod\FreeSWITCH.Managed.dll`=1.0.5.0 等依赖 DLL 是低版本干扰项，只能认 `FreeSwitch.dll`/`FreeSwitchConsole.exe`/`fs_cli.exe`；
   `grep -a` 的字符类会吞 NUL 后续字节，二进制提取须用 python `re`；`mod_sofia.so` 无版本串（组件级锚点不可用）。
