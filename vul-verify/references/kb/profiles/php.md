# PHP 软件档案（software-profiles 条目）

> 2026-11-23 依据 CVE-2026-126714 扫描脚本开发沉淀（P1 五问）。

## 分发形态

源码编译（/usr/local）、包管理器（deb/rpm，Debian/Ubuntu 包版本=上游+backport 后缀）、
集成环境（XAMPP/WAMP/phpStudy/宝塔）、Windows 官方 zip（windows.php.net，ZTS/NTS x64）、
容器镜像（library/php，宿主不可见内部二进制）。

## 版本锚点（实测格式）

- CLI 自报：`php -v` → `PHP 8.3.6 (cli) (built: Nov 18 2026 23:42:07) (NTS)`，取 `PHP X.Y.Z`。
- Windows 官方 zip：`PHP 8.3.36 (cli) (built: Oct 20 2026 04:21:11) (ZTS Visual C++ 2019 x64)`。
- Ubuntu 包：`dpkg-query` 版本形如 `8.3.6-0ubuntu0.24.04.14`（**含 backport，不等于上游修复状态**；
  二进制自报仍是上游版本——修复映射才是准确兜底，每个 CVE 需查 USN 版本回填）。

## 进程标记

- `php-fpm: pool <name>`（FPM 池进程）；Apache `mod_php` 以 `libphp*.so` 被 httpd/apache2 加载（/proc/pid/maps 与 fd 可见）。
- CGI 形态：`php-cgi` 二进制。

## 渠道清单（Linux / Windows）

| 渠道 | Linux | Windows | 说明 |
|---|---|---|---|
| PATH 二进制 | ✓ | ✓ | `php -v` |
| 常见安装路径 globs | ✓ /usr/bin、/usr/local/bin、/opt/php*、/opt/lampp、/opt/remi、/opt/rh | ✓ `C:/php*/php.exe`、XAMPP/WAMP/phpStudy | **只覆盖官方常见路径** |
| 进程/加载库 | ✓ 进程二进制 + `libphp*.so`（maps+fd） | wmic/CIM Win32_Process | |
| 包管理器 | ✓ dpkg（Ubuntu 修复映射按 CVE 回填）/ rpm | N/A | Ubuntu backport 陷阱 |
| 容器镜像 | N/A（内部不可见） | N/A | 先例（109618）一致不做 |

## 受影响区间记法

多分支并列用 `;` 分隔、段内 `,` 连接，形如
`<8.2.36;>=8.3.0,<8.3.37;>=8.4.0,<8.4.28;>=8.5.0,<8.5.13`（cvelistv5 affected 为准）。
EOL 分支（7.x/8.0/8.1）若官方不再修，按 upstream `<最低修复版` 一并判受影响并在报告注明。

## 复用先例

- `python/CVE-2026-109618/{linux,windows}/vuls.py`：PHP 版本检测全家桶（PATH/进程/globs/mod_php/Ubuntu 包），
  新 PHP 类 CVE 直接复制换编号与 VULN_CONDITION，Ubuntu 修复映射按当次 USN 回填。
