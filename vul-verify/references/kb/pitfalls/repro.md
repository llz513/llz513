# 漏洞复现踩坑归类库（跨复现累积）

> 规范：每次复现后把「现象 → 根因 → 对策」按下表类别归档；下次先查库再动手。
> 类别：A 环境构建 / B 网络与抓包 / C 依赖与组件 / D 认证与密钥 / E 工具链 / F 资源与性能 / G 宿主与进程占用

## A 环境构建

| 日期 | 漏洞 | 现象 | 根因 | 对策 |
|---|---|---|---|---|
| 2026-11-12 | 通用 | VDI 迁移到新路径后挂载报「UUID already exists」 | VBox 介质注册表残留旧路径记录 | 先 `storageattach --medium none` 卸载，再 `closemedium disk <uuid>` 注销，最后挂新路径；**记录到 VM 迁移 SOP** |
| 2026-11-12 | 通用 | `apt purge a b c` 因 c 不存在而整体中止，包没卸成 | apt 定位失败即退出 | purge 名单先 `dpkg -l` 核对，逐批执行 |
| 2026-11-11 | CVE-2026-116366 | VBox 5.2 挂 qcow2 报 Invalid UUID or filename | VBox 5.2 QCOW 解析不支持 v3 | 自写 qcow2raw.py（v2/v3 + deflate 压缩簇）转 raw，再 convertfromraw 转 VDI |
| 2026-11-11 | 同上 | guest 无任何 netdev | cloud 镜像 virtio_net 就绪但未配网 | /etc/systemd/network/99-dhcp.network（DHCP=yes）+ restart systemd-networkd |
| 2026-11-11 | LDYVUL-2026-00296773 | 宿主无 docker/WSL，docker-compose 环境起不来 | 宿主机只有 VirtualBox | 在 Debian guest 内装 `docker.io`+`docker-compose`（v2）；NAT hostfwd 对外暴露 |
| 2026-11-18 | CVE-2026-111057 | Mercury 容器反复 Restarting | Jupyter ServerApp 禁止 root 运行 | Dockerfile CMD 加 `--allow-root` |
| 2026-11-18 | CVE-2026-111057 | Mercury v3 按 v2 文档用 `mercury run` 起不来 | v3 重写后无 run 子命令，CLI 参数透传 ServerApp | 用 `mercury --ip=0.0.0.0 --port=xxxx --working-dir=/app --allow-root`；动手前先看 wheel 里 `__main__.py` |
| 2026-11-11 | 同上 | mysql:8.0 在 guest 内拉取 30min+ 不动 | docker.io 官方源经 NAT 极慢，mirror 配置未生效 | 宿主直接走 registry API 拉层，组 `docker save` 格式 tar 后 SFTP 灌入 `docker load`（02-env/pull_save.py，通用） |
| 2026-11-11 | 同上 | apt 慢 | 默认 deb.debian.org 经 NAT 慢 | mirror 文件改 `mirrors.aliyun.com`（Debian13 用 /etc/apt/mirrors/*.list） |
| 2026-11-11 | 同上 | DataEase 裸 jar 启动后 /de2api/* 全 404 | 插件等 xpack 端点不在社区 app.jar | xpack jar 在官方镜像 `/opt/apps/xpack-*.jar`，`-Dloader.path` 加载；无 docker 时用 registry API 拉镜像层取件（02-env/pull_xpack.py，通用） |
| 2026-11-18 | CVE-2026-114713 | UnrealIRCd 容器反复 Restarting，`set::cloak-keys: Each key should be at least 80 characters` | 手写 conf 时 cloak key 比上游少一组字符（78<80），6.2 硬性校验 | fix-cloakkeys.py 正则统一替换 ≥95 字符；手写长随机串后必须启动验证 |
| 2026-11-18 | CVE-2026-114713 | server link conf 去掉 `tls` 选项后日志仍 `[secure: TLSv1.3]` | UnrealIRCd 6.x server link 默认 STARTTLS 升级，与 conf 无关 | 明文 pcap 取证设计把证据链放客户端段（触发行/KILL推送/ERROR 全明文）；link 段加密在报告标注 |

## B 网络与抓包

| 日期 | 漏洞 | 现象 | 根因 | 对策 |
|---|---|---|---|---|
| 2026-11-11 | CVE-2026-116366 | guest 内 apt/外网 curl 极慢 | VBox slirp NAT 外网吞吐差 | 包在宿主下载，`python -m http.server 18080`，guest 走 `http://10.0.2.2:18080` |
| 2026-11-11 | 同上 | 宿主机无 tcpdump/tshark | 环境未装 | guest 内 AF_PACKET 零依赖 python 抓包器写标准 pcap（scripts/sniff_afpacket.py） |
| 2026-11-11 | 同上 | Wireshark 打开 attack.pcap 卡死 | Wireshark ≤4.6.9 内置 brotlidec v1.2.0 与漏洞同根因，HTTP 解析解压触发死循环 | 写 `%APPDATA%\Wireshark\disabled_protos`（内容 http）后看 TCP 原始字节；升级后需重写 |
| 2026-11-18 | CVE-2026-111057 | 81 直连 docker.io 拉层停滞不动 | 出口到 Docker Hub 极慢 | `docker pull docker.m.daocloud.io/library/<img>` 后 `docker tag` 回标准名 |

## C 依赖与组件

| 日期 | 漏洞 | 现象 | 根因 | 对策 |
|---|---|---|---|---|
| 2026-11-11 | LDYVUL-2026-00296773 | DataEase licenseValid 恒 false | ①license 记录为空且 read() 把空 PO 缓存进 ehcache（磁盘持久化）②外部校验器 `/usr/local/bin/validator` 只在官方镜像内 | 插 license 表行 + 伪造 validator 脚本输出 valid JSON（日期格式 `yyyy-MM-dd`）+ **清 ehcache 磁盘缓存**后重启 |
| 2026-11-11 | 同上 | 以为补丁 jar「让 license 有效」 | 实际补丁只改 `LicSi`（AOP license 门禁→直接 proceed），整 jar diff 唯一改动类 | 分析补丁先整包逐条目 sha256 diff，再对差异类 javap -c 对比，别猜 |

## D 认证与密钥

| 日期 | 漏洞 | 现象 | 根因 | 对策 |
|---|---|---|---|---|
| 2026-11-11 | LDYVUL-2026-00296773 | 伪造 JWT 被 401「Signature invalid」 | 只看了「不验签」的表面分析，没读过滤器字节码 | CommunityTokenFilter 两条放行路径：licenseValid=true 全放行；验签分支 `getUser(uid)` 异常 catch 放行 → **uid 必须取不存在用户**（如 999999），且需 loginServer bean（xpack）在场 |

## E 工具链

| 日期 | 漏洞 | 现象 | 根因 | 对策 |
|---|---|---|---|---|
| 2026-11-11 | CVE-2026-116366 | Edge/Chrome --headless --screenshot 挂死无输出 | 企业策略/代理锁定（推测） | 改用 playwright chromium（--no-proxy-server），请求式抓取 + set_content 渲染 |
| 2026-11-11 | 同上 | pwsh 内嵌远程命令引号/ $() 被本地求值 | pwsh 双引号转义语义 | 远程命令一律脚本落盘 + SFTP + bash 执行 |
| 2026-11-12 | AVE-2026-110091 | 人工复核时 PowerShell(ISE) 里 ssh 卡死、cmd 里 ssh 反复要密码 | ISE 不支持交互式输入；Windows OpenSSH 无免密配置 | 复核手册每条命令块必须标注 shell（CMD/PowerShell）；给靶机预装宿主 ssh key（~/.ssh/authorized_keys），ssh+sudo 全免密 |
| 2026-11-18 | CVE-2026-111057 | PoC 建终端断言 201 失败，实际已成功 | 新版 jupyter_server 的 POST /api/terminals 返回 200（旧版 201） | HTTP 语义判定一律兼容 `(200, 201)`；失败先手工 curl 看真实响应体 |
| 2026-11-18 | CVE-2026-111057 | 取证时容器日志无任何请求记录 | Mercury CLI 默认 `--log-level=CRITICAL` 压掉访问日志 | 取证期 compose command 覆盖 `--log-level=INFO` 重启 |
| 2026-11-18 | CVE-2026-114713 | IRC 注册 5s+ 拿不到 001：`Looking up your hostname...` 卡住 | 跨网段 PTR 反查经 systemd-resolved 上游超时；`set::lookup-hostnames` 在 6.2.7 是非法指令（老帖误导） | 注册 deadline 提到 ≥20s 吸收 DNS 超时；001 前服务器会发 `PING :<cookie>`，客户端必须回 PONG 才完成注册 |
| 2026-11-18 | CVE-2026-114713 | UnrealIRCd 启动后立刻查端口为空 | ircd 冷启动 ~30 秒（配置加载+best practices 检查） | 健康检查固定 sleep ≥40s 再验 LISTEN+link |
| 2026-11-11 | LDYVUL-2026-00296773 | SSH 后台起进程偶尔没起来 | nohup+& 经 paramiko 通道关闭被带走 | 用 `setsid nohup ... < /dev/null > log 2>&1 &`，或写成脚本 sudo 执行 |
| 2026-11-11 | 同上 | 反混淆字符串对不上 | 手工抄常量丢了 \u0011 等控制字符 | 写小 Java 程序反射调原类的混淆函数直接求值，别手抄 |

## F 资源与性能

| 日期 | 漏洞 | 现象 | 根因 | 对策 |
|---|---|---|---|---|
| 2026-11-11 | LDYVUL-2026-00296773 | 4G VM 跑 DataEase+MySQL 紧张 | Java 大内存应用 | 停掉无关服务（clickhouse/mariadb 裸环境）再开 docker；磁盘用 modifymedium 扩容后 cloud-init growpart 自动生效 |

## G 宿主与进程占用

| 日期 | 漏洞 | 现象 | 根因 | 对策 |
|---|---|---|---|---|
| 2026-11-11 | LDYVUL-2026-00296773 | 产物目录改名「访问被拒绝」 | Typora 打开 md、资源管理器窗口、GUI 预览卡片持有句柄 | 改名前 `Get-CimInstance Win32_Process`+Shell.Application Windows() 查占用；robocopy 副本兜底，残留目录待释放后删 |
