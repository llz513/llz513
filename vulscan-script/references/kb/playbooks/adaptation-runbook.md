# PoC 适配运行手册（报错签名 → 对策）

S3 阶段每次执行失败后，按现象匹配下表，取首个命中的对策应用，然后重试。
新踩出的坑必须追加到本表末尾（自进化通道）。

## A. 传输层与流量形态

| 现象/报错 | 根因 | 对策 |
|---|---|---|
| 服务端日志 `Invalid chunk header` | HTTP 库对 generator body 自动加 chunked 与手工 Content-Length 冲突 | 换 http.client/raw socket 手工 identity 编码 |
| 连接中途 RST（10053/reset） | 服务端先响应未读 body 后关闭（认证/Host 检查前置） | 先解决认证/Host 问题；上传类改挂起式发送 |
| 302 到 https 但 Location 丢端口 | 路由 `https="true"` 强制 | 直接打 https 端口，跳过 http |
| **留证 pcap 是 TLS 密文，证据不可用** | 目标路由强制 https | 按 SKILL S4 顺序：①环境改明文（如 OFBiz controller https=true 置 false 或直接用 http 端口）；②本地明文卸载 nginx/socat；③SSLKEYLOGFILE 兜底；归档前 `tcpdump -A` 抽查可读性 |
| 需要解密已抓的 TLS 包 | 客户端密钥未落盘 | 重抓并在客户端设 `ssl_ctx.keylog_filename`，pcap+keys 成对归档 |

## B. 认证与防护

| 现象/报错 | 根因 | 对策 |
|---|---|---|
| 401 但 PoC 声称未授权 | 路由 auth=false 但 bootstrap 页面要 session | 先 GET bootstrap 拿 cookie（匿名会话类）再打 |
| 500 含 `host header injection` | 应用校验 Host 白名单，裸 IP 被拒 | 加 `Host: 127.0.0.1:<port>` 或白名单内域名 |
| 403/400 含 CSRF | token 校验 | 从 bootstrap 响应/form 提取 token 携带；或换免 token 路由 |

## C. 文件上传/暂存类

| 现象/报错 | 根因 | 对策 |
|---|---|---|
| 临时文件不出现 | 未过落盘阈值（实测可能远大于默认值，如 1,024,000） | 读配置确认阈值，payload 内嵌注释垫过阈值 |
| fd 打开即关、文件完整但 fd 消失 | part 被边界正常终止，FileItem 流关闭 | 声明超大 Content-Length、**永不发送结束边界**，socket 挂起保 fd |
| 文件尾缺 ~24 字节、解析 EOF | multipart 解析器扣押尾部做边界预读 | 发完 payload 补 4KB 换行顶出尾部（根元素后空白是合法 XML） |
| 保活字节污染 payload 尾部 | 保活用了可见字符/半包注释 | 保活一律用 `\n`（空白永远合法），周期 < 连接超时 |

## D. 服务端模板/脚本引擎

| 现象/报错 | 根因 | 对策 |
|---|---|---|
| XSD `TargetNamespace... schema has target namespace` | 缺/错命名空间声明 | 抄目标产品真实同类型文件的头（`xmlns="..."` + `xsi:schemaLocation`） |
| XSD `Invalid content ... element 'set'` | 元素放错容器（set 属 actions 非 widgets） | 读产品 XSD/真实样例调整结构 |
| 命令输出为空 + 日志 `unauthorized script` | 脚本黑名单（token 正则/哈希白名单） | **payload 阶梯**：候选执行原语逐个真值测试 `.execute()` → `Runtime.exec()` → `new ProcessBuilder(...).start().getText()` → 反射；黑名单通常按关键词，换写法即过 |
| 表达式不解析 | 需特定前缀（`groovy:`/`bsh:`）或实体编码 | 核对引擎 FlexibleString 语法；`$` 可用 XML 实体 `&#36;` 变形 |

## E. 通用定位手法（有 shell 时优先）

1. `/proc/<pid>/fd` 实时观察临时文件/fd 生命周期；
2. `tail -f` 应用日志，一次执行一次看，报错行号直接指到类；
3. 用应用自身 classpath 写 10 行真值测试（黑名单判定、配置生效值），不猜；
4. 监视临时目录 `watch ls -la`，确认写盘完成时刻再触发后续动作。

## F. 虚拟化靶机基建（CVE-2026-116366 踩出，2026-11-11）

| 现象/报错 | 根因 | 对策 |
|---|---|---|
| VBox 挂 qcow2 报 `Invalid UUID or filename` | VBox 5.2 QCOW 解析不支持 v3 | 自写 qcow2raw.py（L1/L2 + deflate 压缩簇，偏移=低 x 位、扇区数=高位且需掩码去 bit62，x=62-(cluster_bits-8)）转 raw，再 `VBoxManage convertfromraw` 转 VDI |
| Debian cloud 镜像 guest 无 netdev（ip 只见 lo） | virtio_net/e1000 模块在但未配网（cloud-init 无网络配置时 networkd 不管） | 写 `/etc/systemd/network/99-dhcp.network`（[Match] Name=en* [Network] DHCP=yes）+ restart systemd-networkd |
| `modinfo: command not found`（普通用户） | kmod 在 /sbin | 用 `sudo modinfo` 或绝对路径 |
| VBox 5.2 运行中 `modifyvm --natpf1` 报 VBOX_E_INVALID_OBJECT_STATE | 5.2 运行态锁机 | 运行中用 `controlvm <vm> natpf1 <rule>`；持久化在关机后 modifyvm；`showvminfo --machinereadable` 里规则显示为 `Forwarding(N)=` 而非 natpf |
| guest 经 NAT 访问外网极慢（apt 停滞） | slirp 外网吞吐差 | 大包宿主机下载 + `python -m http.server 18080 --directory <dir>`，guest 走 `http://10.0.2.2:18080/`（NAT 内部 ~3.5MB/s+） |
| 宿主机无 tcpdump/tshark | 未装 | guest 内零依赖 AF_PACKET python 抓包器写标准 EN10MB pcap（见各 cve 目录 02-env/sniff8123.py） |
| Edge/Chrome `--headless --screenshot` 挂死无输出 | 企业策略/系统代理（推测） | playwright chromium + launch args `--no-proxy-server`；ClickHouse 查询响应带 Content-Disposition: attachment 会触发下载而非渲染 → 用 `ctx.request.get/post` 抓响应再 `page.set_content` 渲染截图 |
| pwsh 调 python 传远程命令时 `$()`/内嵌双引号被本地求值或截断 | pwsh 引号语义 | 远程命令一律脚本落盘 + SFTP put + bash 执行；console 打字 keyboardputscancode 必须发「按下+释放」双码（Enter=1c 9c），且避免双引号字符 |
| Wireshark/tshark 打开含漏洞载荷的 pcap 挂死（卡 Applying changed preferences / 读文件无输出） | 载荷是恶意 brotli 流，Wireshark 自带 brotlidec.dll 与漏洞同根因（实测 4.6.6/4.6.9 均未修复），HTTP 解析器解压 body 进同款死循环 | 写 `%APPDATA%\Wireshark\disabled_protos`（内容 `http`）或 CLI `tshark -n --disable-protocol http -r <pcap>`；`-o http.desegment_body:false` 无效；**Wireshark 升级会清空 disabled_protos，需重写**；payload 走 TCP 原始字节查验 |
