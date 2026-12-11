# 复现技巧与坑（持续积累，最新在上）

> 每次复现后把踩过的坑、验证过的技巧沉淀到这里。复现前先扫一遍，避免重复踩坑。

## 2026-11-30（CVE-2026-133303 二轮复测：工具链两个新坑）

41. **`traffic_pack.py --src X --out X` 会把 attack.pcap 自拷贝截成 0 字节（危险，静默）**：
    输出只有 `[copy] X\attack.pcap -> X\attack.pcap` + `[warn] 非常规 pcap 头，跳过摘要`，
    文件从 4699B 变 0B，肉眼不看大小根本发现不了。正解：`--src` 永远指向**独立临时目录**（把 pcap 先放过去），
    `--out` 才是本步 artifacts；跑完立即 `Get-ChildItem *.pcap | Select Length` 核对非 0。
    损坏后可恢复：靶机 `/root/<CVE>.{attack,fixed}.pcap` 还在，scp 重拉即可（本轮即此法恢复）。—CVE-2026-133303
42. **本机 Edge 158 只认 `--headless`，`--headless=new` 静默不产图**：命令返回 0、无报错、不写文件，
    容易误以为「旧截图还能用」。自检：截图后比 `LastWriteTime`，不是当前分钟就等于没生成；
    必要时 `--headless --disable-gpu --window-size=1100,700 --screenshot=<abs.png> <url>` 并捕获 stdout 里的 `written to file`。—CVE-2026-133303
43. **容器日志时间是 UTC**：`docker exec ... tail /var/log/awv_cgi.log` 显示 `02:19Z`，宿主 `date` 是 `10:19 CST`，
    对照本轮 PoC 时间要 +8，否则会误判「日志不是这次产生的」。—CVE-2026-133303

## 2026-11-26（CVE-2026-133303 Mitel MiCollab AWV XML 注入 RCE）

35. **宿主端口抓包 0 帧：DNAT 已改写目的端口（本轮主坑）**：`tcpdump -i any "tcp port 19031"` 抓到 pcap 只有 24B 头，
   而 PoC 明明成功。原因：iptables DNAT 把宿主 19031 改写成容器 `172.17.0.13:80`，报文里**不存在 19031**；
   且本地访问宿主 IP 的容器流量只出现在 `docker0`/`veth`，`lo` 上是空的（`tcpdump -i lo` 也是 0 包）。
   正解：`tcpdump -i docker0 -U -s0 -w x.pcap "tcp and host <容器IP>"`，先 `docker inspect` 取容器 IP；`-U` 免缓冲丢帧。
   自检口径：抓完必须 `tcpdump -r x.pcap | wc -l` > 0 且 `tcpdump -A -r` 能读出请求行，否则别往下走。—CVE-2026-133303
36. **XML 属性里的裸 `&` 会让注入「解析失败」而不是执行**：落马命令写成 `mkdir && echo|base64` 时服务端返回
   `400 malformed dispatch`（注入的标签确实拼进去了，但 dispatch 不是合法 XML）。改 `;`/`|` 串联即通；
   必须用 `&&` 时在 body 里再套一层实体（`&amp;amp;`）。写 XML 注入类载荷先自查 body 里有无裸 `&`/`<`。—CVE-2026-133303
37. **`docker exec xx rm -rf /path/*` 通配符被宿主 shell 展开**：报 `rm: missing operand`，写 `sh -c 'rm -rf /path/*'`。—CVE-2026-133303
38. **商业闭源软件的「高保真仿真端点」交付口径**：MiCollab 无公开介质时，按公告 + 在野报告的 URI/请求骨架复刻漏洞版/修复版差分，
   PoC、pcap、三向交叉全部做实（L1），但在报告开头显式声明「仿真端点、补丁未逐行核对」，不冒充真机复现。—CVE-2026-133303

## 2026-11-25（CVE-2026-133968 MONAI Label 路径穿越 RCE）

29. **远程执行时 `pkill -f` 会自杀**：`pkill -f 'monailabel.main start_server'` 匹配到本机 ssh 的 `bash -lc "..."` 整串命令，表现是"命令无任何输出 + 连接直接断"。一律写 `pkill -f 'main start_serve[r]'`（字符类避开自身），或把复位逻辑落成脚本文件再 `bash x.sh`。——CVE-2026-133968
30. **Xvfb 抓屏别只用 `import -window root`**：本机实测常截到空白（332 B 纯色），改为 `xwininfo -root -tree` 取窗口 id → `import -window <id>`，并把抓屏前等待从 3s 提到 16s；JSON 页面还要注入 `pre{white-space:pre-wrap}` 否则长行被横向截断。——CVE-2026-133968

## 2026-11-25（CVE-2026-129242 GeoServer 预认证 RCE 链）

26. **研究者亲历 PoC 的版本对齐 README 实测环境**：CryptoCat README 写明实测 docker.osgeo.org/geoserver:3.0.0，直接对齐一次跑通零适配；GeoServer 官方镜像源是 docker.osgeo.org（非 docker.io），1.54GB 用 nohup 后台拉。
27. **capture-terminal.sh 抓屏早于 xterm 渲染**：import 截图只有命令开头——抓屏前加渲染等待或重放日志文件，OCR 必须复核认出关键标记（uid=/data directory）。
28. **GeoServer 就绪判据是 302**：/geoserver/web/ 未登录跳登录页，curl 健康检查判 302 非 200。
32. **链式漏洞的 DPI 覆盖上限按"每环有无结构性强标记"判定**（CVE-2026-129242 五环实测）：5 环中只有环2（`service="x/WFS"`）与环5（`jdbc:hsqldb:file:`/`hsql://`）有强标记，一条规则即可打断链；环1（超长 id）只有长度特征、环4（remember-me 伪造）零网络特征，**任何规则都覆盖不到**，不要硬凑。
33. **同一接口既是攻击面又是管理面时，判据只能取"绕过标记"，不能取"接口路径"**：线上 4000869 用 `GET + /rest/security/usergroup/service + /user/` 判 drop，实测会误杀管理员正常查询用户组（`GET .../user/admin/groups`）。
34. **手写 pcap 构造器不可用于离线校验**：自己拼 IPv4/TCP 校验和的包，`offline_pcap_validate.py` 解析不出（表现为全 MISS），必须用 scapy 生成——本轮 129448 用例因此白跑一轮。

## 2026-11 批次

### 反序列化（.NET）
A. **判反序列化 RCE 不看 HTTP 状态**：sink 在拒绝/异常前已执行，返回 400/500 才是正常攻击特征；证据靠服务端副作用（marker/文件/进程/DNS 带外），不是 200。——CVE-2026-131914
B. **Mono 跑不动经典 ysoserial gadget**：Mono BinaryFormatter 走校验的 `Delegate.CreateDelegate`，TypeConfuseDelegate 签名混淆绑不上；Mono lab 用内置 proof sink。且 binary-object id 分平台（.NET `0x32`/Mono `0x20`），错了直接 500 不反序列化。——CVE-2026-131914
C. **无 tcpdump 的容器/最小镜像抓包**：用 python3 AF_PACKET 自写 sniffer（LINKTYPE_ETHERNET 直写 pcap），绑具体物理网卡（ens160 能抓进出；docker0 抓不到 docker-proxy 转发），"any" 部分内核不支持。——CVE-2026-131914

### POC 来源与触发强度
1. **内存破坏类自研简化版 PoC 容易触发强度不足**：逻辑正确（慢读+抬窗）但力度不够（没有窗口耗尽+flood carrier+海量帧重放），触发不了溢出。**这类漏洞优先用官方 exploit（Rapid7），不要自研简化版**。——CVE-2026-123007
2. **官方 exploit 的"触发强度"是核心资产**：Rapid7 exploit 里的窗口操控/flood carrier/海量 WINDOW_UPDATE 重放是多年调优结果，自研很难一次到位。
3. **Nuclei 变体的键名/路径可能打偏**：nuclei 模板是"探测"导向，真实触发键/端点以 GHSA 官方 + 源码为准（如 Flowise 真实键是 javascriptFunction，nuclei 用 functionBody 对 3.1.x 无效）。

### 环境
4. **本地无 Docker/WSL 时**：用远程靶机（root 免密 SSH + Docker）跑复现，比装本地环境快。——10.22.16.81 复用
5. **大 pcap 超 validator 的 max_payload_bytes**：实采攻击 pcap（几十 MB）超离线校验限制，需**合成小 pcap**（确定结构）或提取关键帧复核。

### 协议与字节级
6. **payload 字节序易错**：HTTP/2 WINDOW_UPDATE increment 是 4 字节**大端**（0x7FFFFFFF=`7F FF FF FF`），写规则/PoC 时容易写错（错写成 `00 7F FF FF`）。
7. **validator 对 HTTP/2 解码有限**：离线校验器报"HTTP/2 帧/HPACK 解码语义尚未恢复"是它对 HTTP/2 语义的保守标签，不代表未命中——看 rule[N]「到达 drop」才是真实命中信号。
8. **h2c 前导不在 offset=0**：TCP 流里 PRI 前导可能不在起点（前面有握手残留），规则不要死锚 offset="0"。

### 复现质量
9. **对照差分是硬标准**：漏洞版 vs 修复版（或受影响 vs 不受影响）同打法，结果差异才算复现。单点成功不算。
10. **前置条件先确认**：如 UnrealIRCd 的"≥2 台链接服务器"、NGINX 的"http2 on"——前置不满足白跑。
11. **协议命令注入 = 协议级 RCE**：以服务器权限执行的协议命令（KILL/GLINE）就是 RCE 证据，不需要 shell。

### RCE 分级
12. **内存破坏类 L2（完整 RCE 链）资源密集**：GiB 级流量 + 特定 CPU/库路径 + 分钟级时间。资源受限时 L0 记账差分 + L2 引用公开记录，**不硬凑**。
13. **注入/协议/逻辑类 RCE 轻量**：payload 直接执行（execSync/id/协议命令），L1 即完整 RCE，不需 L2 堆喷。

### 工具链
14. **ysoserial/phpggc 是反序列化标配**：Java/PHP 反序列化直接用 gadget 工具生成 payload，不要手写。
15. **nuclei 模板适合快速验证**：Web 类漏洞用 nuclei 几十秒确认存在，但要补 RCE 效果（nuclei 常是探测非利用）。

## 2026-11 补充（DataEase / ClickHouse / Mercury 三案例）

16. **逻辑链 RCE 不需内存破坏**：认证绕过（JWT 伪造/异常放行）+ 上传恶意文件（插件/webshell）= 完整 RCE，比内存破坏类轻量。——AVE-2026-110091
17. **javap 反编译是逻辑类根因的硬证据**：读字节码（`ifne`/try-catch 放行）比猜可靠——逻辑类漏洞根因尽量反编译坐实。
18. **代码缺陷类（漏逗号/隐式拼接/拼写错误）用源码实证**：从官方 wheel/包提取原文件看缺陷（如 Mercury 的 BLOCKED_PATTERNS 漏逗号），"看代码确认"比"试 payload"更根本。——CVE-2026-111057
19. **解码器/解析器类用手工协议流**：利用"声明 vs 实际输入"的错位触发状态机错误（如 brotli 声明 16MiB 纯 literal + 前瞻字节进 unsafe 快路径）。——CVE-2026-116366
20. **环境受限三板斧**：VBox 转镜像格式（qcow2raw）+ 手配网络（DHCP）+ python http.server 供给安装包；无 tcpdump 时 python AF_PACKET 自研抓包器（标准 pcap）。
21. **终端/控制台类端点是 RCE 高危**：`/api/terminals`（Jupyter 终端）本质是 OS shell 通道，未授权即 RCE——这类端点优先测。
22. **DoS 与 RCE 证据分级**：资源耗尽（CPU/内存空转）是 DoS 级；OOB 写到 RCE 需堆布局（AC:H），引用上游/公开记录即可，不硬凑。

## 2026-11 补充（CVE-2026-129448 Apache Roller XML-RPC 反序列化）

23. **JDK 17 打 ysoserial CB1 要双端 add-opens**：生成端和目标端都需 `--add-opens=java.xml/com.sun.org.apache.xalan.internal.xsltc.trax=ALL-UNNAMED`（JDK 11 默认 illegal-access=permit 不需要）；报错 `PropertyUtilsBean cannot access TemplatesImpl` 即此坑。——CVE-2026-129448
24. **ysoserial exec(String) 空白分词**：带 shell 重定向/管道用 `bash -c id>/tmp/x`（三个 token，重定向段无空格）；复杂命令先落脚本再执行。——CVE-2026-129448
25. **docker 镜像拉不动的 30 分钟降级路径**：原生 Tomcat 双实例 + Maven 中央仓单拉依赖 jar + 官方 lab webapp 源码，与官方 docker lab 等价；vuln/patch 对照实例务必同时保留作阴性证据。——CVE-2026-129448

## 2026-11-30 环境验证截图与慢因复盘

1. **Windows WinRM 截 Linux 控制台 = 白屏**：WinRM 在 Session 0，`CopyFromScreen` 得到纯白/纯色图（133469 实测 5KB 1401×896）。Linux 终端截图必须在 Linux 本机做：`launcher/scripts/linux_term_shot.py`（Xvfb+xterm+import，自动非空白校验）。
2. **跨机链路太长**：Windows 83 → WinRM → SSH 81 → 可见控制台 → 回传 PNG，一次失败 19 分钟。验证脚本直接在 81 跑，只把 PNG/TXT 拉回。
3. **长 `run_shell` 无流式输出**：1200s 超时一次吃掉 20 分钟；单次 ≤300s，先文本后截图，拆成 upload/run/shot。
4. **白屏不判失败**：截图后校验尺寸/字节/像素方差；`<8KB` 或 `stddev<2` 直接 failed，不要重试同一路径。
5. **npm registry 404**：`xo-server@5.213.1` 两源都拉不到；验证前预置 fixed 版本 fixture/本地 tgz，记录中注明“版本锚点 fixture”，不要让模型现场反复 npm。
6. **仿真 ≠ 真实环境**：Linux 容器是 `php:8.2.36-apache` 仿真、Windows stub 是 HTTP 夹具；只能验证脚本渠道，不能证明真实环境可增补。商业闭源且无法真实部署 → 扫描不增补。
7. **Linux-only 产品不造 Windows 脚本**：MiCollab/Xen Orchestra 官方只支持 Linux；只交 `linux/vuls.py`，Windows N/A。
8. **任务状态误标 done**：`subscribe` 可选跳过时曾把 task 置 done，但 `scan_envverify` 仍 running；收尾前必须检查所有非可选步骤。
9. **过程文件 ≠ 产物**：`过程/p1..p43` 不应登记 artifacts；dpi_deploy 缺 pcap/复测指令/复现报告应 failed。
