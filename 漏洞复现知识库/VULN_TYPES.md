# 不同漏洞类型的复现套路

> 每类漏洞有标准的复现方式、RCE 难度和资源需求。按类型对号入座，选最短路径。

## 类型总览

| 类型 | 复现方式 | RCE 难度 | 资源 | 交付级别 |
|---|---|---|---|---|
| 内存破坏（整数下溢/UAF/堆溢出） | docker 漏洞环境 + 官方 exploit | 高（堆布局+ASLR+执行） | 大流量+特定环境 | L0 记账差分（主），L2 引用公开（辅） |
| 注入类（命令注入/SSTI/代码注入） | 目标应用 + 注入 payload | 低（payload 直接执行） | 轻量 | L1 命令执行（完整 RCE） |
| 反序列化（Java/PHP/Python/.NET） | 目标框架 + gadget 工具（ysoserial 等） | 中（gadget chain） | 中 | L1（完整 RCE） |
| SSRF | 目标代理端点 + 内网/OOB 请求 | 低-中 | 轻量 | L0/L1（数据泄露；RCE 需额外链） |
| 文件读取/上传 | 目标端点 + 路径穿越/恶意文件 | 低-中 | 轻量 | L0/L1（文件读/写；RCE 需 webshell/包含） |
| 协议类（IRC/HTTP2/自定义二进制） | 自定义协议 payload | 中（协议命令注入） | 中 | L1（协议命令 = 服务器权限 RCE） |
| 逻辑/未授权（越权/未授权访问） | 直接调敏感端点 | 低 | 轻量 | L1（直接 RCE 或敏感操作） |

## 一、内存破坏类（整数下溢 / UAF / 堆溢出 / 栈溢出）

**特征**：漏洞在内存操作（C/C++），触发后是内存泄露/崩溃，RCE 需要完整利用链（堆布局 + ASLR + 控制流劫持）。

**复现套路**：
1. **环境**：docker 漏洞版本镜像（官方 daocloud/hub 或自编译），对照修复版。
2. **PoC**：Rapid7 公开 exploit（首选）或官方 PoC。
3. **触发**：精确触发漏洞（越界/释放后使用/溢出）。
4. **L0 记账差分级**：漏洞版触发（崩溃/异常值/日志）vs 修复版拒绝——**证明根因**。
5. **L2 完整 RCE**：堆布局（heap spray）+ ASLR 绕过（内存泄露）+ 代码执行（ROP/shellcode/system）。

**资源与现实**：
- 完整 RCE 链需要**大量流量**（GiB 级堆喷）+ **特定环境**（如 glibc memcpy 的 AVX512/EVEX 路径）+ **时间**（分钟级）。
- **实验室策略**：L0 记账差分证明根因（快、可靠），L2 引用 Rapid7 公开复现记录（不作为本实验室宣称）。
- 例：CVE-2026-123007（NGINX）——L0 记账差分（越界 credit 接受/修复版拒绝）✅，L2 引用 Rapid7（119 GiB/166s）引用。

**工具**：docker、gdb（调内存）、Rapid7 exploit、pwndbg（堆分析）。

## 二、注入类（命令注入 / SSTI / 代码注入 / EL 注入）

**特征**：用户输入进入命令/模板/代码执行点，payload 直接执行命令。

**复现套路**：
1. **环境**：目标应用（docker 或本地起服务）。
2. **PoC**：官方/GHSA 给的 payload（首选），或自构造（`{{7*7}}`/`;id`/`${...}`）。
3. **执行**：payload 直接命令执行（`id`/`whoami`/`execSync('id')`）。
4. **L1 完整 RCE**：命令输出（`uid=...`）即完整 RCE 证据。

**特点**：**RCE 轻量**（payload 直接执行，不需堆喷）。L1 即完整 RCE。
- 例：CVE-2026-46442（Flowise NodeVM 逃逸）——payload `{"javascriptFunction": "...constructor.constructor...execSync('id')"}` 直接命令执行。

**工具**：curl/python 请求、ysoserial（Java）、tplmap（SSTI）。

## 三、反序列化类（Java / PHP / Python / .NET）

**特征**：反序列化用户可控数据触发 gadget chain → RCE。

**复现套路**：
1. **环境**：目标框架（漏洞版本）。
2. **PoC**：ysoserial（Java）/ phpggc（PHP）生成 gadget payload。
3. **触发**：发送序列化 payload。
4. **L1**：gadget 执行命令（`id`/`touch /tmp/pwned`）。

**工具**：ysoserial、phpggc、ysomap。

## 四、SSRF 类

**特征**：服务端代理请求，攻击者控制目标 URL → 内网探测/云元数据/数据泄露。

**复现套路**：
1. **环境**：目标代理端点。
2. **PoC**：`url=http://127.0.0.1` / `http://169.254.169.254` / OOB 域名。
3. **验证**：内网资源响应 / OOB 回连 / 云元数据泄露。

**RCE 边界**：SSRF 本身主要是数据泄露，RCE 需额外链（如 SSRF→内部 Redis→写文件）。
- 例：CVE-2026-54157（LobeHub webapi/proxy SSRF）。

## 五、文件读取/上传类

**特征**：任意文件读（路径穿越）或任意文件上传（webshell）。

**复现套路**：
1. **文件读取**：`?file=/etc/passwd` / `../../etc/passwd` → 读敏感文件。
2. **文件上传**：上传 webshell（.jsp/.php）→ 访问执行命令。

**RCE 边界**：文件读本身不是 RCE（需配合包含/webshell）；上传 webshell 即 RCE。
- 例：CVE-2026-48520（Langflow build_public_tmp 文件读取）。

## 六、协议类（IRC / HTTP2 / 自定义二进制）

**特征**：自定义协议缺陷（注入/解析错误/状态机错误）。

**复现套路**：
1. **环境**：协议服务端（docker 或靶机）。
2. **PoC**：自研协议 payload（理解协议后构造异常序列）。
3. **触发**：发送 payload，观察服务端行为（命令执行/异常响应/日志）。
4. **L1**：协议命令以服务器权限执行 = 协议级 RCE。

**特点**：**自研为主**（无现成 exploit），但协议命令注入可控即 RCE。
- 例：CVE-2026-114713（UnrealIRCd）——自研 `@label=p\nKILL...` 注入，以服务器权限 KILL = 完整复现。
- 例：CVE-2026-123007（HTTP/2）——协议帧序列操纵（WINDOW_UPDATE/RST_STREAM）。

**工具**：自定义脚本（python socket）、Wireshark/tcpdump（抓包）、协议文档。

## 七、逻辑/未授权类（越权 / 未授权访问）

**特征**：授权缺失（端点无鉴权/越权），直接调用即生效。

**复现套路**：
1. **环境**：目标应用。
2. **PoC**：直接调敏感端点（无凭证/低权限）。
3. **验证**：敏感操作成功（建终端/读数据/执行命令）。

**RCE**：未授权端点直接 RCE（如未授权终端 API → shell）。
- 例：CVE-2026-111057（Mercury /api/terminals 未授权 → 终端 shell）。

## 类型速查（复现时先查类型，再选套路）

| 漏洞特征关键词 | 类型 | 首选套路 |
|---|---|---|
| integer underflow / heap / UAF / overflow / corruption | 内存破坏 | docker + Rapid7，L0 记账差分 |
| command injection / code injection / RCE / SSTI / template | 注入 | 目标应用 + payload，L1 命令执行 |
| deserialization / unserialize / readObject / pickle | 反序列化 | ysoserial/phpggc gadget |
| SSRF / server-side request forgery / proxy / fetch url | SSRF | 内网/OOB 请求 |
| file read / path traversal / arbitrary file / upload | 文件操作 | 路径穿越 / webshell |
| IRC / HTTP2 / protocol / binary protocol / frame | 协议 | 自研协议 payload |
| missing authorization / unauthenticated / bypass auth / IDOR | 逻辑未授权 | 直接调敏感端点 |
