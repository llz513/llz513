# 环境部署手册（实战沉淀）

> 适用：应急漏洞开发 / 扫描脚本开发 的「漏洞环境部署及复现」步。最近更新 2026-11-25。

## 零、铁律：先探测，再决定部署方式

任何部署动作之前先跑探测，按结果三选一，**禁止无脑全量部署**：

| decision | 判据 | 动作 |
|---|---|---|
| **reuse** | 目标上已有对应容器/目录 | 只做连通 + 版本确认 + 增量验证；**禁止**重新 `docker run`、重装依赖 |
| **incremental** | 主机可达但缺容器 | 只补起容器/解包 |
| **full** | 不可达或探测失败 | 才做完整部署 |

> 2026-11-25 教训：某次扫描任务的「部署环境」步跑了 70+ 分钟，全部耗在重复拉容器与重装依赖上。探测脚本：`launcher/scripts/scan_env_probe.py`。

## 一、Linux 靶机（10.22.16.81）

| 项 | 值 |
|---|---|
| 登录 | `ssh root@10.22.16.81`（免密） |
| Agent python | `/opt/cloudone_agent/sdcc/bin/sdpython` |
| 扫描脚本标准落点 | `/root/vuln-scan/scripts/vuls.py` |
| 传文件 | `scp` 偶发超时 → 改用 `ssh "cat > /path"` 管道写，稳定 |

```bash
# 一键复核（脚本已在标准路径时）
ssh root@10.22.16.81 "/opt/cloudone_agent/sdcc/bin/sdpython /root/vuln-scan/scripts/vuls.py"
```

## 二、Windows 靶机（10.22.16.83）——WinRM 通道

**这是最容易被卡住的一环，照下面做，别自己摸。**

| 项 | 值 |
|---|---|
| 通道 | WinRM **NTLM via pywinrm**：`http://10.22.16.83:5985/wsman`，`administrator/1qaz@WSX` |
| 为什么不用 PSSession | 非域环境 + 当前 shell 非管理员 → `New-PSSession` 报「需 HTTPS/TrustedHosts」，且 `Set-Item WSMan:\...` 被拒绝。**不要试图改 TrustedHosts** |
| 传文件 | 单命令有长度上限（大 base64 报「文件名或扩展名太长」）→ **gzip 压缩 + base64 每 2400 字符分块追加写**，远端 GZipStream 解压。12.6KB 文件约 12 秒 |
| Agent python | `C:\Program Files (x86)\AsiaInfo Security\CloudOne Agent\SafeDogUpdateCenter\python.exe`（3.3.5） |
| 环境变量 | `$env:SD_PLUGIN_DIR = "<同上目录>\plugin\sdcommon"` |
| 脚本标准落点 | `C:\vuln-scan\scripts\vuls.py` |

**真实截图（必须有，不是可选）**：

1. 备份一台有交互式会话的机器前提：`query user` 能看到 `Active` 的 RDP 会话（83 上是 SessionId=2，explorer 在跑）。
2. 用 `schtasks /create ... /it`（interactive only）在**用户会话里**开可见控制台跑脚本，窗口标题带上 CVE，便于截图辨识。
3. 截图任务必须 `powershell -WindowStyle Hidden`，**否则截图脚本自己的窗口会把被测控制台盖住**（2026-11-25 踩过）。
4. 截图后 base64 回传 PNG，落地到产物目录。

现成脚本：`launcher/scripts/win_channel.py`（上传/执行）、`launcher/scripts/win_selftest_shot.py`（实跑+截图+回传）。

```powershell
# 一键复核（Windows，管理员 PowerShell）
$env:SD_PLUGIN_DIR="C:\Program Files (x86)\AsiaInfo Security\CloudOne Agent\SafeDogUpdateCenter\plugin\sdcommon"; & "C:\Program Files (x86)\AsiaInfo Security\CloudOne Agent\SafeDogUpdateCenter\python.exe" C:\vuln-scan\scripts\vuls.py
```

## 三、抓包：复现阶段就要拿到 pcap

> **2026-11-26 新增（CVE-2026-133303 实测）**：容器靶场里 `tcpdump -i any "tcp port <宿主端口>"` 会抓到 0 帧——
> iptables DNAT 已把目的端口改写成容器 80，且流量只走 `docker0`/`veth`（`lo` 上是空的）。
> 正解：`docker inspect` 取容器 IP，再 `tcpdump -i docker0 -U -s0 -w /root/<CVE>.<role>.pcap "tcp and host <容器IP>"`；
> 抓完必须验 `tcpdump -r` 帧数 > 0 且 `tcpdump -A -r` 能读出 `POST /...` 请求行。启停一律写 .sh 文件再 ssh 执行，别内联 `pkill -f`（会误杀 ssh 命令串）。

- 起 PoC **前**在靶机开抓：`tcpdump -i any -s0 -w /root/<CVE>.attack.pcap "tcp port <PORT>" &`
- 漏洞版跑完再跑修复版对照，单独抓 `<CVE>.fixed.pcap`，随后停抓
- 两个 pcap `scp` 回产物目录，并在 result.json 登记
- **判据**：`result.json` 里没有 pcap = 该步不算完成（下游整理/规则步会因缺上游包直接失败）
- **`traffic_pack.py` 的两个坑（2026-11-30 CVE-2026-133323 实证）**：
  ① `--src` 与 `--out` 同指一个目录且目录内已有 `attack.pcap` 时，它 `open(dst,'wb')` 先截断源文件 → **pcap 自我覆盖损坏**（报「非常规 pcap 头」）。正解：建临时目录只放一个 pcap 当 `--src`，`--out` 指产物目录。
  ② 它**递归**扫 `--src`，`过程/` 下的旧 pcap 会按「名字含 attack 优先、再按大小」被优先选中 → 跑前先清旧包。
  ③ 一次只出一侧摘要；fixed 侧摘要用临时目录单独跑一遍再改名成 `过程/pcap-summary-fixed.md`。

## 四、截图三条纪律（用户定）

1. 浏览器实访截图（Playwright 真浏览器，不是文本渲染）
2. 终端实机抓屏（远端真实桌面/控制台）
3. 服务端日志原文（容器日志或应用日志原文）
> 文本渲染图只算补充，**不能替代**上述真实截图；缺真实截图 ≠ done。

## 五、Python 内联命令的坑

- PowerShell 内联 Python 会被引号/`$`/`!`/三引号反复破坏 → **一律写成 .py 文件再执行**
- Python 打印中文到 Windows 控制台会被转成 GBK → 脚本头写 `sys.stdout.reconfigure(encoding='utf-8')`，否则调用方按 UTF-8 解码得到乱码（2026-11-25 tshark 输出箭头变 `??` 就是这个原因）

## 六、pcap 解析：先看 linktype，别默认以太网（2026-11-25 实证）

- **现象**：`traffic_pack.py` 处理 GeoServer CVE-2026-129242 的复现包（抓在 lo 回环）时输出「包数=153、请求数=0、明文=NO」——包明明在，却判成非明文。
- **根因**：pcap 全局头 **linktype=276（LINKTYPE_LINUX_SLL2）**，L2 头 20 字节且 protocol 在 0:2；脚本硬按以太网 14 字节偏移读 ethertype，永远取不到 0x0800 → 不剥 IPv4/TCP → 无载荷。
- **对策**：解析前读全局头 
etwork 字段（偏移 20:24）按 linktype 分派：1 以太网 / 113 SLL(16B, proto@14:16) / 276 SLL2(20B, proto@0:2) / 0·108 null(4B) / 101·228 raw IP。已修 `E:\AI-应急响应\launcher\scripts\traffic_pack.py`。
- **自检口径**：修完后「帧数 / HTTP 请求行数」必须与上游探测（scapy `rdpcap`）**逐项一致**，不一致即是解析没走到载荷，别当成"没流量"。
- **同类坑**：容器内 `tcpdump -i any` 抓出来的包多为 SLL2；scapy `rdpcap` 能自动处理，自写的精简解析器不能，切勿用自写解析器的 0 结果推翻 scapy 的结论。

## 七、DS 漏洞扫描发版环境（2026-11-26 实证）

- **工具包路径**：`E:\AI-应急响应\发版\漏洞扫描-发版\tools`（SKILL.md 里写的 `E:\AI-应急响应\发版\漏洞扫描\tools` 不存在；输入物在同级 `..\输入物\`）。venv 在 `%LOCALAPPDATA%\cloudeyes\venv`。
- **平台**：SMT/云眼同一台 `10.22.16.61`（SMT 端口 20443 用 cloud_admin，云眼 v3 用 cloud/ldyjld）。云眼接口一律要 `code` 头，否则返回登录页 HTML（表现为 `Expecting value: line 14 column 1`）。
- **会话存活期短**：`tools/config/session_tokens.json` 超过几天即失效，`run.ps1 --refresh-emergency` 会直接崩；先 `scripts\login.py` 再跑。
- **SMT 页面是无语义 UI 框架（.ui.modal / dialogDiv / alertDiv）**：用 `get_by_text(...).first` 极易命中描述单元格，必须用 `a[onclick*='函数名']` 定位并 `wait_for_selector('.ui.modal.dialogDiv.visible')`。
- **平台时间戳**比本机快约 8 小时（本机 17:51 → 平台显示 02:00 次日），写留证/文档时以平台显示为准并注明偏移，别当成时区错误去改环境。

## 2026-11-30 · 版本锚点取证的三个通道坑（CVE-2026-133303 步）

1. **现象**：`ssh ... "cat file" | Out-File -Encoding utf8 x.json` 落盘后 `json.load` 报
   `Unexpected UTF-8 BOM (decode using utf-8-sig)`，字节数 69→71。
   **根因**：PowerShell 5.1 `-Encoding utf8` 写 BOM，且 `-NoNewline` 丢掉行尾换行。
   **对策**：解析一律 `encoding='utf-8-sig'`；只做正则提取则不受影响（`search` 不吃 BOM 的亏）。
2. **现象**：把正则以 `\s` / `\.` 写进文件，落地后实际变成 `\\s`（多一层反斜杠），
   正则退化为匹配字面 `\s`，所有样本 100% MISS，肉眼看不出来。
   **对策**：版本/字面量正则统一用 `[ ]`、`[.]` 等价写法；写完必须 `repr()` 打印一次再跑回归。
3. **现象**：脚本里 `re.compile('"version"[ ]*:[ ]*[^"]*?(...')` 漏吃值的**开引号**，全 MISS。
   **对策**：JSON 值锚点必须显式写 `"key"[ ]*:[ ]*"` 三个引号位（key 两引号 + 值开引号）。
4. **现象**：靶场 `docker exec ... which rpm` 无输出后 ssh 会话挂住直到超时（PowerShell 侧串行等待）。
   **对策**：远程探测命令逐个 `ssh -n`（`-n` 关 stdin）或分多次执行，别把会失败的命令串在一条里。

## 2026-11-30 追加（CVE-2026-133323 · scan_deploy 双平台环境）
1. **现象**：`ssh root@host "docker inspect -f '{{.State.Status}}'"` 在 PowerShell 5.1 下被吃掉引号，报 `{{.State.Status}}: 未找到命令`，或直接 ParserError。
   **对策**：远端多行/含模板的脚本一律"本地写 .sh（UTF-8 无 BOM，LF）→ Get-Content -Raw | ssh host bash -s"，彻底绕开双层引号与 `{{ }}` 冲突。
2. **现象**：scan_env_probe.py --product micollab 探测**匹配不到**已有靶场容器（容器名是 cve133323-vuln/fixed，不含产品名）。
   **对策**：探测关键字用 CVE 数字段（133323），命中后再 docker exec cat /var/www/html/version.json 做确定性取证；禁止按产品名/镜像名猜。
3. **现象**：win_channel.py --run "<多行含双引号的 PowerShell>" 被 argparse 拆散成多个参数（unrecognized arguments）。
   **对策**：多行或含引号的脚本先落 .ps1 → --upload → --run "powershell -NoProfile -ExecutionPolicy Bypass -File <路径>"。
4. **可复用事实**：10.22.16.81 上 cve133323-vuln(19110/172.17.0.11) / cve133323-fixed(19111/172.17.0.12) 长期 Up，版本锚点 /var/www/html/version.json（10.3.0.18 / 10.3.0.19），组件锚点 /usr/local/bin/awv_admin_ctl；/etc/micollab-release、/usr/local/micollab/ **不存在**，勿硬编码。
5. **Windows 假锚点惯例**：C:\vuln-scan\micollab-lab\{vuln,fixed}\version.json（含 "version":"x.y.z.w"），用于 Windows 版 vuls.py 的 T1/T2 逻辑验证；不支持的产品在脚本头注释写明渠道 N/A 原因。
## 2026-11-30 扫描脚本实跑通道坑（CVE-2026-133303）
- **自写 base64 分块上传会静默丢块**：1800 字符/块写 `C:\vulscan-133303\vuls.py`，每块都回 ok，实际只落 8453/9803 字节，靶机 python 3.3 报 `SyntaxError: line 297` 而报错行号对不上本地 → 统一改用 `launcher\scripts\win_channel.py --upload`（gzip + size 校验），并核对返回里 `inflated.size` 与本地字节数（`size` 是 gz 后大小，别拿它比）。
- **cmd 里 `python x.py 2>&1 | powershell -Command "$input | Tee-Object ..."` 会吞掉子进程输出**：日志里只剩自己 echo 的标记行。改 `"%PY%" %S% > "%TEMP%\scan1.txt" 2>&1` + `type` 回显，日志与控制台同时可信。
- **10.22.16.83 Agent python 是 3.3.5**：无 f-string、无 `subprocess.run`、`imp/load_source` 可用（渠道级调试用它最省事）；`wsl -l -q` 输出 UTF-16LE，需按 BOM 探测解码。
- **10.22.16.83 无 OpenSSH 客户端、无 WSL**（`where ssh`/`where wsl` 均空）→ Windows 侧截图只能用 schtasks /it + CopyFromScreen；Linux 侧终端截图在 10.22.16.81 用 `Xvfb :97` + `xterm -T <唯一标题>` + `xwininfo -root -tree` 取窗口 id + `import -window <id>`（先 pkill 旧 Xvfb）。
- **截图内容可自校验**：用 `Windows.Media.Ocr`（PowerShell + `AsTask` 泛型反射）离线 OCR 截图，确认画面里确实是命令+命中行，避免截到空窗口当成证据。

## 2026-11-30 追加（CVE-2026-133323 · scan_envverify 双侧实测通道坑）
1. **`win_channel.py --run` 里禁止写 `$_` / `$?`**：PowerShell 先本地解析，反斜杠 `\$` 无效（实测报 `\.FullName: 不是 cmdlet`）。多行或带 `$` 的校验逻辑一律落 `.ps1` → `--upload` → `--run "powershell -NoProfile -ExecutionPolicy Bypass -File <路径>"`。
2. **ssh 单引号串里含管道符会被二次拆词**：远程要 grep 时把脚本 scp 上去再 `bash` 执行，别在 ssh 参数里拼管道（实测报 `10.3.0: 未找到命令`）。
3. **交互会话截图三坑（10.22.16.83）**：①桌面常有 Explorer wwwroot 窗口遮挡控制台 → 启动器 bat 用 `start "" /max cmd /k <work.bat>` 最大化；②截图任务首次常 `size=0`（会话竞态）→ 重跑一次即可；③**落盘前必须校验 size>0**，否则会把 0 字节 PNG 当证据（本步踩过，已覆盖修复）。
4. **Windows T2 反证不能只改 `version.json`**：同目录还有 `release` 锚点（`MiCollab Release 10.3.0.18`），只改名 json 仍会命中；正确做法是把整个 `vuln` 目录移出扫描根（`C:\win-hold-133323`），脚本返回后**立即**移回并复核还原。
5. **截图自证用 Linux 侧 tesseract 最省事**：`scp` PNG 到 10.22.16.81 → `tesseract /tmp/x.png /tmp/ocr` → `cat /tmp/ocr.txt`；本机 Windows 无 tesseract。
6. **可复用事实**：10.22.16.81 两容器长期 Up（19110/19111，锚点 10.3.0.18 / 10.3.0.19）；sdpython 3.6.13 在 `/opt/cloudone_agent/sdcc/bin/sdpython`，插件目录 `.../CommTask/sdcommon`；Windows 执行器 python 3.3.5，锚点 `C:\vuln-scan\micollab-lab\{vuln,fixed}`。

## 2026-11-30 追加（CVE-2026-133469 路 Xen Orchestra 双态实验）
1. **同一棵源码树跑 vuln/fixed 两态**：不要拷贝 1.5G 树（磁盘常只剩几个 G）。做法：`dist-vuln` / `dist-fixed` 两份 dist（各 5.1M），固定侧用 `-v <dist-fixed>:/src/<tree>/packages/xo-server/dist` 单目录覆盖挂载。
2. **覆盖挂载目标路径极易写错**：容器内 `/src` 挂的是宿主 `.../src`，真实工作目录是 `/src/<tree>/packages/xo-server`；把目标写成 `/src/<tree>/...` 之外的嵌套路径会在**真树里**生成垃圾目录 `<tree>/<tree>/packages/xo-server/dist`，症状是容器里 `dist` 为空、`Cannot find module .../dist/cli.mjs`。报错先 `ls` 容器内路径。
3. **node:22-slim 缺 libfuse.so.2**：xo-server 启动即崩（fuse-native）。`docker cp` 从已有容器拷 `/lib/x86_64-linux-gnu/libfuse.so.2.9.9` + `ln -sf libfuse.so.2` 即可，不要 apt（慢且可能无网）。
4. **babel 编译依赖 git**：`packages/xo-server/.babelrc.cjs` 调 `git rev-parse --short HEAD`，node:22-slim 无 git → 放一个 `/root/cve-2026-133469/bin/git`（`echo 7244027`）挂进 PATH 即可编译，不必装 git。
5. **容器内没 tcpdump 时改宿主机抓**：`tcpdump -i docker0 -U -s0 -w x.pcap "tcp and host <容器IP>"`；`docker cp` 二进制到 `/lib/x86_64-linux-gnu` 因 usrmerge 不落地（拷贝成功但 ls 不到）。
6. **起抓包前必须清旧进程/旧文件**：残留 `tcpdump -i any ...` 会继续写旧 pcap，表现为"新包只有几十字节"。
7. **每实例独立 redis**：`docker run --network container:<xo容器> redis-server`，配 `localhost:6379`；两侧 user_id 不同，播种 token 必须指向本侧 user，否则"合法 token 对照"会 401 误判。
8. **PowerShell 5.1 传参纪律（复发）**：`ssh host "ls \/..."` 里 ```` 会被本地吞掉；含中文的 py/sh 用 `[Convert]::ToBase64String` 上传 + `base64 -d` 落地并比对 md5；脚本先落 `.sh`（LF、去 BOM）再 `bash -s`。
9. **容器内无 `pkill`**（node:22-slim / slim 系镜像）：`docker exec <c> pkill -f tcpdump` 直接 `executable file not found`，抓包停不下来。改 `for p in $(docker exec <c> ls /proc | grep -E '^[0-9]+); do docker exec <c> sh -c "tr '\000' ' ' < /proc/$p/cmdline | grep -q tcpdump" && docker exec <c> kill $p; done`。
10. **本地 artifacts 目录可能被外部清空**（2026-11-30 实测，任务目录整个消失）：所有靶机侧证据先落 `/root/<cve>/` 或 `/root/capNNNN/`，`scp` 回传只是拷贝，丢了能秒级重建；别把唯一副本放在本地任务目录里。

## 2026-11-30 追加（CVE-2026-116779 · FreeSWITCH 双态镜像 / SIP 抓包 / 截图坑）

1. **镜像站实测**：靶机 10.22.16.81 上 `github.com`、`codeload.github.com` **不通**；`raw.githubusercontent.com`、`cdn.jsdelivr.net`、`api.github.com` **可达**（拉源码核验优先走 jsdelivr：`https://cdn.jsdelivr.net/gh/signalwire/freeswitch@v1.10.12/<path>`）；`files.freeswitch.org` 只有 ≤1.8.7 老包（1.10.x 不在那）。docker 镜像站 `docker.1ms.run` / `docker.m.daocloud.io` 都能 pull。
2. **`safarov/freeswitch` tag 真相**：tags = 1.10.1/1.10.2/1.10.3/**1.10.12**/**1.11.3**/…，而 **`latest` = 1.11.3（已修复）**。同一个仓库里 `1.10.12`(漏洞) + `latest`(修复) 天然构成双态，不用自编译。查 tag：`curl -s https://docker.1ms.run/v2/safarov/freeswitch/tags/list`。
3. **该镜像 rootfs 没有 bash**（busybox 只有 `sh`）：`docker run --entrypoint /bin/bash` 报 `exec: "/bin/bash": no such file`；一律 `--entrypoint /bin/sh`。FreeSWITCH 二进制在 `PATH` 里（`freeswitch -version`、`fs_cli` 均可用）。
4. **镜像 `event_socket` 绑 `::`**：容器内 IPv6 不可用 → `mod_event_socket.c:2960 Cannot get information about IP address ::`，`fs_cli` 连不上，拿不到 `sofia status`。修法：写一份 `event_socket.conf.xml`（`listen-ip=0.0.0.0`）挂到 **`/usr/share/freeswitch/conf/vanilla/autoload_configs/`**。挂 `/etc/freeswitch/...` **无效**——入口脚本启动时把 `/etc/freeswitch` 建成指向 `vanilla` 的软链，会把挂载点盖掉。同理改 sip profile 要挂 `/usr/share/freeswitch/conf/vanilla/sip_profiles/external.xml`。
5. **FreeSWITCH 1.10.x 的 MESSAGE 默认要认证**：`PFLAG_AUTH_MESSAGES` 默认开 → 未带凭据的 MESSAGE 先吃 `407 Proxy Authentication Required`（realm=auto_to 里的 domain）。镜像 `vars.xml` 还额外设了 `internal_auth_calls=true`，internal profile 必 407。要复现"未认证 chat proto 注入"，必须给目标 profile 加 `<param name="disable-auth-messages" value="true"/>`（或让来源 IP 命中 ACL）。**看到 407 别判"不可利用"**，那是策略不是补丁。
6. **docker-proxy 会让宿主端口≠容器端口**：`-p 15060:5080` 时宿主 `ss` 显示 `0.0.0.0:15060`，容器内是 5080。抓包过滤写宿主端口（`tcpdump -i any -s0 -w x.pcap "tcp port 15060"`），SIP 明文请求 400+ B 单段可判，客户端侧（lo）就够。
7. **`pkill -f "Xvfb :97"` 会自杀**：ssh 执行的命令行里包含同一串，pkill 把自己那个 `bash -c` 也匹配掉（表现为 ssh 返回码 1、后面的命令没跑）。一律 `pkill -x Xvfb` / `pkill -x xterm`，或用脚本文件执行。
8. **`launcher/scripts/linux_term_shot.py` 在本机会卡满 180s**（卡在 `import -window`）。稳妥做法：`Xvfb :98` + `xterm -T <唯一标题> -e bash -lc "…"` → `xwininfo -root -tree | grep -F <标题>` 取 WID → `xwd -silent -id $WID -out x.xwd && convert x.xwd out.png`。截图内容自校验用靶机 `tesseract out.png /tmp/ocr`。
9. **`traffic_pack.py` 是 HTTP 口径**：对纯 SIP pcap 输出「包数 20 / 请求行 0 / 明文 NO」，这是口径不匹配而非抓包失败。原始输出留 `过程/traffic_pack-raw/`，另写 SIP 版 `pcap-summary.md` / `DPI-特征.md` 补正。
10. **残留容器别乱动**：`docker ps --filter name=cve116779` 里出现过 `cve116779-ni0g-vuln/fixed`（他人或上轮实例，端口 19570-19592），本次未触碰；新起实例用独立名字+独立端口，避免 5080/5060 冲突排查困难。

## 2026-11-30 追加（CVE-2026-116779 FreeSWITCH 双版本靶场 · run ni0g）
1. **同一 CVE 两个 worker 并发部署会互相踩容器名**：另一个 worker 也建 `cve116779-vuln`，我的 `docker rm -f` / `docker run` 与它交替执行，结果 `docker ps` 看到的是**别人的容器**（端口映射 15060/18121、日志里 `New FreeSwitch password set to 'xxx'` 说明没吃到我的 conf 挂载），而我的容器已消失（`no such object`）。→ 容器名/目录/端口一律带 run-id：`cve116779-ni0g-{vuln,fixed}`、`/root/cve116779-ni0g`、1957x/1959x/182xx。
2. **`traffic_pack.py --src` 与 `--out` 同目录会把 `attack.pcap` 自己覆盖成 0 字节**：它按「文件名含 attack」优先挑源，挑中的就是上轮产物 → `open(src)` + `open(dst,'wb')` 同文件先截断。→ 源 pcap 先拷到临时目录，再 `--src 临时目录 --out 产物目录`；跑完核对 `attack.pcap` 与源 sha256 一致（空串 `e3b0c442…` 就是被清零）。
3. **safarov/freeswitch 镜像 entrypoint 只在 `/etc/freeswitch/freeswitch.xml` 不存在时才复制 conf 并把 `default_password` 随机化**（打印在 `docker logs`）。→ 想可预期就自己 `docker cp /usr/share/freeswitch/conf/vanilla` 落盘、改已知口令、挂 `/etc/freeswitch`。
4. **1.10.12 在容器内 `event_socket` 绑 `::` 失败**（`mod_event_socket.c:2960 Cannot get information about IP address ::`）→ `fs_cli -x` 全部 `Error Connecting`、healthcheck 一直 unhealthy（1.11.3 同样绑 `::` 却能起，别被版本差异误导）。→ 两套 conf 的 `autoload_configs/event_socket.conf.xml` 改 `listen-ip=127.0.0.1` 后 `docker restart` 即 healthy。
5. **PowerShell 5.1 对 UTF-8 脚本做 `Get-Content -Raw` + `-replace` + `Set-Content` 会把中文注释写成乱码**（本次毁掉一版 py，靠整篇重写才救回）。PS 里 `Get-Content` 默认不是 UTF-8；改文件用编辑工具，别用 PS 文本管道。
6. **ssh 里拼带引号/管道的长命令会二次拆词**（`bash: -c: 行 1: 寻找匹配的 '"' 时遇到了未预期的 EOF`）。→ 脚本先 `scp` 再 `bash /root/x.sh`；取事实也落脚本。
7. **Xvfb 截图要一次 Xvfb 连拍多张**：每张都 `pkill Xvfb` 再起，会出现第二张起 `X connection to :97 broken`、`import: unable to open X server`。→ 起一个 `Xvfb :97`，每张只重启 xterm，`import -window root`（整屏）比 `import -window <wid>` 稳，配 `tesseract` 自校验画面文字。
8. **可复用事实**：`cve116779-ni0g-vuln`(1.10.12, 172.17.0.3, 19570/19590/18211) / `cve116779-ni0g-fixed`(1.11.3, 172.17.0.4, 19572/19592/18212) 已 Up；conf 在 `/root/cve116779-ni0g/conf-{vuln,fixed}`；口令 `Cve116779Lab`（账号 1000）。抓包一律 `tcpdump -i docker0 ... "udp and host <容器IP> and port 5080"`。

## 2026-11-30 · FreeSWITCH Windows 靶机 MSI 部署（CVE-2026-116779）

**现象**：10.22.16.83 直下 files.freeswitch.org 的 126MB MSI，20 分钟只到 35MB；`msiexec` 报 1619（包打不开）。
**根因**：靶机外网出口实测仅 ~27KB/s（`curl --max-time 20 -w '%{speed_download}'` = 27,551 B/s）；中途中断留下残缺 MSI，
且 WinRM 会话断开后 `Net.WebClient.DownloadFile` 进程残留并持锁（再删报 "being used by another process"）。
**对策**：
1. 部署前先测出口带宽，慢就别指望在线装大包；
2. 走「高速机下载 → 拷到靶机 C:\vuln-scan\pkgs」或内网文件服务器，本机 sha256 直接核对；
3. 反向中继（开发机起 http.server 让靶机拉）**先 curl -I 探通**：10.22.16.83 → 10.28.194.124:8899 是 **exit 7 不通**（本机→靶机 ping 通不等于反向端口通）；
4. `win_channel.py --upload` 是 2400 base64 字符/块，≈1.8KB/块，**几十 MB 以上一律不用它传**（126MB≈7 万次 WinRM 调用）。
**首次出现**：2026-11-30

## 2026-11-30 · scan_env_probe.py 的 product 匹配盲区

**现象**：`--product freeswitch` 探针返回 `decision=incremental`（"无对应容器"），实际两套 freeswitch 容器都在跑且 healthy。
**根因**：探针用 `product in container_name`，而容器名是 `cve116779-<task>-vuln`，**不含组件名**；镜像字段才含 `freeswitch`。
**对策**：探针判定只作初筛；对 `incremental`/可疑结果必须 `docker exec <c> freeswitch -version` 取确定版本再定 reuse。
**首次出现**：2026-11-30

## 2026-11-30 · sdpy.tar.gz 部署：符号链接 + LD_LIBRARY_PATH 双坑

**现象**：`tar -xzf E:\AI-应急响应\vulscan-script\tools\sdpy.tar.gz -C /` 报 `无法 mkdir '/etc/sdcloudagent/...': 无效的跨设备链接`；解压到别的目录后给 sdpython 加 `LD_LIBRARY_PATH=…/libs/sdcommon`，扫描脚本里 `ls/find/grep/docker` 全部报 `version 'GLIBC_2.33' not found`，脚本静默输出 0 行（看起来“没装”，其实子进程全挂）。
**根因**：`/etc/sdcloudagent` 是符号链接，tar 无法穿透写；随包 `libs/sdcommon` 内含旧 `libc.so.6`，进 LD_LIBRARY_PATH 会污染所有子进程。
**对策**：解压到 `/root/sdpy` 这类普通目录，只设 `SD_PLUGIN_DIR=/root/sdpy/opt/cloudone_agent/sdcc/plugin/command/CommTask/sdcommon`（sdpython 自带 RPATH，不需 LD_LIBRARY_PATH）；脚本里不要写死 `/etc/sdcloudagent` 前缀。验证：`SD_PLUGIN_DIR=/nonexistent sdpython vuls.py` 仍应输出（内置 print_vul 兜底）。
**首次出现**：2026-11-30

## 2026-11-30 · Windows 靶机下 MSI：慢下载 / 1618 / 后台任务

**现象**：① 靶机 `Invoke-WebRequest -OutFile` 拉 126MB MSI，5 分钟文件仍 0 字节（内存缓冲）；② 后续 `msiexec /x`、`/i` 返回 **1618**“另一个安装正在进行”；③ WinRM 里 `Start-Process` 起的下载进程随 shell 关闭被杀。
**根因**：IWR 内存缓冲 + 上一次安装返回 **3010** 后残留 msiexec 进程 + WinRM 关闭 job object。
**对策**：① 开发机把 MSI scp 到同网段 Linux（10.22.16.81，33 秒/300MB），`python3 -m http.server 8000` 反代，靶机 `curl.exe` 拉取（131MB/4s、168MB/2s），MD5 双向核对；② 长任务一律 `schtasks /create … /run` 后台跑 + 轮询日志；③ 遇 1618 先 `Get-Process msiexec | Stop-Process -Force` 再重试；④ `msiexec /i … /qn /norestart` 返回 3010 视为安装成功（文件/注册表已落地），别当失败重装。
**首次出现**：2026-11-30（10.22.16.83 → 10.22.16.81:8000 反向可达，与 10.28.194.124:8899 相反，先 `Test-NetConnection -Port` 探通）


## 2026-12-15 · 共享靶机并发 docker pull 占满带宽（CVE-2026-42138 Dify 复现失败复盘）

**现象**：靶机 10.22.16.81 上 \postgres:15-alpine\ / edis:6-alpine\（合计 <500MB）拉取卡在 \Pulling fs layer\，4 次重试（11:38/11:47/11:54/12:03）全部超时，\docker compose up\ 起不来，dpi_deploy 整步判 failed。
**根因**：同机另一任务（cve41948）并发拉 dify-api:1.14.1 / ollama:0.20.2 / sglang v0.5.19 / v0.5.21 共 4 个大镜像，registry 带宽被打满；小镜像排队拿不到流。大镜像本身反而先拉完（dify-api 1.13.0 用 106 秒拉完 3.7GB 说明带宽并非一直满），**时序运气问题**。
**对策**：
1. 拉镜像前 \pgrep -af 'docker pull'\ 看靶机有没有别人在拉；≥2 个在跑就先备 compose/脚本，轮询等空档再拉；
2. 基础小镜像单独先拉完再 \compose up\（compose 并发拉会互相排队）；
3. \docker pull\ 一律包 \	imeout\（小 600s / 大 1800s），超时先查并发实况再下结论；
4. 环境记录里写明拉取时同机并发镜像清单——失败复盘时这就是根因证据；
5. 同机还有 \cve*\ 残留容器/镜像时别动（见 2026-11-30 条目），命名/端口继续用任务后缀隔离。
**首次出现**：2026-12-15（应急漏洞响应开发/CVE-2026-42138_20261215-110306-7149）
