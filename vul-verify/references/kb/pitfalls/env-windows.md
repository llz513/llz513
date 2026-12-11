# 环境部署坑清单 — Windows 侧

新坑按格式追加：现象 / 根因 / 对策 / 首次出现。Linux 侧见同目录 env-linux.md。

1. **WinRM 非域+IP 被拒**（TrustedHosts 需管理员）→ 改走 135 端口 WMI/DCOM：
   `Get-WmiObject/Invoke-WmiMethod -Credential`；远程执行用 Win32_Process.Create +
   `powershell -EncodedCommand`（base64 免引号地狱）。/ 2026-11-11
2. **WMI 通道无 stdout 回传** → 远程脚本写注册表值（base64），本地 StdRegProv
   `Invoke-WmiMethod GetStringValue` 读回。/ 2026-11-11
3. **PowerShell 转义**（`\$` 不是 PS 转义符！）→ 外嵌双引号字符串时 `$` 前必须用反引号 `` ` ``；
   简单方案：远程 ScriptText 用单引号本地字符串。/ 2026-11-11
4. **PS 5.1 无 -SkipCertificateCheck**（Server 2019）→ https 健康检查用 `curl.exe -sk`。/ 2026-11-11
5. **大文件传输**（WMI 通道）→ 本地 base64 分块（≤3KB/块）逐块 Add-Content，远端 certutil -decode。/ 2026-11-11
6. **Select-String -Quiet 假报**（包 @() 后 .Count 恒 1）→ 直接取布尔值，不要包数组。/ 2026-11-11
7. **IWR 大文件慢** → `$ProgressPreference='SilentlyContinue'` + `-UseBasicParsing` + 充足 TimeoutSec。/ 2026-11-11
8. **VMware VM 内跑 WSL2 需嵌套虚拟化** → VMX 加 `vhv.enable="TRUE"` + `hypervisor.cpuid.v0="FALSE"`
   （先关机再改），否则 `wsl --set-version 2` 报「请启用虚拟机平台 Windows 功能」。/ 2026-11-13
9. **Alpine 发行版内 dockerd 网络失败**（nf_tables: DOCKER-ISOLATION-STAGE-1 RULE_APPEND failed）→
   `dockerd --iptables=false --ip6tables=false` + compose 用 `network_mode: host` 绕过；
   只影响端口映射/桥接，检测与运行不受影响。/ 2026-11-13
10. **docker.io 国内拉取超时** → WSL 内 `/etc/docker/daemon.json` 配 registry-mirrors
    （docker.m.daocloud.io / docker.1ms.run / dockerproxy.com），注意经 cmd echo 写 JSON 会被
    吃引号，必须在 VM 内用 PowerShell [IO.File]::WriteAllText 写。/ 2026-11-13
11. **宿主机访问 VM 的 SMB 会话静默过期** → 一段时间后写文件挂起且无报错（读仍正常）。
    对策：每操作前重 `net use`，写后立即 `Test-Path` 验证；.NET WriteAllText 挂起时改用
    cmd echo/copy；被挂句柄锁住的文件名弃用换新名。vmrun guest ops 在该 VM 上整体卡死不可用，
    RDP 自动登录（cmdkey+.rdp）有时会卡在交互提示，需人工点一下。/ 2026-11-13
12. **`/sc once /st 23:59` 占位任务到点必触发**（重创最深的一次）→ 手动跑过不算数，触发器
    仍在：2026-11-12 晚 23:59 全部占位任务集中触发，`wsl_setup4.ps1` 的 Remove-Item 删掉了
    WSL 发行版 vhdx（环境全毁），`downvm` 同时把关机 VM。对策：占位任务用完立即
    `schtasks /delete`；或占位时间写成过去时点；交互型任务用无 `<Triggers>` 的 XML 注册
    （无触发器不会定时跑）。/ 2026-11-13
13. **Compress-Archive 遇锁文件整体失败**（agent 正在运行的 Lib 被占）→ 改用
    System.IO.Compression.ZipFile 逐文件 `[IO.File]::Open(f,'Open','Read','ReadWrite')` 打。/ 2026-11-13
14. **SMB 不通时的文件摆渡**（83 只有 135 通）→ 目标机起 `python.exe -m http.server 8000`
    （Win32_Process.Create 直接拉，勿用等退出的包装函数）+ netsh 临时放行端口，宿主机
    curl.exe 下载，用完杀进程删规则。/ 2026-11-13
15. **靶机无 Python 的快速布置**（145 实测）→ 宿主从华为云镜像下 `python-3.11.9-amd64.exe`
    （mirrors.huaweicloud.com/python/，25MB 秒下），SMB 拷入后 schtasks `/ru SYSTEM` 跑
    `/quiet InstallAllUsers=1 PrependPath=0 TargetDir=C:\Python311`，约 2 分钟装好；
    pip 装包走阿里源 + 后台任务。/ 2026-11-18
16. **schtasks 远程执行身份** → `/ru SYSTEM` 最稳：不带 /ru 时任务对未登录用户不执行
    （Last Result 267011=从未运行）；`/ru <普通账号> /rp` 远程创建报「账户名与安全标识
    无映射」。/ 2026-11-18

17. **135 WMI/DCOM 是 83 的唯一可靠通道（WinRM 也不行）** → 10.22.16.83 上
    `Invoke-Command -Authentication Negotiate` 报 `0x8009030e A specified logon session
    does not exist`（非域 + IP 目标）；改用 `Invoke-WmiMethod Win32_Process.Create` +
    `powershell -EncodedCommand` 执行，输出/文件用注册表 base64 分块摆渡。
    现成实现：`artifacts/12-scan_deploy/scripts/wmi-exec.ps1`。 / 2026-11-24
18. **StdRegProv 必须用 Invoke-WmiMethod** → `Get-WmiObject -Namespace root\default
    -Class StdRegProv` 返回 $null，随后 `.GetStringValue()` 报「不能对 Null 值表达式调用
    方法」；正确写法 `Invoke-WmiMethod -Namespace root\default -Class StdRegProv
    -Name GetStringValue -ArgumentList $HKLM,'SOFTWARE',$name`。 / 2026-11-24
19. **注册表回传计数别写成 int** → 远端 `Set-ItemProperty -Value $k`（int）落成 REG_DWORD，
    本地 `StdRegProv.GetStringValue` 读不到 → 必须 `([string]$k)`。 / 2026-11-24
20. **自写 .ps1 必须 UTF-8 带 BOM** → 无 BOM + 中文注释在 PS5.1（按 GBK 读）会报
    「意外的标记 ')'」「字符串缺少终止符」，整篇解析崩；写文件用
    `[IO.File]::WriteAllText($p,$t,(New-Object Text.UTF8Encoding $true))`。 / 2026-11-24
21. **无 SMB 的目标机别硬摆渡大文件** → 10.22.16.83 只开 135/3389/5985，445 关闭；
    15.9MB 的 sdpy_win.zip 经注册表分块 ≈2600 次 WMI 调用（不可行）。83 自带 agent
    python 3.3.5 + `plugin\command\CommTask\sdcommon` 插件，本身就是等价执行器，直接用。 / 2026-11-24
22. **插件 pyc 是 python 3.3 magic** → 用目标机 python 3.13 跑带 `sd_vulcheck_util`
    的脚本必报 `ImportError: bad magic number`；真 print_vul 只能用 agent python 3.3.5，
    扫描脚本正文要 py3.3 兼容（禁 f-string / subprocess.run / pathlib）。 / 2026-11-24

23. **Send-RemoteFileCmd 的 ChunkChars 默认值撑爆命令行** → 默认 16000 base64 字符/块，
    16K 字符 UTF16 再 base64 后单条 -EncodedCommand 约 42K 字符 > 32K 上限，
    Win32_Process.Create 返回 8（Unknown failure，无更细信息）。上传 ~19KB 脚本时
    必须显式 `-ChunkChars 4000`（改后一次成功，bytes=18867，哈希与本地一致）。 / 2026-11-24
24. **˫���� here-string ��д"Ҫ����Զ�˵� PowerShell ����"��\$ ����ת��**��2026-11-25 ʵ�⣩��
    �� @" ... "@ ��д \.FullName / \Continue��$ �Ա����ؽ����� ��ɵ�ǰ�ܵ���������� 'probe'����
    Զ���յ����� \probe.FullName���� CommandNotFoundException / �������̡������÷����� ` $_ ` ת�壬
    ��ɴ�ܿ� ��| Select-Object -ExpandProperty FullName����
    ������������ .ps1 ������� BOM UTF-8 + ����·��/ע�ͣ�PS5.1 �� GBK �����������= �� 20 �����������ű�һ�ɴ� ASCII + ��Ӣ��·����


25. **Windows 自带 OpenSSH 7.7p1 不接受 ed25519 认证**（2026-11-26 实测）→ 本机用 id_ed25519 能免密登录，
    在 10.22.16.83 上 ssh -i id_ed25519 root@10.22.16.81 却 Permission denied (publickey)（服务端
    authorized_keys 内容/指纹完全一致）。改用 **RSA 3072** 即可通过。正确姿势：在 Linux 侧
    ssh-keygen -t rsa -b 3072 -N '' 生成（私钥不落第三方盘），ase64 -w0 回传后用
    win_channel.py --upload 落地 + icacls key /inheritance:r /grant:r Administrator:R 收紧权限，
    用完删 key 并从备份复原 authorized_keys。

26. **PowerShell 5.1 会先解析再交给 ssh.exe** → 远端命令里含 > < $() {{}} 时现象是
    RedirectionNotSupported / ash: 未预期的 EOF / {{.Status}} 未找到命令（内层双引号被吃掉）。
    对策：**凡复杂远端命令一律写成 .sh 文件 scp 上去再 ssh bash /root/x.sh**；简单查询避开
    {{}}、>、$()（例如 docker ps --filter name=xxx 用默认表格输出）。

27. **Linux 服务器无桌面时也要交「真实截图」的可行路径**（2026-11-26 实测）：Windows 靶机
    交互会话（schtasks /it，SessionId=2）开可见控制台跑 ssh -tt root@linux "bash /root/verify_shot.sh"，
    再在会话内 CopyFromScreen 抓屏回传。终端是真终端、截屏是真桌面，两边都真。
    抓屏图可用像素降采样（逐格取亮度映射字符）自检「深色控制台 + 多行浅色文本行」，防文本渲染冒充。
