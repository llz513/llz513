# 验证与复测 Playbook

## 〇、部署优先级（P2 强制，2026-11-13 修订：速度优先）

**最快部署方式优先**，不再以固定主机为优先级。基准主机（可达性/执行器齐备，兜底用）：

| 平台 | 优先级 1 | 优先级 2 | 优先级 3 |
|---|---|---|---|
| Linux | 10.22.16.81 | 192.168.70.132 | 192.168.70.133 |
| Windows | 10.22.16.83 | 192.168.70.145 | 本地宿主机（必须用户显式确认） |

按序选择，不可达/资源不足再降级并记录原因。验证必须真实环境（真实安装的受影响版本），
假环境只做逻辑预验证。

**真执行器可迁移（2026-11-13 实测双平台通过）**：带真 print_vul 的验证环境可随身带走——
- Linux：`tools/sdpy.tar.gz`（49MB），目标机 `sudo tar xzf sdpy.tar.gz -C /` 后
  `sudo env SD_PLUGIN_DIR=/opt/cloudone_agent/sdcc/plugin/command/CommTask/sdcommon /opt/cloudone_agent/sdcc/bin/sdpython vuls.py`；
- Windows：`tools/sdpy_win.zip`（15.9MB），解压后 `set SD_PLUGIN_DIR=<dir>\plugin\sdcommon`
  再 `<dir>\python.exe vuls.py`（python 3.3.5，注意脚本兼容性）。
任一主机只要有网+docker/运行时，5 分钟内可具备与 81/83 完全一致的验证能力。

## 一、远程执行通道决策树（Windows 目标）

```
5985 WinRM 通? ──是── 域内/已配 TrustedHosts? ──是── Invoke-Command
   │                      │
   否                     否(且本机非管理员)
   │                      │
   └──── 135 DCOM 通? ──是── WMI/DCOM 通道（本 playbook 默认）:
   │         Invoke-WmiMethod Win32_Process.Create + powershell -EncodedCommand
   │         输出回传: 远程写注册表 base64 → 本地 StdRegProv 读取
   │         文件传输: base64 分块 echo + certutil -decode
   └── RDP/其他: 转人工指令（见末节模板）
```

现成辅助脚本：`E:\AI-应急响应\vulscan-script\scripts\remote-wmi.ps1`（Invoke-Remote83 /
Read-RemoteReg83 / Write-RemoteReg83 / Run-Python83 四件套，改 IP/凭证即复用）。

## 二、执行器速查

| 平台 | 命令 |
|---|---|
| Linux 扫描验证 | `sudo /usr/bin/sdpython <script.py>` |
| Linux 真实 print_vul | `sudo env SD_PLUGIN_DIR=<agent>/plugin/command/CommTask/sdcommon /usr/bin/sdpython <script.py>` |
| Windows 本地 | `& 'C:\Program Files (x86)\AsiaInfo Security\CloudOne Agent\SafeDogUpdateCenter\python.exe' <script.py>` |
| Windows 远程 | remote-wmi.ps1 的 `Run-Python83 -PyScript <远端路径> -Tag <标签>` |

## 三、T 矩阵验证流程

1. 构造 T1（受影响版）→ 跑 → 必须检出且 app_path/version 正确；
2. 改锚文件为修复版（T2）→ 必须无输出；
3. 改锚文件为区间下限（T3）→ 必须检出；
4. 删除环境（T4）→ 必须无输出；
5. **真环境至少跑一次 T1**（进程渠道唯一覆盖机会）；容器渠道有镜像时同样至少一次。

## 四、手工复测指令模板（交付用户用）

```powershell
# === 1. 构造假 {软件} 环境（{锚点三要素}，缺一不可）===
New-Item -ItemType Directory -Force C:\{app}-test\{标志目录A}, C:\{app}-test\{标志目录B} | Out-Null
Set-Content -Path C:\{app}-test\{锚文件} -Value ' {受影响版本}'

# === 2. 正向检出（{受影响版本}，应检出）===
& '{python路径}' {脚本路径}
# 预期: {app} {CVE} {脚本名} {'version': '...', 'app_path': 'Host_File:...'}

# === 3. 反向验证（{修复版本}，应无输出）===
Set-Content -Path C:\{app}-test\{锚文件} -Value ' {修复版本}'
& '{python路径}' {脚本路径}

# === 4. 边界验证（{区间下限}，应检出）===
Set-Content -Path C:\{app}-test\{锚文件} -Value ' {区间下限}'
& '{python路径}' {脚本路径}

# === 5. 清理 + 最终负例 ===
Remove-Item -Recurse -Force C:\{app}-test
& '{python路径}' {脚本路径}
# 预期: 无输出
```

Linux 版同构（mkdir -p + echo + sudo sdpython）。

## 五、验证记录模板（归档用）

```
CVE: {id}  脚本: {路径}
部署: {主机IP}（{系统}），部署方式与逐条命令见 复现复核文档.md / 环境知识库.md
Linux:   主机 {ip} 真环境 T1✓ / T2✓ / T3✓ / T4✓  执行器 {sdpython}  日期 {}
Windows: 主机 {ip} 真环境 T1✓ / T2✓ / 假环境 T3✓T4✓   执行器 {agent python}  日期 {}
备注: {真环境版本、部署方式、遗留物}
```

## 六、复现复核文档模板（P4.5，环境保留期内交付用户人工复核）

```markdown
# {编号} 复现复核
- 主机：{IP}（{平台} {系统版本}）；连接方式：{RDP/SSH/远程执行通道}；凭证位置：{描述，不落明文或标敏感}
- 环境状态：{软件} {受影响版本} 已安装/运行中（安装路径、端口、启动命令）
## 复核步骤
1. {逐步指令：如何跑扫描脚本（执行器命令原文）}
2. {预期输出原文（检出：app_path/version）}
3. {可选：升级修复版后再跑 → 预期无输出}
## 复核结论
- [ ] 用户确认无误 → 进入 P5 归档 + P6 释放
```

## 七、环境释放清单（P6，用户确认后执行并逐条记录）

```markdown
- [ ] 停止服务/进程：{命令}
- [ ] 删除安装目录：{路径}
- [ ] 清理注册表/计划任务/测试账号：{明细}
- [ ] 回收上传的脚本/日志/安装包：{路径}
- [ ] 磁盘复核：{释放空间}
```

## 八、环境知识库模板（P6，每个部署过的环境一份，供 AI 复用）

```markdown
# {软件} {版本} 环境知识库（{日期}，{编号}）
- 主机/系统/规格：
- 获取方式（安装包来源/下载链接/版本选择）：
- 部署步骤（逐条命令，含依赖）：
- 安装路径 / 启动停止命令 / 端口：
- 版本锚点实测格式（原文样例）：
- 凭证（标敏感）：
- 本次踩坑与对策（链接 E:\AI-应急响应\vuln-kb\pitfalls\*.md 条目号）：
```
