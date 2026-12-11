# 扫描脚本编写手册（实战沉淀）

> 适用：漏洞扫描脚本开发（linux/vuls.py；Windows 仅产品原生支持时）。最近更新 2026-11-30。

## 一、检测逻辑：探测确认，不要按名字猜

**2026-11-25 真实缺陷**：某脚本用「容器名/镜像名含 `monailabel`」做预过滤，而靶场容器是 `v968-vuln`、镜像是 `cve-2026-133968-kit:0.8.5` —— 全被跳过，Linux 侧零检出。

正确做法：

```python
# 错：按名字猜
if "monailabel" not in (cname + " " + image).lower():
    continue

# 对：所有容器都探测，关键字只用于排序优先
score = 0 if re.search(r'monai|label', (cname+' '+image).lower()) else (1 if 'kit' in image.lower() else 2)
cands.sort(key=lambda x: x[0])
for _s, cid, cname, image in cands[:MAX_PROBE]:
    probe(cid)   # docker exec 探测 site-packages 下的 *.dist-info
```

要点：

1. 每个容器都探（上限 60 个），用 `dist-info` / 版本文件这种**确定性证据**判定
2. 名字匹配只降级为「优先探测顺序」
3. 探测失败才用镜像 tag 兜底
4. 主机侧同理：`FIND_DIRS` 覆盖 `/usr /opt /home /root /data /srv /var /app /lab /vuln-env`，用 `find` + 版本文件判据

## 二、平台结构（先判产品支持平台）

```
<CVE>/linux/vuls.py      # Linux：容器 + 主机（pip / 文件 / proc）——必有
<CVE>/windows/vuls.py    # 仅产品有 Windows 原生安装形态时才产出
```

- **Linux-only 产品**（MiCollab、Xen Orchestra 等，官方只有 Debian/源码/Docker）：只交 `linux/vuls.py`，禁止造 Windows 脚本，不要求 Windows 截图；自测记录写“Windows N/A：产品仅 Linux”。
- 给 Linux-only 产品造 Windows 脚本 = 不合格。

- 有 Windows 原生形态时，两侧各自能独立跑、独立出结论；Linux-only 只验 Linux
- 输出一行一条：`<组件> <CVE> <脚本名> {'version': 'x.y.z', 'app_path': '...'}`
- 无检出 → 空输出（不要打印 "not found" 干扰解析）

## 三、验证三态（缺一即 failed）

| 态 | 要求 |
|---|---|
| vuln 侧 | 检出漏洞版本（真实输出） |
| patch 侧 | 不得检出（阴性对照） |
| 环境恢复 | 服务重新可达（curl 探针 200/302） |

每态都要有**原始输出 TXT + 真实截图 PNG**，并且把一键复核命令写在复核文档最前面。

## 四、复核文档写法（用户定）

文档第一屏就放**可直接粘贴的复核命令**，按产品实际平台：

```bash
# Linux-only 产品（MiCollab、Xen Orchestra 等）只写这一条
sdpython /root/vulscan-<cve>/vuls.py
```

```powershell
# 仅产品有 Windows 原生安装形态时才写
$env:SD_PLUGIN_DIR="C:\Program Files (x86)\AsiaInfo Security\CloudOne Agent\SafeDogUpdateCenter\plugin\sdcommon"
& "C:\Program Files (x86)\AsiaInfo Security\CloudOne Agent\SafeDogUpdateCenter\python.exe" C:\vuln-scan\scripts\vuls.py
```

- Linux 命令用 `sdpython ...`，不要包 `ssh/env` 前缀；输出原样贴命中行。
- Windows 单跑 `vuls.py` 若依赖本地夹具端点，必须把“先起夹具”写在命令上方；否则无输出不是脚本失败。
- Linux-only 产品写“Windows N/A：产品仅 Linux”，不要求 Windows 截图。

> 目的：任何人拿到文档 30 秒内能独立复核，不用看前面几十页过程。
