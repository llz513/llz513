# 环境部署坑清单 — Linux 侧

新坑按格式追加：现象 / 根因 / 对策 / 首次出现。Windows 侧见同目录 env-windows.md。

1. **gradle-wrapper.jar 缺失**（官方 zip 不带）→ 按 `gradle/wrapper/gradle-wrapper.properties`
   的 distributionUrl 版本号直接下载完整发行版，用其 `gradle` 命令绕过 wrapper。/ 2026-11-10
2. **下载源超时/截断**（archive.apache.org 慢）→ `curl -C -` 断点续传循环 + HEAD 取
   Content-Length 比对完整度；gradle 发行版走 mirrors.cloud.tencent.com / aliyun。/ 2026-11-10
3. **默认端口被占**（8080 docker-proxy）→ 部署前 `ss -ltn` 扫端口，OFBiz 改绑
   `framework/catalina/ofbiz-component.xml` 两处 8080→8088；8443 通常空闲优先用。/ 2026-11-10
4. **JRE 当 JDK 装**（openjdk-17-jre-headless 无 javac）→ 构建报 `JAVA_COMPILER` 缺失；
   装 `openjdk-17-jdk-headless`。/ 2026-11-11
5. **Gradle Daemon 缓存陈旧工具链**（装完 JDK 仍报 JAVA_COMPILER）→ 杀 GradleDaemon 再跑；
   注意 pkill -f 会误杀执行脚本自身（脚本文本含关键词），用 `pgrep -f X | grep -v $$` 或精确名。/ 2026-11-11
6. **OFBiz 首次构建慢**（依赖 ~800MB-1.1GB）→ 正常 10-40 分钟，用缓存目录大小判断进度，
   别误判卡死；健康检查=端口 LISTEN + 端点预期码（401/302）。/ 2026-11-10
7. **共享靶机 10.22.16.81 多栈共存**（2026-11 实测）→ 部署前必做 ss -ltn + free -m + df 三查：
   当时已跑 wordpress / cve-2021-48016 两套 lab 栈，7.9G 内存 available 仅 3.1G，余盘 100G。
   DataEase 栈（app+mysql）加入后仍 healthy 无 OOM，但再加第三套栈需先评估内存。/ 2026-11-12
8. **从 Windows 出发的 Linux 远程执行** → ssh 必须 `-o BatchMode=yes -o StrictHostKeyChecking=no`；
   sshpass 不可用，免密靠目标机 authorized_keys 预装公钥（81 已装）；官方镜像走
   registry.cn-qingdao.aliyuncs.com 拉取时放后台任务等完成通知，别前台堵超时。/ 2026-11-12
9. **Ubuntu 24.04 `python3 -m venv` 报 ensurepip 不可用** → 先 `apt-get install -y python3.12-venv`
   （包名带小版本号，对应系统 python3 版本），再建 venv。/ 2026-11-18
10. **pip 大依赖树（jupyterlab 全家桶 ~40 包）安装 3-5 分钟** → 挂后台任务等通知，
    源用 mirrors.aliyun.com/pypi/simple（实测 ~500KB/s）。/ 2026-11-18

11. **sdpython 忽略 PYTHONPATH / -c 导不进插件** → `/usr/bin/sdpython -c 'import
   sd_vulcheck_util'`、或设 `PYTHONPATH`/仅设 `SD_PLUGIN_DIR` 都报 ModuleNotFoundError：
   该 ELF 启动时 `Py_SetPath()` 固定 sys.path。必须**脚本内**
   `sys.path.append(os.environ["SD_PLUGIN_DIR"])` 再 import（正式 vuls.py 模板本就如此）。
   真 print_vul 实测输出：`MONAI CVE-2026-133968 vuls.py {'app_path': ..., 'version': '0.8.5'}`。 / 2026-11-24
10. **`tools/sdpy.tar.gz` 与 81 上 agent 同源** → 包内 `opt/cloudone_agent/sdcc/bin/sdpython`
    与已装 `/opt/cloudone_agent/sdcc/bin/sdpython` sha256 均为
    `1788e7288750a8fe8689afc53ac00be14a6a0988a5b6cac8a5712b999acb2203`；
    81 上不必再解压（解压到 / 会覆盖 agent 文件），新主机才需要 `tar xzf -C /`。 / 2026-11-24
11. **ssh 多层引号吃掉通配符** → `ssh root@x "docker exec c sh -c \"ls .../monailabel*\"` 报
    no such file；改用远端脚本文件（scp 后 bash 执行）或 python 侧精确定位
    （`importlib.metadata.distribution("monailabel")._path`）。 / 2026-11-24

**（2026-11-26 补）靶机 10.22.16.81 无 X/DISPLAY**：Linux 侧截图不能本机抓，改用 Windows 靶机
交互会话开 ssh 真终端再桌面截屏（见 env-windows.md #27）。另：从 Windows PowerShell 对 Linux 下发
包含 >/</$() 的 ssh 命令会被本地解析报错 → 远端脚本先 scp 再 ssh bash /root/x.sh。

## 2026-11-30 扫描环境探测脚本按名字匹配漏掉"按编号命名"的容器

- 现象：`scan_env_probe.py --product micollab` 对 10.22.16.81 判 `incremental`（无对应容器），实际 `cve133303-vuln` / `cve133303-fixed` 已 Up 3 days 在 19031/19032 提供 `/version.json`。
- 根因：probe 只拿 product 关键字比对容器名/镜像名；CVE 环境常按编号命名（cve133303-vuln、cve-2026-133303-lab:vuln），不含组件名 → 永不命中（v968-vuln / cve-2026-133968-kit 同类坑第二次出现）。
- 对策：拿到 incremental 结论后不要直接补起容器；先 `docker ps` 全量 + 按要求 `curl`/`docker exec` 取端点指纹（如 `/version.json` 返回 `Mitel MiCollab`）或锚点文件，指纹命中即判 reuse。多关键字一次给全：`--product "micollab,cve-2026-133303,133303"`。
- 首次出现：2026-11-30（CVE-2026-133303 第 8 步）
