# 扫描脚本坑清�?
新坑按格式追加：现象 / 根因 / 对策 / 首次出现�?
1. **锚点格式凭猜写错** �?版本文件可能有前导空格（OFBiz `VERSION` 实测 ` 24.09.07`）�?   后缀�?SNAPSHOT）。对策：必须先在真环�?`cat` 原文再写 re_version�? 2026-11-10
2. **多实例重复告�?* �?同一根被多渠道发现。对策：dedup �?st_dev+st_ino（Linux）或
   lower 路径（Windows）；最终结果按 normalize 版本取最�?rank 一条�? 2026-11-10
   补充�?026-11-18 CVE-2026-111057 返工）：**dedup 键只能是 normalize 版本号本�?*�?   误用 (渠道类型, 版本) 复合键会让同一版本多渠道各出一条（实测 3 条），不符合
   「单实例单条输出、无多余信息」口径。写完先在双渠道环境自数输出行数�?3. **容器内路径穿透遗�?* �?/proc 下容器进程的路径是其命名空间内路径。对策：候选路径同时试
   `os.path.join(proc_root, inner)` 与原�?`inner`�? 2026-11-10
4. **docker exec 报错刷屏** �?容器已停/docker 不存在时 stderr 污染。对策：所有探测命令重定向
   `2>/dev/null`（Linux）或 `2>nul`（Windows），只信 stdout�? 2026-11-10
5. **wmic 在新 Windows 缺失** �?降级 `powershell -NoProfile -Command "Get-CimInstance
   Win32_Process -Filter \"CommandLine like '%标记%'\"`；注意嵌套引号用 \" 包一层�? 2026-11-11
6. **WSL UNC 前缀差异** �?`\\wsl$` �?`\\wsl.localhost` 不同版本 Windows 行为不同，两个都试�? 2026-11-11
7. **执行器权�?* �?sdpython 必须 sudo�?usr/bin/sdpython 软链�?agent 目录，普通用户无权）�?   验证时真�?print_vul 需 SD_PLUGIN_DIR 指向�?sd_vulcheck_util.pyc �?sdcommon 目录�?   缺失�?fallback 输出格式一致、可先行验证逻辑�? 2026-11-11
8. **注册�?包管理器渠道被评审质疑缺�?* �?分发形态不适用的渠道（�?OFBiz 无安装器�?   在脚本头注释写明 N/A 及原因，堵住评审口径�? 2026-11-11
9. **条件语法�?normalize 不一�?* �?VULN_CONDITION 目标版本�?normalize 输出必须同构
   （几段、后缀处理），否则比较全错；写完先�?T2（修复版应无输出）自证�? 2026-11-10
10. **find 扫描范围过宽超时** �?FIND_DIRS 限定常见�?+ maxdepth 4-7，别�?/ 全扫�?    Windows walk �?WALK_PRUNE 剪枝（Windows/ProgramData/节点大目录）�? 2026-11-11
11. **GetFileVersionInfo �?MUI 感知�?* �?同一 exe（字节相同）�?System32 下命�?zh-CN .mui
    语言块、拷到别处读内嵌 en-US 块，FileVersion 字符串第四段构建号可能不�?    （notepad.exe 实测 .9949 vs .9278）。对策：判定只依赖前三段决策粒度；提取按
    VarFileInfo\Translation 表迭代各语言�?+ 040904b0/000004b0 兜底，最�?fixed info 兜底�? 2026-11-12
12. **�?admin 本机验证台架** �?注册表渠道假环境�?HKCU\...\Uninstall（脚本需同时�?HKCU hive），
    宿主文件渠道�?importlib 加载脚本后覆盖模块级扫描根常量（�?WIN_ADOBE_BASE_DIRS），
    exe 渠道拿系�?exe 改名当替身（版本以替�?FileVersion 为准，只验证链路）�? 2026-11-12
13. **AVE �?CVE 编号撞车误映�?* �?AVE-2026-110091（DataEase 插件加载 RCE）与 CVE-2026-110091
    （Adobe Premiere 认证缺陷）编号相同但完全无关：AVE 是亚信自有序列，**禁止�?CVE 反查结果
    替代 AVE 情报**。对策：P1 先看用户复现档案/亚信编号原文，再谈版本矩阵；厂商/软件对不上立即回退�?    教训：曾据此错写一�?Premiere 脚本并「验证通过」，整方向作废�? 2026-11-12
14. **PowerShell 5.1 远程操作三连�?*（从 Windows 驱动 Linux 验证时）�?�?`&&` 不是 PS 5.1
    合法分隔符（解析报错，用 `;`）；�?ssh 单行里嵌 `python3 -c "多行代码"` 引号地狱必炸�?    �?复杂远程逻辑一律写成脚本文�?scp 上传再执行，别压缩成一行�? 2026-11-12
15. **WSL 渠道三连�?*（windows/vuls.py 实测）→ �?wsl 子命令必�?`-u root`：发行版默认
    用户�?root，读不到 /var/run/docker.sock �?/root �?compose；② `-d <distro>` 不能�?    引号：wsl.exe 把引号并入发行版名报「不存在具有提供的名称的分发」；�?SYSTEM/Session 0
    �?wsl 一律「拒绝访问」（LxssManager 不服务服务会话）——WSL 渠道只在用户态执行时生效�?    agent �?SYSTEM 跑时静默不命中。另：主机侧重定向必�?`2>nul`，`2>/dev/null` �?cmd �?    整条命令不执行�? 2026-11-13
16. **schtasks 两个创建�?* �?�?`/rl HIGHEST` 在目标机本地创建带密码任务时报「拒绝访问」，
    去掉即成功；�?从远�?`/ru <其他账号>` 创建任务必报「帐户名与安全标识间无任何映射」，
    对策：SYSTEM bootstrap 任务在目标机本地创建（本�?/ru 正常）�? 2026-11-13

17. **pip 包锚点别�?常规经验"�?`__init__.py` �?`__version__`**（CVE-2026-133968 / monailabel 实测）→
    versioneer 生成的包（`__init__.py` 里只�?`__version__ = version_dict.get("version","0+unknown")`�?    版本唯一硬编码在 `monailabel/_version.py` �?JSON 块（` "version": "0.8.5"`，前导空�?双引号）�?    对策：主锚点�?`*-<ver>.dist-info/METADATA` �?`^Version:`（实�?LF、无前导空格，Windows 也是 LF），
    备锚点用 `"version"\s*:\s*"([^"]+)"`；同文件 `"date"`/40 �?`full-revisionid` 会让通用 re_version 抓错�?2026-11-24
18. **容器镜像 tag 不可信，必须读容器内 dist-info**（同上实测）�?lab �?`v968-fixed`（真�?0.8.6�?    �?`v968-vuln`（真�?0.8.5）image tag 都是 `cve-2026-133968-kit:0.8.5`，只解析 tag 必错�?    推荐宿主直接�?`/proc/<pid>/root/.../site-packages/*.dist-info/METADATA`（不依赖 docker 客户端、免 exec 权限），
    `docker exec` 作为备选。tag 只在"仓库名含软件�?+ 纯三�?tag"时兜底�?2026-11-24
19. **Windows �?agent python 3.3.5 打印�?ASCII 直接�?*（同上实测）�?`UnicodeEncodeError: 'gbk' codec
    can't encode character '\ufffd'`（`reg query /f xxx` 的中文输出最常见），整段扫描中断�?    对策：脚本正文输出只�?ASCII（需要打印远端原文时�?`.encode("ascii","replace").decode()`），
    同理 sdpython 3.6 �?`importlib.metadata`，取版本只能读文�?/ `pip show`�?2026-11-24
20. **候选解释器�?realpath 去重会把 venv python 折叠成系�?python**（CVE-2026-133968 / monailabel 实测）→
    venv �?`bin/python3` 是指�?`/usr/bin/python3.12` 的符号链接，`os.path.realpath` 去重�?    所�?venv 被合并成 1 个系统解释器，`pip show` 渠道静默失效（全机扫�?4s �?1s、渠道命�?0 条，
    主文件渠道不受影响所以输出看不出异常）。对策：�?*字面路径**去重（同目录优先�?`python3`�?    没有再取 `python`），去重只为省重复调用，不能解析符号链接�?    自检方法：打一�?`candidate_pythons=` 数量，期�?�?存在 venv 的个数�?2026-11-24

21. **NuGet/包管理器上的同名包可能是完全不相干的�?*（CVE-2026-131914 / Idunno.AntiCsrf 实测）→
    漏洞组件 `Idunno.AntiCsrf`（blowdart）不�?nuget.org；但 nuget.org �?`anticsrf` 包是
    f1ana/AntiCSRF（第 1.0.0/1.0.1/2.0.0，HMAC-SHA256），若按包名 `anticsrf` 建锚点会扫错对象�?    对策：锚点用**程序集身份串**（PE �?UTF-8 `#Strings` 堆里�?`Idunno.AntiCsrf`�? DLL 名白名单�?    查证方法 `GET api.nuget.org/v3-flatcontainer/<id>/index.json` + �?`<id>/<ver>/<id>.nuspec`
    �?`authors/projectUrl` 对不对�?2026-11-25

22. **源码直编�?.NET DLL 版本资源�?`0.0.0.0`，别当版本号�?*（同上，LabAntiCsrf.dll 实测）→
    `mcs` 编译产物 `FileVersion='0.0.0.0'`、`ProductVersion=' '`；若直接 normalize �?`0.0.0`
    会\"碰巧\"命中低版本条件并报出错误版本串。对策：提取�?4 段全 0 一律返�?`""`�?    转\"特征标记版本\"写法 `0.9.1(sig)`（延�?CVE-2026-111057 �?`3.x(sig)` 口径），
    判据换成\"程序集身份串 + CSRF 字段�?ObjectStateFormatter\"�?2026-11-25
23. **py3.3/3.6 ֮ǰ�� re ����ʶ�����������־ (?i:...)**��CVE-2026-131914 P3 ʵ�⣬2026-11-25����
    ���󣺽ű��� agent python 3.3.5 �� import �׶�ֱ�ӱ� `sre_constants.error: unknown extension`���� py_compile �ܹ���
    ����P1.5 ԭ�Ͱ� `(?i)`/`(?i:...)` д������3.6 ���֧�������������־���Բߣ�һ�� `re.compile(pat, re.I)`��ģʽ�ڲ�д (?i��)��
    �Բ飺py_compile ����֤���﷨���ݣ�������Ŀ�������ʵ�� import��tools/smoke_py33.py ����ð�̣���
24. **������˳��ȥ�ػ��� app_path ���ɵ� rank ��**��ͬ�ϴ���2026-11-25����
    ����ͬʱ���������� DLL(rank16) �� web.config(rank18)��app_path ȴ�� web.config��
    ����dedup �ڱ���˳����"�ȵ��ȵ�"��û�Ȱ� rank ���򡣶Բߣ����ռ�ȫ����ѡ �� �� rank ���� �� �ٰ� normalize �汾ȥ��ȡ������ app_path��
25. **ƴ·��������/proc������ exec���ﲻҪ�� os.path.join(dir,'bin',�̶�Сдdll��)**��CVE-2026-131914 ʵ�⣬2026-11-25����
    ���������� /app/bin/LabAntiCsrf.dll ��ʵ���ڣ�docker �������С�/proc ������ web.config Ҳ���У�
    �� /proc ���� rank20 �� DLL һ����û���У����� P4 ���ֵ���ʵ©�죩��
    ����os.path.join(cand,'bin','labanticsrf.dll') �� DLL_NAMES ���Сд��ƴ·����Linux �ļ�ϵͳ��Сд���У�
    os.path.isfile ���� False ��Ĭ continue���������� find -iname ������ʵ��Сд·��������ֻ��"ƴ·��"�������С�
    �Բߣ��� os.listdir(Ŀ¼) �ٰ� name.lower() �ȶԣ��������� _files_matching(dirpath, names)����DLL �� web/app.config ͳһ������
    �Բ飺�Ķ�ǰ�����һ�� detect_* ��ӡ��ѡ��probe_channels.py����ȷ�� rank20/28 ���ڡ�


26. **裸 4 段版本正则会命中源码注释/配置里的"演示版本号"，必须加产品门**（CVE-2026-133323 / MiCollab 实测，2026-11-30）→
    现象：`docker exec cve133323-vuln sh -c 'grep -roE "10\.3\.0\.[0-9]+" /var/www/html'` 命中 3/3 文件，
    其中 2 个（`/npm/admin/cmd.php`、`/npm/admin/NuPoint/import_contacts.php`）里的 10.3.0.18 只是**注释文字**。
    对策：版本提取必须 gate 在结构上——首选 `"product"\s*:\s*"[^"]*MiCollab[^"]*"\s*,\s*"version"\s*:\s*"(...)"`；
    裸 4 段只在「同一文本已含产品关键字」时兜底。自检：把锚文件换成别的产品 JSON（如 OFBiz 24.09.07）应返回 None。
27. **锚点文件末尾有无换行因平台而异，禁止按字节数/行尾锚定**（同上实测，2026-11-30）→
    同一份 `version.json`：Linux 容器 69 字节（末尾 1 个 `\n`）、Windows 同名文件 68 字节（末尾无 `\n`）。
    用 `$`/`\Z` 锚行尾或校验 size 会在另一平台静默失配。对策：读全文 + `\s*` 容忍 + 结构化匹配，输出前 trim。
    另一坑：容器镜像 tag 常是语义标签（`cve-2026-133323-lab:vuln|fixed`，`Labels=null`），**不能反推版本**，
    容器渠道必须 `docker exec` 读锚文件。