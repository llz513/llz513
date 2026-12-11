---
name: ds-dpi-rule-create
version: 1.1.0
description: "DS 虚拟补丁 DPI 规则生产线（工作目录 E:\\AI-应急响应\\rule_create）：对某个漏洞做根因分析、提取 POC（一般为 HTTP 请求包），依据 DPI编写参考\\ 的往期规则与语法手册编写平台可用规则，做攻防对抗性与误报漏报率分析，再用 dpi-rule-validator 校验，最后把规则写入用户指定的飞书增补表格、拉取本批行调 rules_create.py 生成规则 XML 与测试 pcap。当用户给出漏洞编号/飞书增补表格要求「写规则」「做规则」「第二阶段分析」「生成DPI规则」，或提供 POC/规则要求评审修订时使用。仅用于规则生产；发版通告走 ds-vpatch-release-notes。"
---

# DS DPI 规则生产线
> **全局铁律（先读）**：执行前必须读 E:\AI-应急响应\技能全局约束.md；与本文件冲突时以全局约束为准。


**工作目录**：`E:\AI-应急响应\rule_create`。全部产物落在该目录内。

## 职责边界（脚本 vs Skill，谁更稳定）

判定原则：**输入输出格式固定的机械转换 → 脚本（确定性、可重复、出错即报）；需要判断/创作的内容生产 → Skill（AI 执行）**。

| 留在脚本 rules_create.py（勿手工替代） | 留在 Skill（勿硬编码进脚本） |
|---|---|
| 表格解析、字段模糊匹配归类 | 根因分析、POC 根因验证/补全 |
| 漏洞信息 enrichment 调用链（CNNVD→TIP→MCP） | 规则编写、攻防对抗性分析 |
| DeepSeek/Kimi 翻译、中英分离 | 误报漏报率评估与修订决策 |
| Export XML 包装、RuleXMLCLOB base64 | 校验结果的判读与回修 |
| 合并总表、dpi_vul 编号拆分与持久化 | 飞书表格读写 |
| attack.pcap 生成（fix_http_payload + 完整 TCP 会话） | 校验工具调用与命中复核结论 |

## 三阶段流水线（固定顺序，不可跳段）

```
第一阶段 根因分析+POC提取  →  第二阶段 规则编写+分析  →  第三阶段 校验+格式化产出
产物: 分析文档\{编号}_根因分析.md   产物: 分析文档\{编号}_规则分析.md   产物: 规则文件\*.xml + pcap文件\*.attack.pcap
```

### 第一阶段：根因分析 + POC 提取

输入只需漏洞编号（CVE/AVE/CNVD/CNNVD）。信息来源按可信度：官方通告/补丁 diff → 公司 MCP/TIP 情报 → CNNVD/CNVD/NVD/CISA KEV → 公开 POC（GitHub、nuclei-templates 等）。
产出 `分析文档\{编号}_根因分析.md`：受影响版本、漏洞类型、代码级根因（触发点/可控输入/缺失校验）、攻击向量与前置条件、**POC（一般为 HTTP 请求包原文）**。

### 第二阶段：规则编写 + 攻防对抗/误报漏报分析

两种入口：
1. 拿第一阶段 POC 从零编写规则；
2. **用户直接提供 POC + 规则** → 仍必须先做 **POC 根因验证**：核对 POC 是否命中漏洞根因与核心触发点（对照官方通告/补丁/情报），再评审修订规则。POC 与真实根因向量不一致时，在文档中明确指出并按真实攻击向量补强规则，不得照抄了事。

**POC 补全义务**：若验证发现 POC 不是核心触发点/不是完整向量（如只覆盖次要路径、缺关键参数、简化了注入位置），必须依据情报/通告**产出完整正确的请求包 POC**，三处同步：①写入 `分析文档\{编号}_规则分析.md` 的"完整 POC"小节（注明来源依据与变形说明）；②写入飞书增补表格该行的 **POC 列**；③用它重新生成 `pcap文件\{编号}.attack.pcap` 并重新跑命中复核，确保规则对真实向量命中。

**编写依据**：
- 语法：`DPI编写参考\规则语法\Beginner Guide - DPI Language（译）.md`。要点：pat 为定长字符串，支持 `\a\w\d\s\p\c\.` 单字符通配（大写取反，`.`是任意字符不是字面点，字面点写 `|2E|`）；禁止正则变长量词；`|xx xx|` 十六进制块；XML 特殊字符可用 `|22|`/`|27|` 十六进制代替 `&quot;`/`&apos;`（优先 hex，避免实体解析歧义）；`state/stateset` 状态机 0-255；`distmax/distmin/dist` 距离约束；`offset="0"` 锚定连接起点；动作 `drop; stateset 0;`。
- 风格：`DPI编写参考\规则内容\` 往期 811 条 dpi_vul 规则。典型链：方法(`offset="0"`)→ 漏洞 URI（紧跟方法时 `distmax="1"`）→ `|20|HTTP/` 请求行闭合 → `|0d 0a 0d 0a|` 头体分界 → body 特征 `drop; stateset 0;`。
- 区域铁律：URI 中的特征必须挂在 `|20|HTTP/` 之前的状态；Header/Body 特征挂 `|0d 0a 0d 0a|` 之后。引号一律 hex（`|22|`）。
- drop 时机铁律：drop 触发不得依赖请求之后的字节（如 Content-Length: 0 的请求头结束后无后续字节），否则单请求场景漏报；能在请求行闭合时判定的就在该状态 drop。

**对抗性分析**（逐项给结论）：URL 编码/双重编码/Unicode 转义（`\u003a`）/大小写、分块传输、路径变形（多斜杠、`./`、路径参数、可选前缀——决定 URI 规则能否用 `distmax="1"`）、参数污染、Content-Type 伪装、方法改写、等价 payload 替换、注释/空白插入。

**误报漏报分析**：特征字节在正常业务流量出现概率（`\Wid\W` 这类短通配特征会撞正常 JSON 的 `"id"`，禁用）；锚点独特性；state 链长度与性能；过宽/过窄段的修订建议；合法功能是否被误伤（如状态检查端点、认证用户的合法调用）。

**产物**：`分析文档\{编号}_规则分析.md`，含**最终完整规则**（`<rule ...>` 片段，无注释——注释只允许出现在文档讲解里）。

### 第三阶段：工具校验 + 格式化产出

进料单 = **用户当次指定的飞书增补表格**（wiki 链接的电子表格；列：漏洞编号/规则内容/POC 链接/POC/date/requirements）。本地 rules.xlsx 已废弃，不再维护。

1. 最终规则存 `分析文档\{编号}.rulexml`（裸片段，无注释、无 XML 声明），逐条跑：
   ```powershell
   cd E:\AI-应急响应\rule_create\dpi-rule-validator-1.5.14-windows-x64
   $env:TEMP='E:\AI-应急响应\rule_create\tmp'; $env:TMP='E:\AI-应急响应\rule_create\tmp'   # dsc.exe 写 %TEMP% 会被 ACL 拒，必须重定向
   .\validate_and_compile_rule.cmd "E:\AI-应急响应\rule_create\分析文档\{编号}.rulexml"
   ```
   固定 `--fail-on warning`，warning 即失败 → 回第二阶段修订。
2. 校验全过后，把最终规则（去注释）写入飞书表格对应行的**规则内容**列：`+cells-set --writes` 逐格写入（多行 JSON payload 走 `@./file`，工作目录放 `E:\AI-应急响应\rule_create\tmp`），写完 `+csv-get` 回读首末格验证。POC/链接/date/requirements 若用户已填则不动，缺则补齐。
3. **生成前确认闸门（用户 2026-11-12 定，先确认后生成）**：先不生成任何文件，在对话框输出本批「规则ID（Identifier）/ 规则名称（ZhName）/ 作者（author）」三列表格，等用户明确确认后再执行第 4 步；用户提出修改时按表格最新内容重跑，不得跳过该闸门。
4. 从飞书表格拉取**本批行**构建批次文件 `tmp\rules_batch_yyyyMMdd.xlsx`（表头同飞书表），再跑：
   ```powershell
   cd E:\AI-应急响应\rule_create
   cmd /c "echo y| python rules_create.py tmp\rules_batch_yyyyMMdd.xlsx"
   ```
   **禁止整表重跑**（旧行会重新 enrichment，API 失效时占位数据覆盖好 XML；编号也会重占）。echo y 确认更新 rule_number.ini。运行前先备份 `规则文件\Intrusion_Prevention_Rules.xml`（每次运行被覆盖）。产物：`规则文件\{编号}.xml`、合并总表、`dpi_vul_2026{NNN}_{厂商}.xml` 拆分件、`pcap文件\{编号}.attack.pcap`。
5. 命中复核（每条规则×对应 pcap）：
   ```powershell
   .\offline_pcap_validate.cmd "E:\AI-应急响应\rule_create\规则文件\{编号}.xml" "E:\AI-应急响应\rule_create\pcap文件\{编号}.attack.pcap" --output ".\output\{编号}.json"
   ```
   退出码 0=命中 / 1=未命中 / 2=错误 / 3=无法判定。未命中须回查规则与 pcap，不得直接交付。

## 本期批次产出规范（2026-11-12 起，用户确认）

**目录**：`E:\AI-应急响应\rule_create\每周发版规则文件\`，每个漏洞 3 个文件 + 1 个批次总 XML：
- `{编号}.xml` —— 单条平台导入 XML（`PayloadFilter2 Export`，version 20.0.1875，ConnectionTypeID=533，**必须带 `<ConnectionTypes>` 段**，缺了校验报 `unresolved-connection-type-id`）；
- `dpi_vul_2026{NNN}_{厂商}.xml` —— 拆分件（注释头 + 裸规则；NNN 用 5 位补零，如 `00232`，不要写成 `232`）；
- `{编号}.attack.pcap` —— 攻击抓包（有真实复现抓包时优先用它，保真度高于脚本合成）；
- `Intrusion_Prevention_Rules.xml` —— 本批总 XML（仅含本批规则，不混入往期；id 属性顺序编号，TBUID 复用各自单条 XML 的值）。

**Identifier 分配**：以平台主文件 `DPI编写参考\平台导入文件\Intrusion_Prevention_Rules.xml` 的最大 Identifier +1 起顺延；用户指定值时以用户为准。

**表格约定**（wiki 增补表格）：A 列「发版日期」为日期格式（真日期值 `yyyy-mm-dd`），列序 = 发版日期/漏洞编号/规则内容/POC 链接/POC/date/requirements/AI；新行插在表头下方（最新在上），新增行先 `+range-copy --paste-type formats` 继承上一行样式再写值。

**author 映射（仅体现在拆分件注释头）**：AI 列 = 是 → `ai开发，wr评审`；否或空 → `wr`。
**requirements → 输出标签**：应急漏洞增补→`应急-`、安全周报应急增补→`安全周报-`、KEV常规增补→`KEV-`、满分漏洞常规增补→`满分-`（以表格 requirements 列为准，含"安全周报"的必须用 `安全周报-`）。

**每批对话固定两项输出**（用户 2026-11-12 定，批次完成后必给）：
1. `add N rules by wr:` + 本批全部漏洞编号（顿号分隔）；
2. `{标签}-{编号}` 顿号分隔列表（标签按上表映射；**带「测试-」前缀的一律去掉**，适用于所有条目而不只是 AVE，如「测试-应急-AVE-2026-110091」→「应急-AVE-2026-110091」）。

## 实战规则模式库（2026-11-18 CVE-2026-111057 沉淀）

**1. 未授权漏洞的授权排除写法（提审"合法使用误报"的标准答案）**
先例：dpi_vul_202600343_JFrog（CVE-2026-42018）。入口清零寄存器，出现授权凭据则标记，头体分界处仅凭"无标记"drop：
```
<rule pat="POST|20|" offset="0">stateset 1; load r5 0;</rule>
<rule pat="token|3d|" state="1">or r5 0x1;</rule>          <!-- URI query token -->
<rule pat="{漏洞URI}" state="1">stateset 2;</rule>
<rule pat="|20|HTTP/" state="2">stateset 3;</rule>
<rule pat="|0d 0a|Authorization:" state="3">or r5 0x1;</rule>
<rule pat="|0d 0a 0d 0a|" state="3">eq r5 0x0
drop; stateset 0;</rule>
```
- 排除面别一刀切加 `Cookie:`——先实测目标是否给匿名用户也种 Cookie（如 Jupyter 系 `username-*` 身份 Cookie），是则 Cookie 不能作排除依据，否则攻击者带匿名 Cookie 即绕过（真漏报）。
- 该写法公认边界：攻击者塞伪造授权头可放行，文档明示即可（往期同构规则亦然）。
- drop 移到 `\|0d 0a 0d 0a\|`（头体分界）仍在请求内部，不违反 drop 时机铁律。

**2. 语法冷知识（手册 §Case）**：pat **默认大小写不敏感**——URI 大小写与 hex 字母（%2f/%2F）变体不用重复枚举。

**3. URI 匹配 distmax 取舍**：默认 `distmax="1"`（URI 紧跟方法）；但经代理时请求行是 absolute-form（`POST http://host/path HTTP/1.1`），distmax=1 会漏。追求低漏报时**不加 distmax**（特征只在请求行 URI 段内，不会撞 body/header）。

**4. 触发点取舍原则**：多触发点时优先「利用链第一必要环节 + 目标产品无该功能的合法来源」，
不贪双链冗余（如终端类漏洞取 POST 建终端、舍高频合法的 WS 握手）。

**5. 编码变形枚举套路**：段首字符 + 高频字母位 + 段分隔符 %2f（tornado 等会把 %2f 解码为 / 参与路由）；全路径逐字符编码为固定 pat 的已知边界，文档明示即可。

**6. 工具卡点提速**：
- `offline_pcap_validate.cmd` 的 `--output` 目标文件**必须不存在**（存在即报错退出码 2），重跑前先 `Remove-Item`；
- validator 的 `output\` 目录可能不存在，先 `New-Item -ItemType Directory -Force`；
- 离线复核有真实复现 pcap 就直接用（EXIT 0=命中/1=未命中/2=错误/3=无法判定），不必等第三阶段合成 pcap 就能给规则定版。

## 已知坑

- **`Issued` 字段曾写死**（2026-11-12 修复）：`rules_create.py` 原先硬编码 `Issued = "1778150232555"`（= 2026-05-07 18:37:12），批量生成器若从存量 XML 透传该值会让新规则继承 5 月的旧时间戳。现已改为生成时刻毫秒时间戳 `str(int(time.time() * 1000))`（脚本与自建批次生成器同步）。**若再看到 Issued=1778150232555，说明用的是旧脚本/旧模板，先修再生成。**
- `规则文件\` dpi_vul_202600220~225 有两批重号文件（10/28 Plex 系 vs 11/5 Adobe/DedeCMS 系），发版取号段按修改时间甄别。
- **Token 已无需定期更新**（2026-11-11 实测固化进脚本）：CNNVD 业务接口不校验 token（X-Sign 游客签名才是真校验，每次请求现场生成），CNNVD_TOKEN 留空即可；TIP 如需长期使用，去 TIP 开放平台申请长效 token 填入 `TIP_API_TOKEN` 配置位（一次性动作）；MCP 的 X-API-KEY 本就长效。
- **pcap 追踪不到 HTTP 流的排查顺序**：① 先查 Wireshark 配置 `%APPDATA%\Wireshark\disabled_protos` 是否误禁用了 `http`（2026-11-11 实机案例：禁用导致一切 pcap 只显示 TCP，删除该行即恢复）；② 确认端口在 Wireshark 默认 HTTP 端口表（80/3128/8080/8088/11371/1900/2869/2710…），非标端口用"分析→解码为→HTTP"；③ 脚本生成的 pcap 自带完整握手/响应/挥手与校正后的 Content-Length，结构不是问题源。
- scapy 缺失只影响 pcap 生成；`pip install scapy` 启用。
- 校验结论（静态+DSC+离线命中）不代表真实引擎装载结果，生产以隔离环境回放为准。

## DSM 真机验证铁律（2026-12-03 用户要求，强制）

第 7 步 `dpi_ruleverify` **必须做 DSM 平台真机验证**，只做离线 validator / replay 视为**不合格**：

1. **导入**：规则 XML 导入 DSM，拿到规则 ID 与 Identifier（记录到验证报告）。
2. **发包回放**：在平台用 attack.pcap 回放，**必须有发包截图**（Payload 测试页：投递的报文/回放结果）。
3. **事件取证**：`PayloadLogs` 事件列表 + 事件详情（命中时间、规则号、报文摘要）。
4. **四张必交截图**（缺一不可，文件名固定）：
   - `DSM规则详情-<CVE>.png`（规则已导入、状态开启）
   - `DSM发包-<CVE>.png`（Payload 测试页，能看到发包动作与结果）
   - `DSM事件列表-<CVE>.png`（PayloadLogs 列表，含本次命中）
   - `DSM事件详情-<CVE>.png`（单条事件的报文/规则/时间）
5. **现成脚本**（0 LLM，确定性，禁止手搓）：
   ```
   <venv python> E:\AI-应急响应\launcher\scripts\dsm_verify_run.py --cve <CVE> --out <本步 artifacts 目录>
   <venv python> E:\AI-应急响应\launcher\scripts\dsm_events_shot.py --cve <CVE> --out <本步 artifacts 目录>
   ```
   venv：`E:\AI-应急响应\dpi-dsm-cve-deploy\reference\scripts\.venv\Scripts\python.exe`
6. **诚实边界**：DSM 不可达/规则未导入导致无法取证时，result.json 必须写 `status=failed` 并在 note 里写清卡点（平台报错原文），**禁止标 done 交离线结论冒充**。

## 量化结论节（2026-11-25 用户要求，强制）

对抗分析文档**必须**含一节「误报率（FP）/ 漏报率（FN）最低值与工程合理性判定」，缺该节视为产出不合格。格式：

| 指标 | 数值 | 类型（实测/推算） | 依据 |
|---|---|---|---|
| FP（优化后判据） | 例：4×10⁻⁶/请求 | 推算 | 给公式，如 (1/64)⁴ × 窗口长度 |
| FP（宽松/未加约束时） | 例：1.8×10⁻⁴/请求 | 推算 | 同上 |
| FP（合法语料实测） | 例：0 命中 | 实测 | 合法用例数/命中数 |
| FN（对已知攻击族） | 例：0/46 = 0% | 实测 | 攻击载荷命中率，列投递变体覆盖情况 |
| FN（旧判据对比） | 例：43/46 漏 | 实测 | 说明判据变更的收益 |
| FN（残余边界） | 枚举 3-5 类 | 边界 | 逐项成因（编码变形/chunk 切分/改名/HTTPS） |

**结论段必须回答**：① 按"单机百万请求/日"折算误报多少条、是否可接受；② 漏报残余是否都有兜底；③ 判据变更前后 FP/FN 的变化；④ 是否可直接进生产（建议"仅检测"起步观察告警量）。
**禁止**：只写"误报很低/漏报可控"这类无数值的定性描述；把 FP 写成 0 而不区分"实测 0"与"推算趋近 0"。

## 知识沉淀（每次写规则必做，2026-11-25 用户定）

交付规则前，除三件套自检外，还要把本轮新学到的东西写回
`E:\AI-应急响应\skills\ds-dpi-rule-create\KNOWLEDGE.md`：

1. 若出现**新的字面量陷阱**（标签属性、编码变体、长度枚举、参数位置）→ 补进「字面量陷阱」表
2. 若出现**新的组件强特征**（字节级、可直接复用）→ 补进「组件特征速查」表
3. 若本轮发现**无法覆盖的环节**（无网络特征/无强标记）→ 记进 `E:\AI-应急响应\skills\误报漏报分析\KNOWLEDGE.md` 的「链式漏洞覆盖判定」

同时把该 CVE 的可检测面结论写进 `E:\AI-应急响应\漏洞复现知识库\CASES\<编号>.md` 的「DPI 规则覆盖」一节（哪几环可覆盖、FP/FN 实测值）。

## 流量包与实测边界（2026-12-02 用户定，红线）

- **根因分析（rootcause）**：环境与 pcap 已由「环境部署及复现」产出，**不重做环境、不重抓包、不重跑 PoC**；但**必须完整解析 attack.pcap**（`tshark -r` 全量 / scapy 逐包），禁止只读 pcap 摘要、DPI-特征二手结论；read_file 不设上限，大文件分段读完为止。
- **误报漏报对抗（adversarial）**：**不跑平台回放**（FP 实测归 `dpi_ruleverify` 回填，量化节可标「待回填」），但**必须完整重读 attack.pcap 并与 benign.pcap 逐包对照**——禁实测 ≠ 不看包。
- 合并优化的边界是「不重做环境与抓包」，**不是「不读包」**；token 再紧张也不省这一步。
- **规则生成（rulegen）** 只消费上游已读过的结论，不再重新读资料（禁止读新资料后拖长链路）。
