# DPI 规则生成 · 实战知识库

> 只收录「写规则时会踩到、且已验证」的条目。最近更新 2026-11-25。

## 一、状态机骨架（照抄，别自己发明）

```
<rule pat="POST|20|" offset="0">stateset 1;</rule>      # 锚定请求行起点
<rule pat="|20|HTTP/" state="1">stateset 2;</rule>       # 请求行闭合
<rule pat="|0d 0a 0d 0a|" state="2">stateset 3;</rule>   # 头体分界，进入 body
<rule pat="<强特征>" state="3">stateset 4;</rule>        # 组件特有强特征
<rule pat="<payload 前缀>" state="4" distmax="N">drop; stateset 0;</rule>
```

- 每条 drop 后必须 `stateset 0`（复位）
- 同一状态多条命中规则并存时，注意 `stateset` 的推进顺序
- 需要「本次请求曾经到过某路径」这类记忆时用寄存器（`load r6 0` / `or r6 0x1` / `!lt r6 0x1`），bwd 里用它排除误判

## 二、字面量陷阱（每条都真实踩过）

| 陷阱 | 症状 | 正确写法 |
|---|---|---|
| 标签属性 | 规则写 `serializable>`，攻击者写 `<ex:serializable xmlns:x="…">` → 字面量不存在，漏报 | 用 `serializable`（不要带 `>`） |
| 距离上限太紧 | `distmax="64"`，格式化/填充后 payload 后移 → 漏报 | 留足余量（实测放宽到 256 即可） |
| URL 编码变体 | 只写 `%72`(r) 漏掉全编码 `/%72%6F%6C%6C%65%72-services/…` | 单字符与全编码各写一条；注意大小写两种 hex |
| 长度枚举不全 | PHP 对象 `O:<n>:"`，只写到 2 位 → 3/4 位类名漏 | 1~4 位各一条（`\d` / `\d\d` / `\d\d\d` / `\d\d\d\d`） |
| 参数位置 | 只在 body 判 `service="x/WFS"`，GET 参数形式漏 | 请求行（state 2）也加 `service=x/WFS` 与 `service=x%2FWFS` |
| **ConnectionTypeID 与 `<ConnectionTypes>` 段不一致**（2026-11-25 CVE-2026-133968） | 同 TBUID 的规则在**单条平台 XML** 写 `ConnectionTypeID=533`（Protocol=6），在 `规则文件\Intrusion_Prevention_Rules.xml` **合并总表** 写成 `853`（同 TBUID，Protocol=4358）→ 合并导入可能 `unresolved-connection-type-id` / 连接类型丢失 | 导入前用 `<ConnectionTypes>` 段内实际定义的 id 对齐；单条 XML 必须自带该段（缺了集合级校验不报、引擎导入才炸）。合并总表的通信类型段**是规则脚本重写的，别信它的 id** |
| 参数名无关兜底判据的 FP 面（2026-11-25 CVE-2026-133968） | `=|2f|`、`image=|2f|` 这类"值里出现斜杠就中"的兜底能堵住 `ima%67e=` 之类的参数名变形，但把**合法的子目录型 id**（`subdir%2Fscan01`，实测 200 正常）一起拦了 | 兜底判据要配"发版说明 + 观察期仅检测"；或改成"`..`/`../` 前缀才 drop，裸 `/` 只 log" |

## 三、判据选择原则

1. **优先结构性不变量**：序列化流头（`rO0AB` / `O:<n>:"`）、协议必须字段、绕过标记（合法客户端不会出现的取值）。
2. **接口路径 ≠ 判据**：管理面接口（如 `GET /rest/security/usergroup/service/<x>/user/<y>/groups`）管理员天天用，取它必误报。
3. **双条件降 FP**：字段名（把范围锁死在特定请求类型）+ 载荷前缀（锁死攻击形态）。单条件容易两头不讨好。
4. **链式漏洞按「攻击者必须发的请求」拆环**，只在有强标记的环下判据；无标记环直接声明不可覆盖。

## 四、交付前自检（缺一条都别交）

```bash
# 1) 静态
python tools/rule_validator.py check-rulexml <rule.rulexml>     # 必须 0 错 0 警
# 2) 攻击包命中
python tools/offline_pcap_validate.py <rule.rulexml> attack.pcap   # 必须"模型命中"
# 3) 良性包不命中
python tools/offline_pcap_validate.py <rule.rulexml> benign.pcap   # 必须"模型未命中"
```

- 用例至少：攻击 ≥3（含编码/引号/属性等变体）、良性 ≥4（含"同接口正常业务"）、边界 ≥3
- **pcap 一律用 scapy 生成**：自己手拼 IPv4/TCP 校验和的包，离线校验器解析不出，会表现为全 MISS（2026-11-25 因此白跑一轮）
- 已知漏报写进规则说明文档，不藏

## 五、文档产出（固定两份）

1. `<CVE>.rulexml` —— 规则正文，无注释
2. `<CVE>_规则说明.md` —— 状态机逐条语义、判据取值理由、**误报/漏报量化节**（FP 实测值 + 推算公式 + FN 已知族 + 残余边界 + 工程结论）

## 六、常见组件特征速查

| 组件/场景 | 强特征 |
|---|---|
| Java 反序列化（XML-RPC / RMI） | `rO0AB`（base64 流头）、`AC ED 00 05`（hex） |
| PHP 对象注入 | `O:<n>:"`、`a:<n>:{`、`s:<n>:"` |
| PHP 上传进度注入 | 字段名 `PHP_SESSION_UPLOAD_PROGRESS` + 序列化前缀 |
| GeoServer ACL 绕过 | `service="x/WFS"` / `service=x%2FWFS` |
| GeoServer JDBC 反序列化 | `jdbc:hsqldb:file:` / `jdbc:hsqldb:hsql` |
| HSQLDB 落盘 payload | `payload.script` 内 `AC ED 00 05` + `BeanComparator`/`TemplatesImpl` |
| MONAI Label datastore 路径穿越（CVE-2026-133968） | 三段组合：`PUT|20|` + 请求行含 `datastore` + 写参数值以 `..` / `%2e%2e` / `/` / `%2F` 开头；drop 打在 `|20|HTTP/`（请求行闭合），**不需要 body**；执行环 `POST /reload` 无独有字节 → 声明不覆盖 |

## 七、DSM 导入与发包校验（流程必经，2026-11-25）

- 规则写完**必须走完**：静态校验 → 导入 DSM（属性页 command=SAVE 写库，OK 无效）→ 回放发包校验（截图留证）。
- 不需要额外许可；**不许只做静态校验就收工**。
- 一条命令：python launcher\scripts\dpi_ruleverify_all.py --cve <编号> --rulexml <r> --attack <a> --benign <b> --out <dir>
- 退出码分级：0 全通过 / 2 本地验证失败 / 3 导入失败 / 4 发包校验失败 —— note 里写清哪段失败。

## 八、2026-11-25 新增（CVE-2026-47627 · NVIDIA Triton Inference Server）

### 8.1 组件特征速查（新增行，可复用）
| 组件/场景 | 强特征 |
|---|---|
| Triton 8000 REST 指纹 | `POST /v2/repository/models/` … `/load HTTP/`（另 `/v2/repository/index`、`/v2/models/*/infer`；默认端口 8000/8001/8002） |
| Triton load 远程下发模型（CVE-2026-47627 类） | body `{"parameters":{...}}` 内 `"file:<ver>/<file>` 覆盖参数键；合法键版本段为**纯数字**，键内出现 `../` 或 `:1//` 即异常 |
| Triton Python backend 执行环境 | `EXECUTION_ENV_PATH` + `$TRITON_MODEL_DIRECTORY/…tar.gz`（**合法管线也用，单凭它必误报，只能 log**）→ 2026-11-25 细化：**磁盘 config.pbtxt 里出现＝不可见不判；REST load body parameters 里出现且值含穿越字节＝可 drop** |
| Triton batch strategy 路径 | `TRITON_BATCH_STRATEGY_PATH`（值带 `../` 才异常） |

### 8.2 字面量陷阱（新增行）
| 陷阱 | 症状 | 正确写法 |
|---|---|---|
| JSON unicode 转义 | 只写 `../`(2e 2e 2f)，攻击者写 `\u002e\u002e\u002f` 即可绕过（服务端 JSON 解析后等同 `../`） | 追加 `5c 75 30 30 32 65` + `5c 75 30 30 32 66` 组合判定；单 `\u002e` 会撞正常 JSON 的 `\u003c` 等转义 |
| `$$` 被工具吃掉 | 用支持 `$$` 转义的替换接口（JS `String.replace`）写文档时，`$$TRITON_MODEL_DIRECTORY` 会变成单 `$` | 用 python 写文件/追加，别用带 `$$` 转义的替换函数 |
| tar 内容穿越不可见 | `../../` 若随 base64 文件参数下发，线上只有 `Li4vLi4v`，明文规则必然漏 | 声明为不可覆盖环，判据取「下发动作」（`file:` 键穿越），不假装能看见 tar 内容 |
| **照抄 PoC 造包必全 MISS**（2026-11-25 补） | 公开 PoC 的触发请求往往「干净」：CVE-2026-47627 的 `exploit.py` 只发 gRPC `load_model('poc_exploit')`，穿越字节在被 volume 映射进容器磁盘的 tar 里 | 根因步必须先做**环×可见性表**，把「PoC 实际链路」和「可造包的等价攻击面」分开；造包只按后者（REST `parameters` 覆盖） |

## 九、2026-11-25 新增（CVE-2026-131914 · Idunno.AntiCsrf 反序列化）

### 9.1 组件特征速查（新增行，可复用）
| 组件/场景 | 强特征 |
|---|---|
| Idunno.AntiCsrf（ASP.NET/Mono XSP 模块） | 表单字段名 `__CSRFTOKEN` + Cookie `__CSRFCOOKIE`（模块专有，比 `*.aspx` 路径可靠） |
| .NET ObjectStateFormatter / BinaryFormatter base64 wire 头 | Base64 明文 `AAEAAAD/////`（URL 编码后 `AAEAAAD%2F%2F%2F%2F`）；判据取 4 连斜杠 + 字段名组合，别单用（普通 `__VIEWSTATE` 也含） |

### 9.2 工具坑（新踩，重要）
| 坑 | 症状 | 处理 |
|---|---|---|
| **入口 rule 写显式 `state="0"`** | 静态 0 错 0 警、DSC 编译通过，但 `offline_pcap_validate` 一律 **EXIT 3 无法判定**：`state="0" 的原厂入口语义未确认，不能作为初始状态保护条件`；`dpi_ruleverify_all.py` 第 1 步门禁因此判 FAIL(rc=2) | 入口规则别带显式初态：写 `<rule pat="...">stateset 1;</rule>`（引擎初态本就是 0），或用 `offset="0"` 锚定。改前先用「去掉 `state="0"`」的诊断副本试跑，命中即证明是建模限制不是判据问题 |
| 表里已填规则本步不能改 | 泳道规范：未勾选分析的漏洞「已填原样采用只做自检」 | 交付件保持与表格逐字节一致（附 sha256 对比），偏差与建议写进 `规则说明.md`，可选等价变体放 `过程/`，由人工确认后回写表格 |

## 十、2026-11-25 新增（CVE-2026-129242 · GeoServer 未授权 RCE，规则已由人工/前序填表）

### 10.1 工具坑：真实包带 chunked → 离线复核一律 EXIT 3
| 坑 | 症状 | 处理 |
|---|---|---|
| **响应侧 chunked 让整条规则判 indeterminate** | 真实复现包（GeoServer，153 包/4 会话）跑 `offline_pcap_validate` 得 EXIT 3 无法判定，唯一阻塞码 `http_chunked_decoder_unmodeled`；但 JSON 里某会话 `model_outcome` 已是 `matched`（规则确实已 drop） | 校验器**按会话**判：该会话只要出现 chunked 消息就降级 indeterminate（`offline_pcap_validate.py` 里 flow verdict 取 issues 优先），规则层再取「无 flow matched 且存在 indeterminate → indeterminate」。别把它当规则缺陷 |
| **派生单请求定版法**（本轮新招） | 需要确定性命中证据时 | 从真实包按 4 元组重组客户端流 → 按 Content-Length 切出**那一条**请求（字节原样）→ scapy 重建 9 帧会话（握手 / 请求 / 定长 `Content-Length` 的 200 / 挥手）→ 校验器立刻给 EXIT 0「模型命中」。仅响应侧改写，载荷零改动，文档写明"派生自真实包" |
| 一条规则多分支时 | 只测一个分支会漏掉其它 drop 路径 | 先建请求索引（`过程/requests-index.json`：逐条请求行 + body 预览 + `jdbc`/`xi` 标记），再按分支逐条派生：URI 分支、body 分支、REST+JDBC 分支各一份，三条都须 EXIT 0 |

### 10.2 字面量补充（GeoServer 链）
- `xi:include` 在真实包里字节是 `&lt;xi:include …`（攻击者必须 XML 转义才能塞进 `QueryExpressionText`）→ 判据取裸 `xi:include` 子串即可，`&lt;` / `&#60;` / CDATA 三种写法都能命中。
- `service="x/WFS"` 只覆盖双引号属性；`service='x/WFS'`（单引号）是已知 FN，同 body 若有 `xi:include` 由该分支兜底。
- GeoServer 虚拟服务（virtual service）合法写法是 `service=<workspace>/WFS` → `x/WFS` 的 FP 面 = 存在**字面名为 `x`** 的 workspace，推算 ≤1e-5/请求；实测 10 条同接口正常业务 0 命中。
- `jdbc:hsqldb:*` 分支要配 `/rest/security/usergroupservices` 状态（rule[6]）才是攻击链判据，单独 `jdbc:` 会撞管理员合法 JDBC user-group 配置（那属于"仅检测"面）。

### 10.3 素材步（复用真实流量）踩坑：上游多份 pcap 怎么选 + pcapng 容器

| 坑 | 症状 | 处理 |
|---|---|---|
| **上游有多份 pcap，`traffic_pack.py` 只按文件名含 "attack" + 体积排序挑**（CVE-2026-129448） | `04-exploit/pcap/attack.pcap`（24 帧）只是 detect 探针（290B 载荷），真正触发 RCE 的 4120B CB1 请求在 `rce.pcap`（20 帧）；只交探测步选中的那份 → 表格规则里两条 `bwd`（`Failed to load class` / `InvocationTargetException`）在包内**一条响应锚点都验不到** | 先用 scapy 做**流级勘探**（逐候选包：帧数 / linktype / 4 元组重组长度 / 锚点计数 / 首行），再决定取哪份；多份真实包可用**记录级拼接**（读 16B 记录头 + data ⇒ 按 ts 排序重写，帧字节零改动）成一份，并在说明里给「记录级一致性 + 与上游合并件帧集合等价」双重证明 |
| **pcapng 会被 traffic_pack 静默跳过摘要** | 上游 `traffic-full.pcap` magic = `0a0d0d0a`（pcapng），`traffic_pack.py` 的 `read_pcap` 只认 4 种经典 magic → 打印 `[warn] 非常规 pcap 头，跳过摘要` 后 **只留一个 attack.pcap**，pcap-summary / DPI-特征 / SHA256SUMS 全丢（退出码仍 0，容易当成功） | 素材步统一交**经典 pcap**；上游是 pcapng 时用「记录级拼接源经典包」或 pcapng→pcap 转换，别直接拷 pcapng |
| **loopback 抓包 linktype=276（SLL2）** 常被当成"解析不了" | 早期版本按以太网 14B 偏移剥头 → 包数正常但请求数 0、明文 NO | `traffic_pack.l3_offset()` 已按 linktype 分支（276→20B、113→16B、0/108→4B、101/228/229→0）；离线校验器也正常处理 276。判"包能不能用"看**请求行是否可读**，不看文件名/大小 |
| 复用步的交付口径 | 容易把"复用"写成"我重抓了"或反之隐瞒容器重组 | 说明里三句话写死：① 未重抓（无回靶机命令）；② 做了哪些**容器层**处理（拼接/转换，帧字节零改动 + sha256 对照）；③ 与上游哪份文件等价（帧数 + 载荷字节集合） |

### 10.4 素材步踩坑：hasPcap=true 但真实复现包不含规则判据字节（CVE-2026-126714 / 2026-11-25）

| 项 | 情况 |
|---|---|
| 现象 | 表 `hasPcap=true`，manifest 指定源是 `rule_create\pcap文件\CVE-2026-126714.attack.pcap`（**脚本合成**，9 包 / 1 请求，1,219B）；全盘另有 2 份**真实复现**抓包（`漏洞复现知识库\materials\2026-11-20-CVE-2026-126714-phpAfterShell\...\pcap\*.pcap`） |
| 陷阱 | 直觉会"换成真实包更好"，但这些真实包走自建 lab（`/upload.php?mode=spray` 直接写会话文件 + `/consumer.php` 触发），wire 里**没有** `PHP_SESSION_UPLOAD_PROGRESS` 字段、**没有** `O:<n>:"` 序列化对象 → 拿它做 attack 样本会**假阴性**，规则步会误判"规则不命中" |
| 判法 | 素材步先做**判据字节计数**（`scan_candidates.py`：raw bytes + scapy 逐包，不看文件名）：合成包 `PHP_SESSION_UPLOAD_PROGRESS`×1 + `O:7:"`×1 → 与表格规则 state 机同构；真实包 0/0；另一份真实包 `PHP_SESSION_UPLOAD_PROGRESS`×3 但全在 **phpinfo 页面文本**里，非表单字段 |
| 结论口径 | ① attack.pcap 用**上游指定的合成包**（保证规则可验）；② 真实包拷到 `过程\real-repro\` 归档备查，**明确声明不作为判据样本**；③ 说明里写死"命中证明字面量可识别 ≠ 真实利用被拦"；④ 下游 dpi 步不得据此宣称拦截了真实攻击 |
| 附带发现 | 真实复现包（L2，2026-11-20）里 RCE 证据是 `uid=33` ×63；两份真实包的 HTTP 行分隔符显示成 `\r\r\n` 是 **PowerShell 输出转义假象**，`open(...,'rb')` 实测为 `\r\n`（`0d0a0d0a` 4 处均可命中）——判 EOF/行尾别信 shell 打印，要 hexdump |

### CVE-2026-129448（Apache Roller XML-RPC 反序列化 RCE）— 2026-11-25
- **可复用写法：请求侧 drop + 响应侧 bwd 兜底（寄存器守卫）**。请求侧命中 URI 变体时 `or r6 0x1` 打标记，
  响应侧 `<bwd pat="...">` 内用 `!lt r6 0x1` 守卫，实现「请求侧没识别到该 URI 才用响应回显兜底」，
  既不重复告警又能覆盖 URI 改名/别名部署造成的漏报。见 14-rule_2026-129448。
- **字面量陷阱**：`rO0AB`（Java 序列化 `AC ED 00 05` 的 base64 前缀）只有挂在 `serializable` 扩展标签之后
  才有意义；普通博文正文写 "serializable objects ... rO0AB fixtures" 同时出现两个词却不该命中
  → 判据必须按状态机串成合取（benign 用例 B3 实测 0 命中）。
- **pat 默认大小写不敏感** → `/%72%6f...` 与 `/%72%6F...` 两条规则语义冗余（无害），评审时不必当缺陷。
- **vuln/patch 网络层同字节不可区分**：修复版在解析阶段拒绝 `serializable`，请求字节与漏洞版完全相同，
  规则两侧都会 matched；降噪只能靠响应侧特征（patch 回 `isEnabledForExtensions`，vuln 回
  `Failed to load class` / `InvocationTargetException`）。写文档要如实声明，否则会被当误报。

### CVE-2026-126714（PHP 文件会话处理器更新未清空 → 会话反序列化 RCE）— 2026-11-25 规则步

- **组件强特征（可复用）**：`PHP_SESSION_UPLOAD_PROGRESS`（26 字节定长 ASCII，`50 48 50 5f 53 45 53 53 49 4f 4e 5f 55 50 4c 4f 41 44 5f 50 52 4f 47 52 45 53 53`）
  是 PHP 内置上传进度机制的固定表单字段名，只有显式启用 `session.upload_progress.enabled` 且前端放了该隐藏字段才出现 → 适合做「入口不变量」，
  取代 `/upload.php` 这类路径判据（业务上传天天在跑，全局约束第 11 条）。
- **字面量陷阱（本 CVE 新增，实测）**：
  | 陷阱 | 现象 | 处理 |
  |---|---|---|
  | 序列化对象头长度位数不定 | `O:7:"Payload"`（1 位）与 `O:31:"Think\model\Pivot\Model"`（2 位）、`O:102`/`O:1024`（3/4 位）形态不同 | **必须枚举 1~4 位**；本批 4 条并列 rule[5..8]，变体实测 4/4 命中（V1~V4） |
  | 只取 `4f 3a`（`O:`）会撞普通文本 | `order O: 12 items` 里的 `O:` | 必须带尾随 `|3a 22|`（`:"`）；benign B3 实测 0 命中 |
  | `C:` 形态（PHP custom serializable） | `C:11:"ArrayObject":124:{...}` 不含 `O:` | 判据取舍 → **漏报 1/6**，写文档声明（要覆盖需另加 `|43 3a|\d|3a 22|`） |
  | 大小写 | `php_session_upload_progress` + 小写 `o:` | pat 默认大小写不敏感，**不用重复枚举**（V5 实测命中） |
- **offset="0" 锚定口径 = 跨请求误报的分水岭（重要，首次实测到）**：
  规则第 1 条 `POST|20| offset="0"` 若锚**连接起点**，同一 keep-alive 连接里第一条请求命中 `PHP_SESSION_UPLOAD_PROGRESS`（state=4）后不再复位，
  第二条任意 POST 的 body 只要出现 `O:<n>:"` 就会 drop → **跨请求误报**。
  离线模型（`rulexml-offline-v1`）对可识别 HTTP/1 按**消息起点**算 offset，第二条请求会重新锚定并把 state 压回 3，因此**模型判不命中**；
  即「模型 0 命中 ≠ 真实引擎 0 命中」。做法：`过程/edge-probe-keepalive.pcap` 单独存证，DSM 回放出现同连接多请求误报时第一嫌疑就是这里，不要去改判据字节。
- **同报文残余误报面**：上传页同时提交「进度字段 + 序列化草稿值」（CMS 常见）→ 实测命中（`edge-probe-samebody.pcap`，rule[5]@374）。
  收窄需 `distmax` 把 `O:` 约束在进度字段值窗口内；表格规则已定稿时只登记不改。
- **素材坑的延续**：本泳道 attack.pcap 是脚本合成包（真实复现包不含判据字节，见 §10.4）；命中只能表述「判据字面量可识别」，不得写「真实 RCE 被拦」。

### 10.5 造包步（hasPcap=false）可复用套路 — CVE-2026-126714 / 2026-11-25 素材步

同一 CVE 的两种素材口径并存过：复用轮（hasPcap=true）交付的是「rule_create 合成 9 包/1 会话」正本；造包轮（hasPcap=false）
被要求合成 attack+benign。造包轮的可用打法（`15-pcap_2026-126714\过程\gen_pcap.py` 可直接改 CVE 复用）：

| 要点 | 做法 |
|---|---|
| **字节来源不要自己编** | 从上游对抗步的 `用例清单.json` 里**原样取 request 字节**（`c["request"].encode('latin-1')`），只重造 TCP 层（scapy SYN/SA/ACK/PA/FA + 显式 ts）。这样「判据可达性」在上游已验过，素材层只负责传输真实 |
| **长度分支要按 rule 行数逐支造样本** | 规则并列 `O:\d` / `\d\d` / `\d\d\d` / `\d\d\d\d` 四行 → 四支各一条会话，离线报告里能看到 rule[5]/[6]/[7]/[8] 各命中一次，才算「分支都验过」（129242 教训的镜像） |
| **真实 gadget 字节塞进字段值** | 直接读 `vulscan-script\...\payloads\tp5024_rce2_system.bin`（phpggc ThinkPHP/RCE2，2483B，首头 `O:27:"think\process\pipes\Windows"`）当 multipart 字段值 → 样本带真实利用字节而非 `O:7:"Payload"` 占位 |
| **二进制体不能用 fix_http_payload** | 它走 `str`+utf-8，二进制 gadget 会炸；写字节级等价 `fix_bytes()`（按 `\r\n\r\n` 分界、重写 CL、删 TE），脚本里注明原因 |
| **已知 FN / 已知 FP 一律旁置** | FN 形态（顺序前置/URL 编码/C:/5 位长度/chunked/gzip）→ `过程\fn-variants\`（直接拷上游 6 份，字节零改动）；已知 FP（CMS 进度字段+合法序列化草稿）→ `过程\known-fp\`。混进交付包会让规则步把「规则覆盖不足」误判成自身缺陷 |
| **交付包自检两条腿** | ①`bytes_check.py`：规则每条 pat 在 attack/benign 里逐条计数（attack 全可见、benign 的 rule[5..8] 应为 0）；②`offline_pcap_validate.py`：attack 8/8 matched、benign 8/8 not_matched（**benign 的 exit=1 是预期**，别当失败） |
| **自检字段别只写 note** | 覆盖率不足要 `needAdversarial: true`。注意 `scheduler.mjs:173` 对已存在的 `adv_<short>` 不重复插步，所以已有对抗步的泳道照样要如实上报（留痕用） |
| **换口径要归档旧正本** | 同目录重跑会把复用轮的正本覆盖掉 → 先 `Copy-Item attack.pcap 过程\superseded\attack.pcap.prev-*.pcap`，并把旧 `流量说明.md` 一并搬进 `superseded\`，在 `造包说明.md` 里写一句「本文件取代那版口径」 |

### CVE-2026-76850（NVIDIA Triton 路径穿越 · 参数覆盖）— 2026-11-25 规则步
- **组件强特征（可复用）**：`/v2/repository/models/`（KServe v2 协议 load/unload 控制面）+ 参数键 `EXECUTION_ENV_PATH` / `TRITON_BATCH_STRATEGY_PATH`；gRPC 面入口 `/triton.protocol.GRPC/`（gRPC-Web 请求行形态）。
- **字面量陷阱（本轮新增，实测）**：
  | 陷阱 | 现象 | 处理 |
  |---|---|---|
  | 引号键锚 `|22|EXECUTION_ENV_PATH|22|` | protobuf/gRPC body 里字符串**不带引号**，必漏 | 键名用无引号形态（同时覆盖 JSON 与 protobuf），另加 `|22|string_value|22|` 泛锚兜 JSON 面 |
  | 键锚 → 256B 窗口被前一个合法 `string_value` 抢占 | 长 body（4600B PAD）时窗口从旧键开始算，攻击键后字节落窗外 → 稳漏 | 加 `|2c 22|`（`,"`）把窗口态复位到 body 态（R5 实测 A10 由漏转中，偏移 4894） |
  | hex 块大小写 | `|25 32 65 25 32 65|`（`%2e%2e`）是否也匹配 `%2E%2E`？ | **会**——validator 源码 `offline_rule_vm.pattern_compile` 明确 "ASCII case folding also applies to hex bytes"，不必重复枚举大写变体（`\u002E` 同理） |
  | `?config=` 查询串载体 | 参数覆盖也可能走 query（`?config={"parameters":...}`） | 请求行闭合前 `|3f|config=` 直接进窗口态，distmax=256 限在请求行内 |
- **drop 位置**：全部在请求内部（URI 闭合后 / 头体分界后 256B 窗口），不依赖请求后续字节。
- 交付：`任务\DPI 发版文件生成\...\artifacts\06-rule_2026-76850\CVE-2026-76850.rulexml`（18 条，静态 0/0，attack 11/11，benign 0/211）。


## 平台与交付约定（2026-11-25 复盘）

- **字段**：Priority 固定 2；Severity = 严重等级（CVSS 映射 ≥9→4 / 7-8.9→3 / 4-6.9→2 / <4→1）；
  中文名 = `wr_` + 中文漏洞名（平台列表/事件展示 ZhName）；CVECacheClob 支持多 CVE（英文逗号，覆盖台账
  `rule_create\state\cve-coverage.json`）；MSCache = POC 链接。
- **导入 XML**：必带 `ConnectionTypes/PortLists/Schedules/RuleContexts` 引用块（模板
  `rule_create\分析文档\templates\dsm-export-template.xml`）；ConnectionTypeID=533；id 唯一；文本必转义。
- **平台操作**：DELETE/SAVE 用当页隐藏字段；删除前取消主机分配；测试只回放不改名（--no-rename）；
  DSM 脚本用 reference venv python。
- **回放验证**：dpi_cve_poc_test 必须显式 --pcap（按 <CVE>.attack.pcap 命名放入 reference/pcaps）；
  离线判定允许「节点到达 drop/log 算命中」（chunked 场景）。
- **素材**：真实复现 > 任务产物 > 生成物；有复现包不造包；造包必过 pcap_selfcheck（判据字节 ≥1）。
- **复盘全文**：`rule_create\分析文档\DPI发版问题复盘-2026-11-25.md`（27 个问题与防复发机制）。

## 十一、2026-11-30 新增（CVE-2026-133323 · Mitel MiCollab AWV 未认证盲命令注入）

### 11.1 组件特征速查（可复用行）
| 组件/场景 | 强特征 |
|---|---|
| Mitel MiCollab AWV 管理面 | `POST /npm/admin/cmd.php`（参数 `data`）、`POST /npm/admin/NuPoint/import_contacts.php`（参数 `filename`）；响应 JSON `{"status":"ok","msg":"command queued"}` / `"import started"`；修复版 403 `{"status":"blocked","msg":"invalid characters in data parameter"}` |
| 同组件在野路径族（Accenture 狩猎模式） | `POST /awcuser/cgi-bin/*.cgi` 后紧接 `GET /pictures/<新文件>`；**与 `/npm/admin/` 是两套路径，规则要都覆盖** |
| 命令注入语义判据（任何语言的 web 命令注入都可用） | 值内出现 shell 元字符：`%3b` 分号 / `%7c` 管道 / `%26`/`&&` / `%24(` / `%60` / `%3e` / `%0a` / `$IFS`；**必须是「参数值内」而不是 URI** |

### 11.2 判据选择（新增实测教训）
| 项 | 结论 |
|---|---|
| 管理面端点不能当判据 | `/npm/admin/cmd.php` 是运维日常调用，基线 `data=sync`（CL=9、200 `command queued`）实测存在；单看 URI 必误杀（全局约束第 11 条的又一实例） |
| body 与 header 常不同段 | 实测 header 在 frame 3 收 `0d0a0d0a`、body `data=...` 在 frame 5 → 状态机必须跨段推进，**不能在头体分界处 drop**；`distmax` 给 256（multipart boundary 会推后） |
| vuln/patch 请求字节完全相同 | fixed 只改响应（403），规则两侧都会 matched；与 CVE-2026-129448 同结论 → 文档如实声明，别当误报 |
| 编码形态要两套 | wire 上是 `%3b`（一次 URL 编码），不编码直接发分号的攻击者也要有裸形态分支（`|3b|`）；pat 默认大小写不敏感 ⇒ `%3B` 不必重复枚举 |
| 双重编码不必覆盖 | `%253B` 服务端只解一次 → 解出字面 `%3B`，打不通 shell；声明为理论变体 |

### 11.3 环覆盖率口径（链式拆环的又一例）
在野链 8 环里只有「命令注入」环有强标记（可 drop）；版本指纹/认证绕过/上传→webshell 只有弱标记（仅 log）；提权/LDAP 凭据/日志清理/加密外传**不可见**。交付说明按此声明上限，不宣称「拦住了在野攻击」。

## 十二、2026-11-26 新增（CVE-2026-133303 · Mitel MiCollab AWV XML 注入→命令执行）

### 12.1 组件特征速查（可复用行）

| 组件/场景 | 强特征 |
|---|---|
| Mitel MiCollab AWV 客户端面 | `POST /awcuser/cgi-bin/<name>.cgi`（AWV 会议业务本身就打这里 → **URI 不能单独做判据**）；落马回读 `GET /pictures/<sid>/<name>.jsp|asp`；版本指纹 `GET /version.json` → `{"product":"Mitel MiCollab",...,"component":"AWV"}` |
| XML 注入语义标记（结构性不变量） | body 内「转义闭合 + 转义开场」邻接：`&gt;`(`|26 67 74 3B|`)/`&#62;`(`|26 23 36 32 3B|`)/`&#x3e;`(`|26 23 78 33 65 3B|`) 之后 16B 内出现 `&lt;`(`|26 6C 74 3B|`)/`&#60;`/`&#x3c;`；正常业务 XML 不会对 `<`/`>` 做实体编码，只有夹带标签才会 |
| 注入节点名 + 伴随位 | `:exec`(`|3A 65 78 65 63|`) / `&lt;exec` / `<exec` 之后 48B 内 `cmd=`(`|63 6D 64 3D|`)；**只写 `exec` 会误伤 multipart 上传里的 `t:exec`**，伴随位不可省 |
| 落马写文件管道 | `|base64 -d>` = `|62 61 73 65 36 34 20 2D 64 3E|`；命令字面量不穷举（wget/curl/echo 变体由结构臂覆盖） |

### 12.2 字面量陷阱（新增）

| 陷阱 | 现象 | 正确做法 |
|---|---|---|
| `state="0"` 当初始态守卫 | `rule_validator check-rulexml` 报 `unsupported: state_zero`（「state=0 原厂入口语义未确认」）→ `offline_pcap_validate` 全用例 exit=3（无法判定），规则看起来「能命中」但工具链判不可判定 | 连接起点一律用 `offset="0"` 锚；pipeline 场景另加 `|0d 0a|GET|20|<固定目录>` 在 body 状态内复位 |
| 落马目录只用「扩展名」drop | 扩展名在 48–80B 窗口内会撞上 `Referer: .../conference.jsp` 这类正常请求 | 扩展名 + 紧邻终止符两段式：ext(48B) → stateset N，N 内 `|3f|`/`|20|` 且 `distmax="0"`（dist 以上一次匹配结束位置为基准，只可能在 ext 后 0–1 字节成立） |
| URI 写死 `/awcuser/cgi-bin/` | 双斜杠 `//awcuser//cgi-bin//x.cgi`、absolute-form 变体全漏 | URI 段锚 `/cgi-bin/` + `.cgi|20|HTTP/` 尾锚，且**不加 distmax**（absolute-form 会拉开方法到 URI 的距离） |
| `&lt;` 直接写进 pat | XML 属性解析还原成 `<`，规则永远匹配不到 | 一律 hex `|26 6C 74 3B|`；`&quot;`→`|22|` |
| 闭合邻接窗口 | 16B 覆盖实测 4B 级插入（换行+缩进）；填 24B 即不命中 | 16 起步（FP 最小）；提到 64 可解填充绕过，但同步抬高「备注里贴相邻转义 HTML」的结构性 FP，须在线回放后定 |

### 12.3 验证段结论（2026-11-30 · dpi_ruleverify 三段一条命令）

| 项 | 实测值 | 备注 |
|---|---|---|
| 静态校验 | 错误 0 / 警告 0（`check-rulexml`） | 31 条 rule 一次通过，未回修 |
| 离线命中 | attack.pcap 命中、benign.pcap 未命中 | 真实攻击抓包（32 帧明文 HTTP），非脚本合成 |
| DSM 落位 | Identifier **4000880** / DSM id **12271** / 规则行数 31 | 平台此前无该 CVE → mode=new（pack_release 自动取号 4000879+1） |
| 平台模式 | passive(检测)=**true** | 导入后默认**检测不阻断**；「规则开启」截图只证明在册+挂载，不等于阻断生效 |

- 工具链顺序不可省：`dpi_ruleverify_all.py` 内部 `static → pcap_attack/benign → import → dsm_verify_run`，退出码 0/2/3/4 分别对应全通/本地失败/导入失败/发包失败，看 note 定位断点。
- 过程件落位：`pack-manifest.json` + `提交说明-<CVE>.md` 属过程文件，放 `过程\import\`，展示层只留 `验证报告.md` + 4 张截图 + 两个 report json。

### 12.4 规则生成步（dpi_create）踩到的三个坑（CVE-2026-133323）

| 坑 | 现象 | 正确做法 |
|---|---|---|
| offline_pcap_validate.py --output 指向已存在的 json | **读到上一轮的旧结论**：换掉 pcap 内容重跑，输出的 pcap_source.sha256 都不更新，看起来像「规则对所有流量都命中」 | 每轮先 Remove-Item 目标 json 或用唯一文件名再读（05 步 run_matrix.ps1 里那句 Remove-Item $jf 就是为这个）；批量回归自动删更稳 |
| 手写响应头 Content-Length 与 body 实际长度不符 | 整份 pcap 的 verdict 直接变 `indeterminate`，`issues[].code = http_message_boundary_unknown`（无法确定后续 HTTP 消息起点），子 flow 仍是 `model_outcome=matched` → 极易误判成「规则没命中」 | 生成 pcap 时用 `len(body)` 动态拼 Content-Length（scapy 只管 IP/TCP 校验和，不校验 HTTP 长度）；见到 indeterminate 先查分帧、再查规则 |
| 泛化端点族想「只告警不阻断」 | 一个规则文件里既要 `/cgi-bin/` 族只 log、又要主端点 drop | 用**两套独立状态段**：主端点 `1→2→3→(5→6)→4` 落 `drop`；泛化族 `1→12→13→14` 落 `log "CVE-xxx"`。同一判据两种动作成对写，validator 0 警；`offline_pcap_validate` 的 `detections[].action` 分别给出 `drop` / `log`，可直接当「仅检测分支确实没拦」的证据 |

## 2026-11-30 CVE-2026-133469（Xen Orchestra REST 认证绕过 / Empty-object login token）

**可复用判据（R5，静态 0 错 0 警，attack 28/30、benign 0/15、nearmss 0/7）**：
请求行闭合 |20|HTTP/ → 状态1 → 名臂 uthenticationToken / 	oken（distmax=8192）→ 状态2 →
=|6a 3a|（j:，distmax=4）→ 状态3 → |7b| / |25 37 62| / |5b| / |25 35 62| drop。

**字面量陷阱（新增）**：
1. j: 前缀是 cookie-parser 的**协议层约定**，不是可选装饰：无 j: 时服务端不 JSON.parse（实测 401），判据必须判 j:；反之只判 j: 不判值起始字节会被 	oken=j:hello / j:null 误报。
2. 名臂到 = 之间允许 ≤4 字节（distmax="4"）以吃掉 uthenticationToken =j:%7B%7D（cookie.parse 对名字做 trim，实测可利用；紧贴式 
ame= 的判据全漏）。
3. 只判「起始 {/[」不判闭合：JSON 内空白/tab、谓词注入族（{"user_id":...}）自动覆盖；判闭合反而漏。
4. 精确短 pat（如 %7B%7D）与泛化短 pat（%7B）同状态并存会因「按 end-offset 执行」使精确臂变 state_rejected → drop 整体失效，静态校验却是 0 错 0 警。精确形态必须独占状态。
5. 路径臂（/rest/v0/）会漏 //rest//v0// 变形且违反全局约束 11；本判据不用路径反而召回更高。

**已知残余 FP**：他产品 	oken=j:{"uid":...}（Node/Express 对象 cookie）与攻击同形，网络层不可分 → 	oken 名臂先 log 再转 drop，uthenticationToken 名臂 FP≈1e-7 可直接 drop。

## 2026-11-30 CVE-2026-133469 · 平台验证段实测（validator→DSM→发包三段全绿）

- 一条命令 `launcher/scripts/dpi_ruleverify_all.py --cve ... --rulexml ... --attack ... --benign ... --out ...`，退出码 0 = 三段全通过；本次实测 `[1/3] rc=0 / attack 命中 / benign 未命中 / [2/3] pack rc=0 import rc=0 / [3/3] rc=0`。
- **取号**：平台原先无该 CVE（`dsm_update_rule.py show` 返回 `[NOT FOUND]`）→ 自动走 pack_release 新建分支，Identifier 由 `rule_create\state\rule-identifiers.json` 台账最大号 +1 = **4000882**（平台内部 id=12273）。不指定 `--identifier` 也能跑通，但发版对号时以台账为准。
- **导入后名称自动带 author 前缀** `wr_`（AI 列为「是」时才是 `ai开发，wr评审` 口径），不是写错名；`dsm_update_rule.py show` 显示「模式(passive=仅检测): true」，新增规则默认 passive，转阻断前先看告警量。
- **离线校验器按 5 元组归并流量**：attack.pcap 30 个 scapy 会话（复用同一 sport）会被压成 20 条流，报告里写「命中率」要用「归并后流数」而不是用例数，否则数字对不上被质疑。
- 离线判定口径沿用脚本内的宽松判据：`模型命中` 或节点轨迹 `到达 drop/log` 即算命中——chunked 响应会让整体结论变「无法判定」，但节点级轨迹可信。
- 截图判活：`dpi_cve_poc_test.py --screenshot-payload` 启动时会清空 picture 目录，所以本步产出的 4 张图必为本次回放；可用 PIL 取 `getextrema()` 快速确认非纯色（本次 4 张均为 (0,255)）。
- `dsmverify-report.json.deliverable.manual_retest=false` 只是「未生成手工复测指引」，不是失败；判定看 `ok` + 截图齐备。
- `dsm_events.py` 在回放结束后再查 `GetEventsNow` 常返回「RPC 已结束/无事件」——事件窗口已被截图步消费，属正常，不要误当失败重试。

## 2026-11-30 · SIP 协议（FreeSWITCH CVE-2026-116779）判据与陷阱

1. **判据取结构性不变量**：`To` 头 SIP URL 的 user 段以 `api+` 开头（chat proto 选择器）→ 其后百分号编码串会被 `switch_url_decode` 后交给 `switch_api_execute`。
   可用正则（按行，注意 `\r\n` 边界）：
   ```
   (?i)\r\nTo:[^\r\n]*<sips?:api\+(?:[A-Za-z0-9._~!$&'()*+,;=/-]|%[0-9A-Fa-f]{2})*@
   (?i)\r\nTo:\s*(?:[^<\r\n]*<)?sips?:api\+          # 兜底：裸 URL / 带显示名
   ```
2. **不要用响应码**：同一发包在 1.10.12 回 `202 Accepted`、1.11.3 回 `403 Forbidden`，方向相反，且前面还有一次 `407 Proxy Authentication Required`。响应码只能做旁证。
3. **不要只匹配 `api+` 裸串**：会撞 `To: <sip:api+backup@...>` 这类正常分机命名。必须带 `<sips?:` 与 `@` 结构，必要时叠加「payload 含 `%XX` 或 API 动词（system/fsctl/originate/uuid_…）」。
4. **判据边界**：`api` 独立（`To: <sip:api@d>`）不命中（无 `+` 不进 proto 分支）；`apix+`/`xapi+` 不命中（proto 整段匹配）。
5. **上游研判口径纠偏（重要）**：CVE-2026-116779 的 verdict 写的「To 头内嵌 CRLF 后紧跟 SIP 方法/头名」在本版本**不成立**——实测无需任何 CRLF，成因是 chat proto 选择器。LLM 生成的"CRLF 注入"套话在 SIP 类漏洞上要一律用源码/实测复核。
6. **协议层注意**：SIP over UDP 单包完整（实测 440 字节含 body），无跨包问题；若 TCP 承载（5060/tcp）必须流重组再匹配。客户端 UA 可伪造，不能进判据。
7. **盲区提醒**：`api` 之外的 chat proto 也要看——`event` proto 也可被选择（`To: <sip:event+...@>`），同类"proto 选择器"写法都可作为可疑结构，但只有 `api` 能达到命令执行，优先按 `api+` 落规则。
8. **响应回显会二次命中（实测口径，写规则必看）**：407/202/403 三种响应的 `To:` 头都原样回显 `api+…`，故请求侧判据**必须**用 `MESSAGE sip:` 锚 `offset="0"`；不加锚则一条攻击计 4 次（1 首包 + 1 重发 + 2 回显），告警量与误报统计全错。
9. **`sips:api+` 不含子串 `sip:api+`**（实际是 `sips:api-`）：`<sip:api|2b|` 一条臂盖不住 TLS 语义写法，要写两条臂或只用 `:api|2b|` 再靠前文约束。
10. **payload 在头不在体**：`To` 头携带命令串，body 是无关明文 ⇒ 按 HTTP 习惯锚 `|0d 0a 0d 0a|` 之后找特征会 100% 漏报。
11. **行分隔是单 `0d0a`**（实测 `0d0a`×12 / `0d0d0a`×0）；PowerShell 打印 pcap 载荷时 CR 会被二次转义成 `\r\r\n`，别据此以为报文是双 CR——用 `python repr()` 或 hex dump 复核。
12. **同类崩溃变体**：To user 长度 >512 且 `+` 落在 512 之后，`switch_copy_string(proto,…,512)` 后 `strchr(proto,'+')` 返回 NULL → `*p++='\0'` 空指针崩溃（PR #3134 修这段）。可作"超长 To user"告警臂，属 DoS 非 RCE。

> **2026-11-30 对抗步补（误报漏报对抗分析 · 11 档判据 × 48 包实测）——SIP 规则的状态机与模型坑**：
>
> 13. **`offset="0"` 在 SIP 上是负资产**：A15（同连接先 OPTIONS 再攻击）、A25（请求前带 `\r\n\r\n` keep-alive 心跳）在带 offset 的版本上漏；改成裸 `MESSAGE|20|sip:`（不带 offset）后两者都命中。注意离线模型**会容忍前导 CRLF**（A25 在带 offset 版本上也能命中），别拿模型结果推断生产引擎的 offset 语义。
> 14. **SIP 流水线的 re-arm 不能带 `|0d 0a|` 前缀**（与 HTTP 相反）：第二条 MESSAGE 紧跟第一条**正文**，前面没有 CRLF。写 `|0d 0a|MESSAGE|20|sip:` 稳漏，必须裸 `MESSAGE|20|sip:`。
> 15. **紧凑头名 `t:` 必补**：`|0d 0a|t:|20|` 与 `|0d 0a|t:|3c|` 两条臂，成本 0、FP 0，不补则最小写法漏 A08。
> 16. **`<` 不能直接写进 pat 属性**：`pat="...|<sip:api+|..."` 会 XML 解析失败（`INPUT-001`，"属性中的 < 要写 &lt;"）。一律写 `|3c|`。
> 17. **折行（LWS folding）判据要拆两级状态，别拼长字面**：`|0d 0a|To:|0d 0a|20|3c|sip:api|2b|` 这类"hex 块 + 字面 + hex"混排离线模型报"未出现此模式"；专项 probe：`|0d 0a|To:|0d 0a|` 命中，追加 `|20|` 后直接 `exit=3`（无法判定）。正确写法：`|0d 0a|To:|0d 0a|` → `stateset 4`，再由 state 4 用 `sip:api|2b|`（distmax 128）drop。
> 18. **行内定界 = 判据只在 To 这一行生效**：state 2 里加 `|0d 0a|` → `stateset 0`，压掉「Contact 里 `api+` AOR」「正文 `<sip:api+>`」两类 FP，代价是折行形态要单开链（见 17）。
> 19. **收紧"必须含 `%XX`"必亏**：实测 FN 0/21 → 3/21（无参 API `api+reloadxml`、第二 `+` 等都漏），只换回 1 例 FP。收紧前先两边量化。
> 20. **终版判据（CVE-2026-116779，attack 21/21、良性 2/20）**：裸 `MESSAGE sip:` 武装 → `\r\nTo:`/`\r\nTo :`/`\r\nt: ` → 行内定界 → `<sip:api+`/`<sips:api+`/`sip:api+` drop；折行链 `To:\r\n` → 128B 内 `sip:api+`。全文见任务 `artifacts/04-dpi_adversarial/误报漏报对抗分析.md` §8。

## 2026-11-30 · 规则文件生成步（CVE-2026-116779）落地口径

21. **规则正文与上游定稿逐字节对齐，用 sha256 前 16 位当凭证**：本步直接采用 04 步 `R8_final`，校验器回显 `SHA-256: a9d84418…`＝上游文档记录的 `A9D84418E2D88AFB`，写进规则说明即"没被静默改造"的证据。改判据必须回 04 重跑矩阵，不在本步改。
22. **测试 pcap 三件套的分工要卡死**：`benign.pcap` 只放"应当不命中"的样本（8 会话 / 38 请求，含真实 `benign.pcap` 载荷）——**FP 哨兵（`To: <sip:api+backup@…>` 的真实命名场景、正文引用整段 SIP 报文）不能放进 benign**，它们在该判据下必然命中，塞进去只会让自检门槛变红；这类哨兵留在对抗步语料并在规则说明里声明 FP-1/FP-2。
23. **`nearmiss.pcap` 用来装"已声明残余"**（`%61pi+` 编码 proto、LF-only），并把"未命中 ≠ 通过"写清楚——它们是缺口凭证，不是自检胜项。
24. **真实抓包载荷复用比纯合成保真**：把 `01-dpi_deploy/attack.pcap` 的 UDP 载荷按 `IP.src` 判方向重排成 TCP 会话（字节不变），4 会话 4 命中里有一条就是真实 PoC 字节；同时能证明判据不依赖承载层。
25. **离线模型的 exit 3 有两副面孔**（都别当漏报）：① 原始 UDP 包 → "方向假设会改变检测结果，不能自动选取有利方向"；② **pcap 里存在"纯响应会话"（只有服务端包、没有应用字节）→ 整份文件变 3**。做"响应回显不得命中"的方向测试时，必须**同时放一条正常请求**，否则自检直接红。
26. **scapy 载荷类型要归一化**：手工构造的报文体是 `str`、`rdpcap` 读出来是 `bytes`，混在同一 `items` 列表里对混合类型调 `bytes.lstrip(b"\r\n")` 会报 `TypeError: lstrip arg must be None or str`；统计请求数时先 `isinstance(data,(bytes,bytearray))` 再 decode。

## 2026-11-30 · 平台验证步（CVE-2026-116779）落地口径

27. **平台侧一律按「规则名里含 CVE 串」定位规则**（`dsm_update_rule.find_rule` / `dsm_verify_run.check_rule` / `dpi_cve_poc_test` 都吃这条），所以 `pack_release.py` 产出的 `Name` **必须带 `(CVE-xxxx)`**。原先 `Name = 'wr_' + name_zh`，名里没编号 → 导入 100% 成功但 `show --cve` 永远 `[NOT FOUND]` → 发包校验第 1 段 rc=2 假失败（2026-11-30 CVE-2026-116779 实踩）。已在 `pack_release.py` 修：`name_zh` 缺编号自动补 ` (CVE-xxxx)`。
28. **补救通道**：规则已导入但名字不合规时，别删了重导（会占两个 Identifier）。按 Identifier 反查改名即可：遍历 `dr.fetch_all_payload_rules()`，用 `re.match(r'^4000883\s*-', full_name)` 拿 `id`，再 `du.parse_fields(prop页)` → 改 `name`/`zhname` → `du.save()`。脚本模板见任务 `artifacts/06-dpi_ruleverify/过程/dsm_rename_by_id.py`。
29. **cookie 过期不会自动重登**：`dsm_update_rule._session()` 的 `check_session()` 失败时只打印「Cookie 已失效，未回登录流程」，随后继续用旧 cookie 报 NOT FOUND（会被误读成规则不存在）。先 `python dsm_client.py login`（或删 `dsm_cookies.json`）再跑 show/rename/setxml。
30. **事件证据优先取 PayloadLogs 页面原文，别只靠截图**：`pl.fetch_payload_logs_list_html(s, base, host_id=<id>)` 抓列表 HTML，正则剥标签后按 CVE/Identifier 过滤，能得到「时间 / 严重度 / 方向 / 动作 / 协议 / src→dst:port」全字段，可直接贴进验证报告当原文证据（截图看板另存）。
31. **TCP 等价封装能过真实引擎**：离线只建模 TCP，故把 UDP 抓包载荷按方向重排成 TCP 会话（字节不变）既过离线校验，也被 DSM 真实引擎命中并执行「重置」→ 证明本判据不依赖承载层，可放心用 TCP 语料做交付证据。


## 2026-12-15 CVE-2026-28363 · OpenClaw safeBins 长选项缩写绕过 exec 审批（CWE-184）

**可复用判据（字节级，未上平台前为离线实测）**：
- 组件/场景：OpenClaw exec 审批（alidateSafeBinArgv + safeBinProfiles.sort）｜强特征 = **被 ban 长选项的缩写前缀 + 非字母终止符**。
- 实测锚 --compress-prog=（hex 2d 2d 63 6f 6d 70 72 65 73 73 2d 70 72 6f 67 3d），同族扩展 --compress-progra=、--compress-progr=、--compress-pro=；辅证 --files0-fr。全名 --compress-program= 下一字节是字母，被自然排除。
- 攻击包命中 / benign.pcap（sort -k 1）0 命中。

**字面量陷阱（新增）**：
1. **单词 sort 不能单用**：benign 请求体在同偏移（流 390）也出现 sort → sort 只能做同现辅证。
2. **响应侧不可分**：safeBins hardening disabled glob/variable expansion… 警告在 attack 与 benign 响应里各 5 帧都出现；200 OK（SSE）在请求后 453ms 就回，审批/执行在后 → 响应码与响应体都不能当判据。
3. **\r\n\r\n 落在 TCP 段边界**（帧 008=247B 头 / 帧 010=198B body）→ 必须头态→body 态跨段递进，禁 offset="0" 死锚；字节特征是 body 内偏移 155，改注入文本长度即平移。
4. **GNU 长选项区分大小写**（--Compress-Prog 不生效），而 DPI pat 默认不敏感 → 不必为大写写分支，写了只白放宽。
5. **兄弟规则不覆盖**：同产品 4000477（CVE-2026-28391）锚 connection_dest_port 18789 + URI /gateway|/tools/|/api/v1/ + \Wcommand\W + 元字符；本链 URI /v1/chat/completions、body 键 content、**零元字符** → 三处都不匹配，确认是 DPI 缺口。
6. **时延有 2 秒阻断窗口**：特征 t+0.12ms 到齐，执行发生在 t+2.03s（WS 里 TOOL_RESULT/sh: 0: Illegal option -d）→ 主张 drop 不只 log。
