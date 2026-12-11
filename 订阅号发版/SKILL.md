# 订阅号发版 — 飞书「规则研发」订阅号一键发文
> **提交审批是人工动作（2026-11-25 定死）**：流水线只产出草稿（`state=草稿`、`article_id` 落 `output/last-publish.json`）。
> - 默认命令**不带** `--approve`；带 `--approve` 会把草稿提交到审批流，属对外动作。
> - 只有用户当次明确说「提交审批 / 发审批」才加，且报告里必须写明"已提交审批"。
> - 验收口径：`last-publish.json` 的 `state` 必须是「草稿」；出现「待审批/已提交」即为越权。

> **全局铁律（先读）**：执行前必须先读 `E:\AI-应急响应\技能全局约束.md`；其中与本文件冲突时**以全局约束为准**。
> 当前最易复发的一条：**订阅号封面一律用火山方舟 ark，禁止再调豆包网页版**。


输入**本期主通告飞书文档链接**，自动完成：拉标题 → 判轨道 → 查登录态（仅 web 引擎）→ 生成封面并**逐字校验文字** → 去重校验 → 无头建草稿 → 输出**结果截图 + 最终链接**。

**生图只有一条默认通道：火山方舟 Seedream（`--engine ark`，config 里 `coverEngine=ark` 已是默认，无需手动加参数）**。豆包网页版（`--engine web`）**已弃用**，除非用户当次明确要求，否则不要用——它会要求登录态、会弹扫码窗口、封面带水印。

## 在发版全链中的位置（2026-11-20 定版）

本 skill 是发版全链的**最后一环（可选节点）**：GitLab 输入同步 → 主通告 → 自测 docx →
邮件草稿 → 历史档案 → 公司圈 → **订阅号草稿**。全链口径见
`E:\AI-应急响应\skills\ds-release-shared\SKILL.md` §一（含产物血缘表）。

- **同轮产出**：规则库发版时用户说要发订阅号，主通告一出即在**同一轮**建订阅号草稿
  （默认只建草稿），不等确认轮次。
- **修订同步（主通告改了怎么办）**：
  1. 重新 `lark-cli docs +fetch --doc <主通告链接>` 取最新 `<title>`；
  2. **标题没变** → 草稿正文链接不变，什么都不动；
  3. **标题变了** → 封面必须重出（标题逐字校验是硬规则）：先 `gen-pool`/`generate-cover-ark`
     出新封面过 `verify-cover-text.py`，再用 `scripts/set-draft-cover.mjs` **替换既有草稿封面**，
     不重跑 pipeline、不新建草稿（避免「未发送」列表出两条同标题）。
- **绝不重跑上游**：主通告/封面/措辞类修改不触发 GitLab 拉取、SMT、测试等任何上游工序；
  只有输入包本身换了才回到发版 skill 的 S0。
- 本 skill 自身的两道人工卡点（草稿确认、`--approve`）不变。

## 硬规则（YG 定）

1. **全程无头**：发版不再弹出浏览器窗口，只在最后给出结果截图 + 链接（`output/publish-result-<时间>.png`、`output/last-publish.json`）。调试才加 `--show`。
2. **封面文字严格校验**：封面标题必须与文档标题**逐字一致**（错字/多字/少字都硬失败）；标题外不允许出现额外可读文字（软告警）。校验用 `scripts/verify-cover-text.py`（RapidOCR）。
   - **口径澄清（2026-11-19）**：`exit 2` = 标题不一致（缺字/多字/**多出一个标点也算**）→ 硬失败、重生成；`exit 3` = 标题一致但画面另有可读文字 → 不判失败，但 `extras > 0` 就不算 perfect，流水线会继续尝试下一张；3 次都带额外文字时择优采用并打印告警，必须人眼看图。
   - **注意漏检**：`extra_readable` 只收**含中文**的额外文本（且字高 ≥ 标题 35%、OCR 置信度 ≥ 0.80）。画面里的**纯英文/纯数字标语**（例如 `CYBER SECURITY WEEKLY REPORT`）不会被这项捕获，可能 exit 0 直接放行——所以「标题一致」不等于「画面干净」，出图后仍要人眼扫一遍图。
3. **登录态预检仅对 web 引擎有效**：默认 ark 走 API，不需要登录态，流水线会自动跳过整段预检。只有当次显式 `--engine web` 时才需要豆包扫码。**生图阶段同样有兜底**：`generate-cover-web.mjs` 若发现输入框缺失且判定登录失效（会话被踢），自动关掉无头页 → 弹出可见窗口扫码 → 登录成功后重开会话页自动续跑，不再直接失败。**例外**：`--engine ark` 走火山方舟 API，不依赖豆包登录态，整段登录预检自动跳过。
4. **背景必须 AI 生成，标题必须本地叠字**（YG 2026-11-18 改）：AI 只出**无字背景**，严禁让 AI 画任何文字——它的中文排版出过错字（已发生把「威胁防护」写成「威洞防护」的事故）。标题一律用 `scripts/compose-cover.py` 本地叠加，逐字准确、可 OCR 复核。背景池 `pool/backgrounds/<track>/` 可无限复用；`--cover-mode=local` 走本地叠字模式，`coverMode=ai`（旧模式，AI 画字）仅在明确需要时用。
   - **当前实际状态（2026-11-19 核对）**：`config.coverMode` 仍是 `"ai"`，即线上跑的是「AI 直接画标题 + OCR 逐字校验」；`local`（AI 背景 + 本地叠字）是现成备选，切换只需 `--cover-mode=local`，但注意 local 模式的眉题/徽标会被 OCR 判成标题外文字（见下方 playbook 与 backlog 第 1 条）。
   - 2026-11-19 补充：`--engine ark`（Seedream 5.0 flash）实测中文逐字正确率已可用（4 张里 1 张自造了 4 个中文标签 + 一句英文标语），**所以 `coverMode=ai` 也不再等于"随便让 AI 画字"**——出图必须过 `verify-cover-text.py`，标题外文字一律人眼看图。
   - 囤背景：`node scripts/gen-backgrounds.mjs --track release --count 3`（每张都过 OCR 无字检查，有字直接丢弃不入池）；加 `--engine ark` 免登录态
   - 本地叠字：`pipeline.mjs --cover-mode=local` —— 背景池随机取一张 + 上下随机排版 + 期数徽标自动从标题抽取
5. **发送完就清理**：第 4 步存完草稿/提交审批后，自动跑 `scripts/cleanup.mjs` 清掉 `output/` 中间产物，只留 `last-publish.json`、最近 2 张后台截图、最近 1 个运行日志；封面留在 `history/<track>/`。调试要留中间文件加 `--no-clean`。

## 触发

在 `E:\AI-应急响应\订阅号发版` 下说「订阅号开始发版」「开始发版」「发订阅号」，或给出主通告/周报/检测通告链接。按内容选轨道：

| 轨道 | 适用内容 | 封面策略 |
|---|---|---|
| `release` | 规则库发版（虚拟补丁/漏洞扫描/Webshell/IOA/系统漏洞/容器安全） | **先取本地封面池存货**（按标题精确命中），池里没有才现生成 |
| `weekly` | 漏洞专项周报 | 固定模板 `assets/weekly-template.png`，图生图只换文字；同样**池优先** |
| `detect` | 专项漏洞检测 | **每次现生成**（雷达/靶心/告警警示风），与近3期只防「同一张」 |

轨道判定：标题含「周报」→ weekly；含「检测」→ detect；其余 → release。用户显式 `--track` 优先。

**注意（2026-11-19 修文档口径）**：`pipeline.mjs` **不会自己判轨道**，`--track` 不写就一律当 `release`。所以按标题选轨这一步必须由执行者做完再传参——先 `lark-cli docs +fetch --doc "链接"` 取 `<title>`，判完再跑。曾按旧文档理解直接跑「…发现与检测」那条，差点把专项漏洞通告按 release 的深蓝风格出图。

## 执行

```powershell
cd E:\AI-应急响应\订阅号发版
node pipeline.mjs --doc "主通告文档链接"                       # 规则库发版（默认，池优先）
node pipeline.mjs --doc "周报链接" --track weekly              # 周报
node pipeline.mjs --doc "检测通告链接" --track detect          # 检测（每次现生成）
node pipeline.mjs --doc "..." --type art                       # 正文直接进订阅号
node pipeline.mjs --doc "..." --approve                        # 提交审批（需用户确认后）
node pipeline.mjs --doc "..." --no-clean                       # 保留 output 中间文件（调试）
node pipeline.mjs --doc "..." --dry-run                        # 只跑到封面阶段，不发文（验池）
node pipeline.mjs --doc "..." --no-pool                        # 本次跳过封面池，强制现生成
node pipeline.mjs --doc "..." --track detect --engine ark       # 火山方舟 API 出图（免登录、无水印、12~20s）
node pipeline.mjs --doc "..." --allow-text-mismatch             # 标题不一致仍继续（人眼已确认，慎用）
node scripts/cleanup.mjs [--dry]                               # 单独清理（--dry 只列清单）

# 批量预生成封面入池（发版前有空时先囤货；release / weekly 用）
node scripts/gen-pool.mjs --track release --title "本期标题" --count 3
node scripts/gen-pool.mjs --track weekly --titles "标题A||标题B" --count 2
node scripts/gen-pool.mjs --track weekly --title "本期标题" --count 2 --engine ark   # 火山方舟 API，免豆包登录
node scripts/generate-cover-ark.mjs --track release --title "本期标题" --size 1472x627 --out output/cover.jpeg  # 单张直出
```

流水线 4 步：`[1/4] lark-cli docs +fetch 拉标题` → `[2/4] 取池 or 生封面（engine=web/ark）+ 文字校验 + 去重` → `[3/4] Playwright 无头填编辑器` → `[4/4] 存草稿并输出截图+链接` → `[清理] 删 output 中间文件`。

## 封面池（release / weekly 用）

- 目的：**别把豆包生图放在发版关键路径上**。提前批量出好带本期标题的封面存 `pool/<track>/`，发版时按「轨道 + 标题」精确命中，`pipeline` 直接把存货拷进 `output/` 并**删掉池里那份**（用完即删，一期一张）。
- 入池门槛与现生成一致：逐字校验必须过标题（退出码 0 或 3），且与 `history/<track>` 近 3 期、池内已有存货的 dHash 距离都不低于 `dedupPolicy.recentThreeMin`（默认 4）。
- `pool/<track>/index.json` 是清单（`title / file / at / extras / extraDist`），手删图片后下次读索引会自动剔除僵尸条目。
- 池为空 / 没命中 / 加 `--no-pool` → 自动回落到现生成，行为与以前一致；`detect` 轨道默认不进池（`config.coverPool.tracks`）。
- 建议节奏：release 拿到文档标题后先 `gen-pool --count 3` 囤一期；weekly 期数可预测，可一次囤 2~3 期。
- **改过提示词模板要清池**（2026-11-19）：池里存货是当时模板的产物，改了 `config.tracks.*.promptTemplate`（比如加了 `{lastChar}` 句末约束、把「居中」改「左三分之一」）之后，旧存货风格/风险都跟新口径不一致。改模板后：`--no-pool` 跑一期验证，或手动清空 `pool/<track>/`（`take()` 命中即删，也可直接删文件，索引会自动剔除僵尸条目）。

## 封面来源

两个引擎，共用 `verify-cover-text.py` 逐字校验与去重口径，用 `--engine web|ark` 或 `config.coverEngine` 切换：

- **web（默认）**：`scripts/generate-cover-web.mjs`，豆包网页版按提示词生成 → `dewatermark.py` 去角标。要登录态，会抓聊天图，偶发被踢。
- **ark**：`scripts/generate-cover-ark.mjs`，火山方舟 Ark `/api/v3/images/generations`（模型 `doubao-seedream-5-0-flash-260915`）。无登录态、无抓图、`watermark:false` 出图自带无角标（省掉去水印）、单张 12~20s、可并发。支持 `--attach` 传参考图（weekly 模板图生图，保版式只换字），实测模板背景/配色/图标完整保留。
- 豆包未登录：流水线自动弹出豆包窗口扫码登录，扫完继续生成（仅 web 引擎）。
- 生图失败或 3 次文字校验都不通过：直接报错退出并保留候选图，重跑前先修登录态/查 API Key；不做任何本地替代封面。
- **草稿已建、只想换封面时别重跑 pipeline**：重跑会再建一条同标题草稿（「未发送」列表变 2 条）。正确姿势是 `generate-cover-ark.mjs` 单张直出 → 过 `verify-cover-text.py` → `node scripts/set-draft-cover.mjs <新封面>` 直接替换既有草稿封面（按 `output/last-publish.json` 的 editorUrl 打开）。这条比删草稿再重跑省事得多。

### Ark 通道参数要点（2026-11-19 实测）

| 项 | 值/结论 |
|---|---|
| Key | `config.ark.apiKey`，或环境变量 `ARK_API_KEY`（优先） |
| 尺寸下限 | 面积必须 **≥ 921600px**，否则 400 `InvalidParameter`。`1280x720` 是下限；2.35:1 首图用 `1472x627`（1472×627=922944 ✓），`1280x544` 会直接报错 |
| 尺寸兜底 | `generate-cover-ark.mjs` 会自动等比放大到合法面积并打印提示 |
| 中文准确率 | 5.0 flash 对 20 字以上标题逐字准确；但**会自行添加中文标签/英文标语**（实测原版提示词一次出图就自造「漏洞监测/风险分析/安全防护/应急响应」+ `CYBER SECURITY WEEKLY REPORT`），故提示词里要显式禁止，出图仍必须 OCR 校验 |
| 版式控制 | 提示词写「标题放左侧约三分之一区域」比「居中排版」稳定，右侧留给图形不易糊字 |
| 计费观测 | 响应 `usage.total_tokens` 约 3600/张（带参考图 `input_images=1`） |

## 文字校验的判定

`scripts/verify-cover-text.py --image x.png --expect "文档标题" --json rep.json`
- 退出码 0：标题一致且标题外无可读**中文** → 通过
- 退出码 2：标题与文档不一致（缺字/多字/错字，**多出一个标点也算**），流水线重新生成（最多 3 次），仍不一致就报错退出
- 退出码 3：标题一致但画面出现额外可读文字（如背景中文标签）→ 软告警，人工看一眼
- 退出码 1：**OCR 引擎不可用**（本轮踩过：用系统 `python 3.13` 跑会报 `No module named 'rapidocr_onnxruntime'`）→ 必须用 `C:\Users\xiaowang\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe`
- 报告字段：`got_raw`（识别原文）、`missing_chars`、`extra_chars`、`extra_readable`
- **漏检提示**：`extra_readable` 只收含中文的额外文本，纯英文/数字标语抓不到 → 标题对 ≠ 画面干净，出图后仍要人眼扫一遍

## 去重口径（2026-11-18 放宽）

YG 口径：**近 3 期不必每期全新构图，但也别每次都用同一张。** 所以拆成两个阈值，写在 `config.json` 的 `dedupPolicy`：

| 条件 | 阈值 | 含义 |
|---|---|---|
| 较**最近 1 期** dHash 距离 | `recentOneMin: 8` | 相邻两期必须明显不同 |
| 较**近 3 期**最小距离 | `recentThreeMin: 4` | 只要不是同一张就放过 |

`weekly` 轨道是固定模板换字（`dedup: false`），不参与这套阈值。

## 收尾清理（发送完成后自动执行）

第 4 步存完草稿 / 提交审批后，流水线自动跑 `scripts/cleanup.mjs`；清理失败不影响发版结果，只提示手动补跑。失败退出（封面没生成、文字校验没过）**不清理**，候选图和 verify 报告留着排查。

| 保留 | 删除（`output/` 根目录其余全部） |
|---|---|
| `output/last-publish.json` | `candidate_*.*`（web 出 `.png`、ark 出 `.jpeg`） |
| 最近 2 张 `publish-result-*.png` + `publish-result.png` | `verify_*.json`、`verify*.stdout.txt` |
| 最近 1 个 `*.log` | `probe/explore/qr/doubao/cleanup/delete-*` 调试截图与 json |
| `history/<track>/*`（封面归档，web 是 `.png`、ark 是 `.jpeg`） | `body*.html`、`docimg_*.png`、`cover_*.png`、`test-img.jpg`、`weekly-test*.png` |
| `profile/`、`profile-doubao/`、`assets/`、`scripts/`、`config.json` | `_*.py` / `_*.mjs` / `_*.json` / `_*.txt` 临时探测脚本 |

```powershell
node scripts/cleanup.mjs                 # 按默认规则清理
node scripts/cleanup.mjs --dry           # 只列待删清单，不删
node scripts/cleanup.mjs --keep-result 5 --keep-log 3   # 多留几张截图/日志
node pipeline.mjs --doc "..." --no-clean # 本次不清理（调试）
```

## 两道人工卡点

1. **草稿确认**：默认只建草稿，用户到「内容管理」核对标题/链接/封面后确认；
2. **提交审批**：确认后重跑加 `--approve`（会重新生成封面），或后台手动点提交审批。禁止未经确认直接 `--approve`。

## 关键文件

- `config.json` — 三轨道提示词（`{title}` / `{lastChar}` 替换）、模板图、去重开关、`coverPool`（池开关/轨道）、`dedupPolicy`（两级去重阈值）、`coverEngine`（web/ark）、`ark`（apiKey/model/baseUrl/size/minArea）
- `pipeline.mjs` — 编排（取池 → 登录预检[仅 web] → 封面生成/校验/去重/择优 → 无头发文 → 收尾清理；`--engine` / `--track` / `--dry-run` / `--no-pool` / `--allow-text-mismatch`）
- `scripts/cover-pool.mjs` — 封面池读写（`put` / `take` / `listPool`；`take` 命中即拷走并删存货）
- `scripts/gen-pool.mjs` — 批量预生成封面入池（`--track` / `--title` 可重复 / `--titles "A||B"` / `--count` / `--show` / `--engine web|ark`）
- `scripts/generate-cover-ark.mjs` — 火山方舟 Seedream 生图通道（`--track/--title` 套模板或 `--prompt` 直给；`--attach` 参考图；`--size`；输出 `ARK_RESULT {...}` JSON 行）
- `scripts/browser.mjs` — 受控 Chrome/CDP 接入（可选，默认走无头 profile）
- `scripts/publish.mjs` — 编辑器填报 + 截图 + `output/last-publish.json`
- `scripts/cleanup.mjs` — 发送完成后清 `output/` 中间文件（`--dry` 预览，`--keep-result/--keep-log` 调保留数）
- `scripts/delete-draft2.mjs --match "关键词" [--match2 "15:48"]` — 删草稿（确认按钮是**确定删除**）
- `scripts/set-draft-cover.mjs <新封面.jpg|.png>` — **不新建草稿**，直接替换既有草稿封面（按 `output/last-publish.json` 的 editorUrl 打开，点封面「编辑」→「上一步」→上传 →确定→保存；ark 出的 `.jpeg` 直接用，别改名成 `.png`）
- `scripts/probe-manage.mjs` — 看「未发送」列表当前状态
- `scripts/verify-cover-text.py` / `dewatermark.py` / `compare-covers.py`
- `history/{release,weekly,detect}/` — 各轨道封面归档（去重只比同轨道最近 1/3 期）
- `pool/{release,weekly}/` — 封面池存货 + `index.json`（用完即删，空目录可留）
- `profile/`、`profile-doubao/` — 飞书订阅号 / 豆包登录态

## 经验与坑

- **豆包「已登录」误判（2026-11-18 实录）**：未登录的豆包首页也有输入框，`doubao-login.mjs` 旧判定只数输入框 → 秒判成功、窗口闪一下就没，接着无头生图 180s 超时（`doubao-timeout.png` 里右上角还挂着「登录」）。已改为「有输入框 **且** 页面没有『登录』按钮（`button:has-text("登录")`）」才算登录成功；判完再用 `check-doubao-login.mjs` 复核 `hasEditor>0 && hasLogin==0`。
- 封面 AI 背景容易自带「规则库版本发布/特征库升级/威胁防护」这类中文小标签，甚至写错字（本期首版把「威胁防护」写成「威洞防护」）。`verify-cover-text.py` 只把标题判硬错，标签属软告警——**软告警一定要人眼看图**，别直接发；换图用 `scripts/set-draft-cover.mjs` 覆盖既有草稿，避免重跑 pipeline 产生重复草稿。
- **提示词里不能出现「主题侧重：规则库版本发布…」这类词表**（2026-11-18）：豆包会把它们当画面文字画成标签，还顺带写错。`config.json` 三条模板已改成「用图形表达意味，绝不把主题词写进画面」。另外同一句提示词连生 3 次，构图基本雷同（dHash 只差 22），纯属浪费——要么换提示词变体，要么用封面池提前囤图。
- **封面池（2026-11-18 上线）**：release/weekly 走「先取池、池空再生成」，`take()` 命中即删存货；`gen-pool.mjs` 批量入池时同样过逐字校验与去重。好处是把豆包登录/生图这段不确定性挪出发版关键路径。
- **Ark / Seedream 通道（2026-11-19 接入，YG 试用结论）**：
  1. 同一条 `curl`（`doubao-seedream-5-0-flash-260915`, `1280x720`, `watermark:false`）实测 15s 出图，中文标题逐字准确、无角标。**网页版那套登录态/抓图/懒加载污染/会话互踢的问题一次性消失**。
  2. 但模型仍会自造文字：原始「网络安全」提示词那版，4 张里 1 张自己加了 4 个中文标签 + `CYBER SECURITY WEEKLY REPORT`，OCR 直接判 exit 2。**证明 `verify-cover-text.py` 这道闸门不能省**，提示词里也补了「不要自行添加中文小标签、不要英文标语」。
  3. weekly 轨道用 `--attach assets/weekly-template.png` 图生图，模板的星空底/电路框/警示牌/盾牌图标全部保留，只把旧文字换成新标题——比网页版上传参考图稳。
  4. 尺寸低于 921600 像素直接 400，2.35:1 首图要用 `1472x627`；脚本已做等比放大兜底。
  5. `config.coverEngine` 默认仍是 `web`（不动现有发版节奏），要用 API 就 `--engine ark` 或改这一项。
  6. **长标题句末会自动补句号（2026-11-19 实测 6/6）**：只写「标题末尾不要加句号」没用，模型照样补 `。`，`verify-cover-text.py` 判 exit 2，pipeline 3 次全废。有效写法是**点名最后一个字**：模板里放 `{lastChar}` 占位符 →「原标题最后一个字是「测」，写完这个字画面文字就立即结束，后面不要补句号、不要补逗号、不要补任何标点符号」，实测 3/3 干净、pipeline 一次过。`{title}`/`{lastChar}` 由 `pipeline.mjs`、`gen-pool.mjs`、`generate-cover-ark.mjs` 统一替换。
- **AI 画不出 `OAuth2` 这种混排 token（2026-12-01 实录，AVE-2026-120741）**：标题含 `RabbitMQ OAuth2` 时，ark 直接画字 7/7 把 `OAuth2` 画成 `Obach2/Ootach2/Auoch2`（4× 放大 OCR 复核置信度 1.00 → 是图面真错），连「逐字符点名」提示词也救不回来。**这类标题别再烧图，直接 `--cover-mode=local`（AI 出无字背景 + 本地叠字）**。
- **compose-cover.py 行尾「（」被 OCR 漏检（2026-12-01 修）**：`wrap_text()` 会把全角「（」留在行尾（`…获取漏洞（`），单条细笔画 RapidOCR 整块漏检 → verify 判 `missing_chars="("`，误判封面不合格。已加**行尾禁则**：左括号不许落行尾、挪到下一行行首（修后 `（AVE-2026-120741）` 整行 score 0.98，verify exit 0）。凡「…漏洞（CVE/AVE-编号）」这类标题都会踩，已根治。
- **local 模式的两点注意（2026-12-01）**：① `pipeline.mjs` 的 local 分支**不跑 verify**（校验只在 AI 生图分支里），必须自己补一次 `verify-cover-text.py`；② local 分支会带上 `config.compose.eyebrow`（「亚信安全规则研发组」），眉题会被 OCR 并进标题块 → exit 2。要 exit 0 就用「`gen-backgrounds.mjs --engine ark` 出无字背景 → `compose-cover.py`（不带 --eyebrow）→ verify → `compare-covers.py` → 归档 → `publish.mjs`」手动链。
- **compose-cover.py 折行（2026-11-19 修）**：长标题原来会在「第」处断行，出现「…· 第」+「18 期」这种拆开期数的版式。已给换行器加「`第 N 期` 整块不可拆」+ 行首禁则扩展（标点、数字、`·` 都不许落行首）。

- 豆包网页版和用户自己浏览器里的豆包会话会互踢（重新扫码登录会挤掉另一处），自动化 profile 常掉登录 → 掉了就扫码登录，封面只认豆包生成的结果，不本地画图兜底
- 生图阶段加 `--show`（pipeline 会透传给 `generate-cover-web.mjs`）成功率更高，无头偶发抓不到新图；跑前最好 `--skip-login-check` 省掉一次额外实例，减少被踢概率
- **长标题（60 字以上）封面校验**：豆包会把标题折成 2~3 行，背景 AI 乱码块的字高可能比标题还大；`verify-cover-text.py` 已改成「按行聚类 → 取字符数最多的块当标题区」，不再用全局最大字高阈值（旧逻辑会漏掉 `（AVE-2026-110091）` 这类括号段，误判标题不一致）
- 豆包发送消息后 SPA 会跳 URL，轮询期间 context 会销毁 → `generate-cover-web.mjs` 已做导航容错 + 基线重建
- **2026-11-17 长标题一期实录（detect 轨道，标题 60+ 字）**：
  1. 无头首跑 180s 超时，截图里页面是空白「新对话」+ 右上角有「登录」→ 会话被踢，不是脚本 bug；重新扫码后加 `--show` 一次成功
  2. 三张候选图标题其实都对，旧校验却全判不一致（`（AVE-2026-110091）` 被漏、背景乱码被算成标题）→ 校验逻辑已改为按行聚类取块，复验 3/3 识别完整
  3. 结论：这类长标题不要急着 `--allow-text-mismatch`，先看 OCR 的 `title_boxes` 是不是把标题拆错/漏段
- **豆包历史图懒加载会污染基线（2026-11-17 第41期实录）**：发送前直接数 `img` 只有 21 张 CDN 图，发送后滚到底又多渲染 13 张历史图 → 被当成本次新图抓走，前两次抓到的其实是上一期 DataEase 那期的封面，标题当然对不上，白跑两次生成。已修：`generate-cover-web.mjs` 抓图前先 `snapshotImageSrcs()` 把聊天记录滚一遍（顶 → 底 → 复位）再建基线（实测 21 → 32 张），导航跳转后重建基线也走同一函数
- 手动补发（跳过 pipeline 直接用 `publish.mjs`）时，去重要在归档前比：先 `compare-covers.py 候选图 history/<track> 3`，再 `Copy-Item` 进 history，否则会跟刚归档的自己比出 0
- 豆包附件预览是 `blob:`，抓图只认 `https?://*imagex|bytecdn|byteimg*`
- 订阅号编辑器在新标签页打开（`create-article?type=1` 图文 / `type=4` 链接）；页面改版先跑 `scripts/probe-*.mjs` 校准
- 草稿列表行在 Playwright 里常被判「不可见」，点删除要 `click({force:true})`，确认按钮文案是 **确定删除**
- 订阅号没有单篇公开链接：草稿只能从「内容管理」或 `create-article?...&folderId=<id>` 进入，所以交付链接给这两条
- 发文摘要留空；设置项仅勾「允许分享」（默认已勾）
- 同一标题重复跑会产生重复草稿，用 delete-draft2.mjs 按关键词+时间清理

## 发版检查清单（每轮照着走，2026-11-19 定）

1. **拉标题**：`lark-cli docs +fetch --doc "链接"` → 取 `<title>`（租户域 `asiainfo.feishu.cn` 与 `oa.feishu.cn` 的 token 都能用）。
2. **判轨道并显式传**：含「周报」→ `--track weekly`；含「检测」→ `--track detect`；其余 → `--track release`。**不传就默认 release**，模板与配色都会错。
3. **选引擎**：`release`/`weekly` 先看 `pool/<track>/index.json` 有没有本期标题的存货；没有就用 `--engine ark` 现生成（12~20s，免登录）。只有明确要豆包那种风格时才留 `web`。
4. **首跑不加 `--approve`**：只建草稿。加 `--approve` 前必须人工确认（见下）。
5. **打开 `output/publish-result.png` 看三件事**：封面文字与标题逐字一致、封面不是旧图、跳转链接是本文档。
6. **人工确认后**才 `--approve` 重跑或后台手点提交审批。
7. **交付两条链接**：内容管理 + 编辑页（`create-article?...&folderId=<id>`）；output 已自动清理，封面归档在 `history/<track>/`。

## 卡点处置 playbook（三分钟定位）

| 症状 | 判别 | 处置 |
|---|---|---|
| 文字校验 exit 2，`missing/extra` **只有标点** | 看图：图上有 `。` → 模型句末补标点；图上没有 → OCR 抖动（本轮实测漏过全角「，」） | 模型补标点已由 `{lastChar}` 提示词治理；OCR 抖动直接重跑一次，别急着改提示词 |
| 文字校验 exit 2，**有实质汉字多/少** | 模型真错字 | 重跑；同一处连续 2 次错 → 换措辞或缩短标题约束句，仍不行用 `--engine web` 交叉验证 |
| 文字校验 exit 2，`extra_readable` 是**眉题/徽标** | `--cover-mode=local` 时 OCR 把「亚信安全规则研发组」「第18期」并进标题块（图面本身没错，属已知假阳性） | 人眼看图确认后：加 `--allow-text-mismatch`，或本次改用 `ai` 模式 |
| 3 次全废、退出码 1 | 候选图保留在 `output/candidate_*`，`verify_*.json` 也在 | 先读 `got_raw` 与图，按上面三行归类；**不要**上来就 `--allow-text-mismatch` |
| 封面池没命中 | 命中要求标题 **逐字**（`normKey` 只去空白） | 比对 `index.json` 里的标题：多空格、全角/半角括号不一致都会 miss |
| 「未发送」列表出现 2 条同标题 | 之前跑过一次 | 换图用 `set-draft-cover.mjs`；删旧草稿用 `delete-draft2.mjs`（**破坏性，需用户确认**） |
| `history/<track>/` 同标题 `.png` + `.jpeg` 并存 | ark 出 jpeg、web 出 png，归档按「标题 + 原扩展名」 | 正常现象，去重会各比一次；介意就手动删旧的 |
| PowerShell 红字 `NativeCommandError … getdata is deprecated` | Pillow 的 DeprecationWarning 走 stderr，被 pwsh 当错误染色 | **不是失败**，只看 `exit code` 和脚本自己的输出 |
| HTTP 400 `InvalidParameter: image area must be at least 921600` | 尺寸面积不足 | 用 `1280x720` 或 2.35:1 的 `1472x627`；脚本会自动等比放大 |
| HTTP 401/403 | Key 失效/无权限 | 换 `config.ark.apiKey` 或设 `ARK_API_KEY` 环境变量（优先） |

## 成本与耗时基线（2026-11-19 实测）

| 环节 | 耗时 | 备注 |
|---|---|---|
| ark 单张生图 | 12~20s（含下载） | `total_tokens` ≈ 3600/张；带 `--attach` 记 `input_images=1` |
| OCR 逐字校验 | 3~8s/张 | RapidOCR，runtime python 已装（`C:\Users\xiaowang\.dsh\dsh-runtimes\…\python.exe`；**系统 python 3.13 没装，别用它**） |
| 发文落草稿 | ~25s | Playwright 无头填标题/链接/封面/保存 + 截图 |
| 端到端（1 次通过） | ~1.5 分钟 | 本轮 17:08:32 出封面 → 17:08:57 草稿完成 |
| web 引擎单张 | 60~180s，且有登录/抓图失败风险 | 这也是 ark 通道的主要收益 |

## 优化 backlog（确认值得做，尚未实现）

按收益排序。实现时保持「文字必须过 OCR 校验」这条红线不变。

1. **`verify-cover-text.py` 加 `--allow-extra TEXT`（可重复白名单）** —— 解决 `--cover-mode=local` 眉题/徽标被判硬失败的问题。定位：`extra_readable` 过滤后再判定；报告里记 `allowed_extra: []`。
2. **句末标点宽容开关 `--ignore-trailing-punct`（默认关）** —— 现在靠 `{lastChar}` 提示词治好，但仍建议留兜底：标题末尾多出 `。，、` 时降级为软告警（`trailing_punct: true`），别为一个标点白烧 3 张图、白等 1 分钟。
3. **`gen-pool.mjs` / `gen-backgrounds.mjs` 加 `--concurrency N`** —— ark 无登录态、脚本无共享状态，串行 3 张 45s vs 并发 3 张 ~18s。实现：`Promise.all` + 每次尝试独立 `out` 路径（校验/去重仍逐张串行跑，避免 OCR 抢 CPU）。
4. **`pipeline.mjs --track auto`** —— 按标题自动判轨道（含「周报」→weekly、含「检测」→detect），显式开启才生效。本轮的教训就是「文档写了判定规则、代码没实现」。
5. **`generate-cover-ark.mjs` 按 `--out` 扩展名转码** —— 现在 jpeg 内容可能落在 `.png` 名下（靠浏览器嗅探能显示，但 MIME 不干净）。要统一就调 runtime python PIL 转一次。
6. **`history` 归档去重/覆盖策略** —— 同标题重跑会并存两份（不同扩展名），dHash 各比一次。建议归档名带时间戳 + `--overwrite-archive`。
7. **`config.ark.apiKey` 迁到 `.env`** —— 现在明文躺在 `config.json` 里，容易被转发/误提交。`ARK_API_KEY` 已优先读取，删掉那行 + 文档化即可。
8. **失败时保留全部候选图** —— 现在只在整体失败时保留；成功时被 `cleanup` 清掉，事后无法对比「落选那张差在哪」。建议 `--keep-candidates`。
9. **`extra_readable` 覆盖英文/数字标语** —— 现在的过滤条件是「含中文 + 字高 ≥ 标题 35% + score ≥ 0.80」，纯英文标语（`CYBER SECURITY WEEKLY REPORT` 这类）完全漏检，靠人眼兜。建议加 `--extra-latin`（默认开）把高置信度拉丁字母块也列入 `extra_readable`，代价是背景里的伪代码纹理可能误报，需要配字高/长度阈值。
10. **`pipeline.mjs --recover-cover`（换封面不重建草稿）** —— 把「`generate-cover-ark` 出图 → `verify-cover-text` 校验 → `set-draft-cover` 替换」串成一条命令，直接作用于 `output/last-publish.json` 里的草稿。本轮为换一张封面重跑 pipeline，代价是多出一条同标题草稿 + 一次多余发文流程。
11. **`probe-manage.mjs` 打印每行标题/时间/草稿 id** —— 现在只输出 `rows: 2 links: 4`，看不出哪条是旧的，得靠人开后台。建议解析列表行的标题 + 创建时间 + `folderId`，输出 JSON，便于判断"删哪条"。
12. **`delete-draft2.mjs` 支持精确定位** —— 同标题两条时只能靠 `--match` + `--match2`（时间串）猜；建议支持 `--folder-id <id>`（`last-publish.json` 的 editorUrl 里有）或 `--index N`，删之前先把命中列表打出来给人确认。

## 决策记录

- **`config.coverEngine` 暂不切默认 ark（2026-11-19，YG 试用后）**：历史 `history/` 里几期都是豆包风格，突然全换会让封面风格断档；且 ark 走计费。先用 `--engine ark` 逐期试用，连续几期顺畅后再考虑改默认。
- **轨道判定仍由人（或 agent）显式传 `--track`**：宁可多一步确认，也不要让脚本猜错风格——专项漏洞通告用 release 深蓝版式是明显的问题。
