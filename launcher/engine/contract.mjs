// engine/contract.mjs — 步骤产物契约 + 校验闸门（2026-12-03）
//
// 解决的核心问题：同一步在不同任务里产物结构完全不同（截图命名/数量/文档名各写各的），
// 因为 `step.artifact` 只是一句自然语言描述，worker 自由解释，引擎也不校验。
// 这里把「该产出什么」变成可执行契约，引擎合并结果时逐条核对，不合格直接判 failed 并写明缺什么。
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { TMP as PROJ_TMP } from './paths.mjs';

// 契约定义
//   docs:       必须存在的文档（正则匹配文件名）
//   images:     至少几张图片
//   namedImages: 必须出现的图片文件名模式（如 DSM 四图）
//   files:      必须存在的具体文件名（正则）
//   pcap:       必须存在的流量包（正则）
//   forbid:     不允许存在的文件（正则）——出现即判 failed（如 fixed.pcap、截图1.png 这种命名）
//   groupText:  发群文字字数上限
// disp（展示层白名单）在 scheduler.mjs 的 DISPLAY_KEEP，两者分开：契约管"必须有/不能有"，展示管"前端只列哪几个"。
export const CONTRACTS = {
  judge: {
    docs: [/研判报告|研判.*\.md$/],
    files: [/verdict\.json$/],
    images: 0,
  },
  // 2026-12-03 用户定：前端只显示 复现文档 + 复现截图 + 终端 PoC 取证；
  // pcap 两份（attack=完整攻击链 / attack_root=漏洞核心触发点），修复版不再抓包（截图足够）
  dpi_deploy: {
    docs: [/复现文档/],
    images: 2,
    pcap: [/^attack\.pcap$/, /^attack_root\.pcap$/],
    namedImages: [/term-poc|terminal|终端/i],
    forbid: [/^fixed\.pcap$/i, /^(截图|屏幕截图|image|screenshot)\s*\d*\.[a-z]+$/i],
    // 2026-12-09 用户定：**POC 必须上展示层**。它是「怎么打穿的」直接证据，
    // 缺了它前端只能看结论、看不到利用链，规则/复核人员没法自查。
    // poc 字段 = 至少要有 1 个能重现攻击动作的脚本/载荷（attack*/poc*/exploit*/payload*）。
    // 注意：纯工具脚本（capture_*.sh / shots_*.py / dumppcap.py）不算 POC。
    poc: 1,
    // 2026-12-09 用户定：**四层真伪自检必须是复现文档的强制章节**。
    // 起因：141500 用自建 Java 语义等价服务冒充 AEM 却标 L1——第 1 层（环境）是假的，
    // 第 3 层证据再硬也全链作废。事后把四层自检写成规范还不够，必须由契约硬校验，
    // 否则 worker 可以只在脑子里过一遍、文档里不留痕，复核时无法追溯。
    // 这里要求复现文档出现「复现真伪自检」章节标题即可（内容质量靠人工复核，不搞正则判内容，
    // 避免又出现"判据本身误伤"的老问题：之前 OCR/假回显两次都是规则太死误杀合格产物）。
    reproSelfCheck: /复现真伪自检|四层真伪自检/,
    // 第 1 层硬要求（用户明确点名的两层之一）：文档必须写明制品来源，否则无法证明"打的是真产品"。
    // 只认客观痕迹，且必须**指向制品本身**：
    //   · 镜像 digest ——  @sha256:xxxx（docker 的不可变标识）
    //   · 镜像名 + sha256 同句出现
    //   · 官方镜像 / 官方安装包 / official image / 授权实例
    // ⚠️ 不能用裸 `sha256`：复现文档里普遍有 `SHA256SUMS.txt`（那是 **pcap 完整性校验**，
    //    跟"制品来源"无关），裸匹配等于白送通过 —— 首版实测就踩了这个坑。
    artifactProof: {
      label: '环境真伪（制品来源）',
      // 2026-12-09 补（CVE-2026-142748 误伤）：原判据只认「容器镜像 / 安装包 sha256」，
      // 但**操作系统自带组件**（IIS / .NET Framework / 系统 dll）根本没有镜像和安装包，
      // 它的真实来源证据是：注册表里的 Version/Release + dll 的 FileVersion。
      // 这反而是更硬的证据——系统组件的版本号攻击者伪造不了。
      // 2026-12-15 再补（CVE-2026-28363 误伤）：**包管理器官方制品**（npm/PyPI/gem/nuget/maven）
      // 同样没有镜像/安装包——它们的来源证据是 registry 域名 + 官方包名@版本 + lockfile integrity sha512。
      re: /@sha256:[a-f0-9]{12,}|(?:镜像|镜像名|image)[^\n]{0,40}sha256|官方镜像|官方安装包|official\s+image|授权实例|厂商授权|安装包校验值|HKLM[\\\/]+SOFTWARE[^\n]{0,80}(?:Version|Release)|系统自带|Windows\s*自带|操作系统自带|FileVersion|内置组件|随\s*Windows\s*提供|官方\s*(?:npm|pypi|gem|nuget|maven|pip)\s*包|(?:npm|pypi|gem|nuget|maven)\s*(?:registry\s*)?官方包|官方\s*(?:包|仓库)[^\n]{0,24}(?:npm|pypi|registry)|registry\.npmjs\.org|npmjs\.(?:com|org)|pypi\.org|rubygems\.org|nuget\.org|integrity[^\n]{0,16}sha512/i,
    },
    // OCR 断言（2026-12-03 用户定）：终端取证图必须真的拍到「提示符 + 命令行 + 判定结论」。
    // 判定字串池按 OCR 实测噪声放宽：0 常被识别成 o/O（200 → 2oo），所以状态码用 2[0oO][0oO]。
    ocr: [{
      label: '终端 PoC 取证截图',
      match: /term-poc|terminal|终端/i,
      must: [
        // 2026-12-16 修（CVE-2026-127507 误杀）：真实 PS1 常带完整 cwd——
        // `root@ubuntu-VMware-Virtual-Platform: /home/ubuntu/cve127507#`（冒号后还有绝对路径），
        // 旧判据 `/root@\S*\s*[#\$]/` 要求 #/$ 紧跟在 root@host 后面 → 合格取证图被判 failed。
        // 放宽为：root@ 后同一行 120 字符内出现 #/$ 即可（仍要求真提示符，不降低取证要求）。
        { re: /root@\S+[^\n#\$]{0,120}[#\$]|[A-Za-z]:[\\\/\(1l|][^\n>]{0,60}>|PS [A-Za-z]:|管理员:.*[A-Za-z]:/i, why: '终端提示符（root@host:~# / C:\\...>）' },
        { re: /uid\s*=\s*0|whoami|administrator|VULNERABLE|\[verify done\]|RESULT[^\n]{0,24}(OK|PASS|SUCCESS)|status\s*[=:]\s*2[0oO][0oO]|HTTP[^\n]{0,12}2[0oO][0oO]|written|写入成功/i, why: '判定结论（RESULT OK / verify done / HTTP 200 / uid=0 / 写入成功）' },
        // 2026-12-07 放宽：原来只认 python/sdpython/curl，把 "bash /root/xxx.sh" 这类合法取证判成不合格
        // （CVE-2026-145672 的 shots_poc_145672.sh 就被误杀）。现在接受常见解释器 + 脚本路径。
        // 2026-12-09 再放宽（CVE-2026-141353 误杀）：原写法 `解释器\s*\S*扩展名` 要求解释器与脚本名之间
        // 只能有一个非空白串，遇到 `python3 -u attack_trick_vs.py` 这种带选项的写法就跨不过去——
        // 而 -u / -O / --flag 是极常见的调用形态。改成「同一行内 60 字符内出现脚本扩展名/URL」。
        // 2026-12-15 三放宽（CVE-2026-86793 误杀）：终端宽度有限，长命令会被**折行**——
        // 实测 `python3 /root/sg_run/attack_sglang_update_weights_pi` 在行尾断开，
        // `ckle_rce.py` 掉到下一行，单行 60 字符内永远等不到 `.py`。
        // 改成「跨行 160 字符内出现扩展名/URL」（[\s\S] 允许跨折行；该判据只用于已通过提示符与
        // 判定结论两道闸的 PoC 取证图，放宽不会放进无关文本）。
        { re: /(?:python3?|sdpython|bash|sh|node|perl|ruby|php|curl|wget|powershell)\b[\s\S]{0,160}?(?:\.py|\.sh|\.pl|\.rb|\.php|https?:\/\/)/i, why: '完整命令行（脚本路径或 curl 参数，允许终端折行）' },
      ],
    }],
    // 复现达成性判定（2026-12-03 用户定）：文件齐 ≠ 复现成功。
    // 命中 neg（未达成/无差分/无法实例化…）→ 判 not-reproduced，引擎标 env-ready 并跳过 dpi 泳道；
    // 只有 neg 缺席且 pos 命中（uid=0 / RESULT OK / 宿主写入 / 201 Created）才算 achieved。
    repro: {
      neg: [
        /RCE\s*未达成/i, /未达成/i, /未复现/, /不构成版本差性/, /无版本差性/,
        /ARBITRARY-CLASS-INSTANTIATION\s*=\s*no/i, /未打通/i, /无法实例化/,
      ],
      pos: [
        // 2026-12-04 用户定：任意 uid 回显都算可控利用（L1/L2 均认可），不只 uid=0
        /uid\s*=\s*\d+/i, /id\s*=\s*\d+\s*\(/i, /\b(?:www-data|nginx|apache|nobody|daemon|root)\b[^\n]{0,12}(?:shell|uid)/i,
        /RESULT\s*(?:OK|SUCCESS|PASS)/i, /uid\s*=\s*0\s*\(/, /host marker written/i,
        /写入成功/, /201\s*Created/i, /\[verify done\][^\n]{0,40}OK/i,
        // 2026-12-08 补（CVE-2026-145672 暴露的缺口）：上面全是 RCE/写入类证据，
        // 文件读取、凭据外带、SSRF 回连这类漏洞永远命中不了 → 只能判 unknown。
        // 这里补「外带/泄露已发生」的客观特征。
        /subject_token\s*=/i, /leaked\s*content/i, /\[\+\]\s*VULNERABLE/i,
        /外带成功/, /exfiltrat\w*\s+(?:to|succeeded)/i, /arbitrary\s+file\s+(?:read|disclosure)/i,
        /(?:collector|oast|dnslog|canary)[^\n]{0,24}(?:hits|received|pingback|回连)/i,
        // 2026-12-09 补 Windows 缺口（CVE-2026-142748 暴露）：上面全是 Linux 账户名
        // （www-data/nginx/apache/nobody/daemon/root），**Windows 漏洞的命令回显一个都命中不了**——
        // 实测在真实 Windows Server 2019 + IIS 10 上打出了 `iis apppool\defaultapppool`，
        // 却因为不在 pos 里被判 not-reproduced，整条 DPI 泳道被错误跳过。
        // Windows 上 whoami 的典型输出形态：iis apppool\xxx / nt authority\system / 计算机名\用户。
        /iis\s+apppool\\[a-z0-9_.$-]+/i,
        /nt\s+authority\\[a-z0-9_ .$-]+/i,
        /(?:iis\s+apppool|nt\s+authority|iis_iusrs|defaultapppool|default\s*app\s*pool)/i,
        /[A-Za-z][\w.-]{1,30}\\(?:system|administrator|networkservice|localservice|defaultapppool)\b/i,
      ],
    },
  },
  // 2026-12-03 用户定：前端只显示 根因分析.md
  dpi_rulegen: {
    docs: [/根因分析/],
    images: 0,
  },
  // 2026-12-03 方案 A：dpi_adversarial + dpi_create 合并为 dpi_rulecreate（目录 05-dpi_rulecreate）
  // 本步是**唯一**做本地语法校验（validator 静态 + DSC）和报文验证（attack 命中 / benign 不命中）的地方，
  // 所以校验证据必须落在本步，不能推给后面的 DSM 步
  dpi_rulecreate: {
    docs: [/误报漏报|对抗分析/, /规则说明|验证报告/],
    files: [/\.(rulexml|xml)$/],
    images: 0,
    groupText: null,
  },
  // 2026-12-03 用户定：本地校验已在 dpi_rulecreate 做完 → 本步只做 DSM 导入 + 发包验证
  dpi_ruleverify: {
    docs: [/DSM|验证报告/],
    images: 4,
    // DSM 取证四件套（缺一不可）：规则开启 / 发包合成 / 事件列表 / 事件数据
    namedImages: [/rule_open|规则.*开启|DSM.*规则/, /payload_composite|合成/, /payload_logs_list|事件列表/, /payload_log_data|事件(数据|详情)/],
  },
  scan_build: {
    docs: [/自测记录|提取逻辑/],
    images: 1,
    // 双平台截图（2026-12-03 用户定：文件名固定 linux_scan.png / windows_scan.png）
    namedImages: [/^linux_scan\.png$/i],
    // windows_scan.png 改为「可选」：产品无 Windows 原生形态（如仅 ELF 发布）时，
    // 在自测记录里写明 N/A 即算合格 —— 否则契约会逼着 worker 去给 Linux-only 产品造 Windows 证据。
    optionalNamedImages: [/^windows_scan\.png$/i],
    naOk: {
      requires: [/windows[^\n]{0,40}N\/A/i, /N\/A[^\n]{0,20}windows/i, /无\s*Windows/i,
                 /Windows[^\n]{0,20}(无原生形态|不具备原生|仅\s*ELF|不适用)/i],
    },
    forbid: [/^(截图|屏幕截图|image|screenshot)\s*\d*\.[a-z]+$/i],
    // OCR 断言：两张都校验（只有存在的那张才跑）
    ocr: [
      {
        label: 'linux_scan.png',
        match: /^linux_scan\.png$/i,
        must: [
          { re: /root@\S+[^\n#\$]{0,120}[#\$]|#\s*(?:sdpython|python3?)\b|\[\/?\w[^\]]*\]\s*#/, why: 'Linux 提示符 + 命令行' },
          { re: /app_path|['"]?version['"]?\s*:|CVE-\d{4}-\d+/i, why: '脚本结果行（app_path / version / CVE）' },
        ],
      },
      {
        label: 'windows_scan.png',
        match: /^windows_scan\.png$/i,
        must: [
          { re: /[A-Za-z]:[\\\/\(1l|][^\n>]{0,60}>|PS [A-Za-z]:|[A-Za-z]:[1l|\\\/]?windows[\\\/1l|]system32/i, why: 'Windows 提示符（C:\\Windows\\system32>）' },
          { re: /app_path|['"]?version['"]?\s*:|CVE-\d{4}-\d+/i, why: '脚本结果行（app_path / version / CVE）' },
        ],
      },
    ],
  },
  article: {
    // 文章本体（md）或飞书文档链接二选一；发群文字必须有且 ≤400 字符
    // 2026-12-03 用户定：文章内截图由用户自行补充，流水线不产出、也不校验图片
    docs: [/\.md$|发群文字/],
    groupText: { fileRe: /发群文字/, max: 400 },
    images: 0,
    allowPlaceholder: true,   // 允许「截图待补充」占位
    // 2026-12-08 用户定：正文按 articles/漏洞通告通用模板.md 硬校验（7 类固定问题见 checkArticleBody）
    articleBody: true,
  },
  // 2026-12-03 用户定：前端只显示 草稿链接 + result.png 一张图（last-publish.json 不再作硬性产物）
  subscribe: {
    docs: [/回执|\.md$/],
    images: 1,
    namedImages: [/^result\.png$/i],
    forbid: [/^publish-result.*\.(png|jpe?g)$/i, /^cover-.*\.(jpe?g|png)$/i],
  },
};

// ===== legacy（历史任务专用，新任务不再产出；保留只为让已跑完的旧任务重算校验时不炸）=====
export const LEGACY_CONTRACTS = {
  dpi_adversarial: { docs: [/误报漏报|对抗分析/], images: 0 },
  dpi_create: { docs: [/验证报告|规则说明/], files: [/\.(xml|rulexml)$/], images: 0 },
  rule_gen: { docs: [/误报漏报|对抗分析/, /验证报告|规则说明/], files: [/\.(rulexml|xml)$/], images: 0 },
  scan_deploy: { docs: [/部署记录|自测记录/], images: 2 },
  scan_extract: { docs: [/提取逻辑|自测记录/], images: 2 },
  scan_script: { docs: [/自测记录/], images: 2 },
  scan_envverify: { docs: [/验证记录|自测记录/], images: 2 },
};

/** step.key → 契约对象（新键优先，再回退 legacy；最后剥 dpi_/scan_ 前缀兜底） */
// 2026-12-07（CVE-2026-145693 复盘）：dpi_deploy 是「环境部署及复现」的共享步，
// 但只走扫描（routeChoices 不含 dpi）时，本步职责变成「把扫描验证环境备好」，
// 按 DPI 标准硬要 attack.pcap / 终端 OCR 会导致必然假失败——
// worker 已按规范写「L0 未达成 → 不产 pcap」却被判 failed。
// 只扫描时放宽为：复现/环境文档 + ≥1 张截图，不要求 pcap、不跑 OCR。
const SCAN_ONLY_OVERRIDES = {
  dpi_deploy: {
    docs: [/复现文档|环境部署|环境记录/],
    images: 1,
    pcap: [],
    namedImages: [],
    ocr: [],
    // 2026-12-09：只扫描不走 DPI，本步只备环境、不做攻击复现，自然没有 POC。
    // 不显式置 0 的话会继承 base 的 poc:1 → 只扫描任务必然假失败。
    poc: 0,
  },
};

export function contractOf(stepKey, ctx) {
  const k = String(stepKey || '');
  const base = CONTRACTS[k] || LEGACY_CONTRACTS[k] || CONTRACTS[k.replace(/^(dpi_|scan_)/, '')] || null;
  if (!base) return null;
  const rc = ctx && Array.isArray(ctx.routeChoices) ? ctx.routeChoices : null;
  // 仅当明确「只扫描」（有 routeChoices 且不含 dpi）时才放宽；route 未知（人工未决/老任务）保持严格。
  if (rc && rc.length && !rc.includes('dpi') && SCAN_ONLY_OVERRIDES[k]) {
    return { ...base, ...SCAN_ONLY_OVERRIDES[k], __scanOnly: true };
  }
  return base;
}

// ===== 展示层白名单（2026-12-03 用户定：前端每步只列这几类，其余进「过程/」不展示）=====
// 与 CONTRACTS 分工：契约管"必须有/不能有"，这里管"前端列哪几个"。
export const DISPLAY_KEEP = {
  // 只显示：复现文档 + 复现截图 + 终端 PoC 取证 + 两份 pcap + **POC 攻击脚本/载荷**
  // 2026-12-09 用户定：复现 POC 必须作为前端产物展示——它是「怎么打穿的」的直接证据，
  // 没有它，下游只能看结论看不到利用链。工具脚本（dumppcap/render_terminal）不算 POC。
  dpi_deploy: [
    /复现文档.*\.md$/i,
    /^attack\.pcap$/i,
    /^attack_root\.pcap$/i,
    /\.(png|jpe?g|webp)$/i,
    // POC：attack*/poc*/exploit*/payload*/repro*（与 contract 里 POC_RE 口径一致）
    /^(?:(?:attack|poc|exploit|payload)[\w.-]*|repro[\w.-]*)\.(py|sh|js|mjs|java|php|rb|pl|ps1|go|c|cs|xml|json|txt|yaml|yml|bin|dat)$/i,
  ],
  // 只显示：根因分析.md
  dpi_rulegen: [/根因分析.*\.md$/],
  // 只显示：对抗分析文档 + 验证报告/规则说明 + 规则文件
  dpi_rulecreate: [/(误报漏报|对抗分析).*\.md$/, /(规则说明|验证报告).*\.md$/, /\.(rulexml|xml)$/i],
  // 只显示：验证报告 + DSM 图
  dpi_ruleverify: [/(验证报告|DSM).*\.md$/i, /\.(png|jpe?g|webp)$/i, /ruleverify-report\.json$/i],
  scan_build: [/自测记录.*\.md$/, /版本提取逻辑.*\.md$/, /\.(png|jpe?g|webp)$/i, /^vuls.*\.py$/i],
  article: [/\.md$/i, /发群文字/, /\.(png|jpe?g|webp)$/i],
  // 只显示：草稿回执 + result.png
  subscribe: [/回执.*\.md$/, /^result\.png$/i],
};

/** 该步的展示白名单（null = 沿用通用黑名单规则） */
export function displayKeepOf(stepKey) {
  const k = String(stepKey || '');
  return DISPLAY_KEEP[k] || DISPLAY_KEEP[k.replace(/^(dpi_|scan_)/, '')] || null;
}

// 2026-12-09 用户定：复现 POC 必须作为 dpi_deploy 的前端产物展示。
// POC = 能直接重现攻击动作的脚本/载荷。识别三类命名：
//   ① attack*/poc*/exploit*/payload*（标准前缀，新任务强制）
//   ② repro*/repro_cve_*（历史任务常用「复现脚本」命名，如 repro_cve_2026_116779.py）
// 排除：抓包/截图/pcap 解析/打包工具（capture_*、shots_*、dumppcap、traffic_pack、build_*、deploy_*）
const POC_RE = /^(?:(?:attack|poc|exploit|payload)[\w.-]*|repro[\w.-]*)\.(?:py|sh|js|mjs|java|php|rb|pl|ps1|go|c|cs|xml|json|txt|yaml|yml|bin|dat)$/i;
export function isPocFile(p) { return POC_RE.test(String(p || '').split(/[\\/]/).pop() || ''); }

function listFiles(dir) {
  const out = [];
  const walk = (b, inProcess) => {
    for (const e of fs.readdirSync(b, { withFileTypes: true })) {
      const p = path.join(b, e.name);
      if (e.isDirectory()) {
        // 2026-12-09：过程目录整体不进展示层，但**里面的 POC 要捞出来**——
        // 历史任务（如 CVE-2026-141500）的 attack_xxe.py 就落在 过程/ 下，
        // 若整目录跳过，展示层永远看不到 POC，用户只能看结论看不到利用链。
        walk(p, inProcess || e.name === '过程');
      } else if (!inProcess || isPocFile(e.name)) {
        out.push(p);
      }
    }
  };
  if (fs.existsSync(dir)) walk(dir, false);
  return out;
}

// ===== 截图 OCR 取证（2026-12-03 用户定）=====
// 终端类截图光看文件名不够 —— 必须真的拍到「提示符 + 命令行 + 命令回显/判定字串」。
// 实现：调 scripts/shot_ocr.py（RapidOCR，装在环境变量 OCR_LIBS 指向的目录）把图读成文本，再逐条正则断言。
const OCR_PY = [
  'C:\\Users\\xiaowang\\AppData\\Local\\Programs\\Python\\Python313\\python.exe',
  'C:\\Users\\xiaowang\\.dsh\\dsh-runtimes\\dsh-primary-runtime\\dependencies\\python\\python.exe',
];
const OCR_SCRIPT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'shot_ocr.py');

function ocrEnginePath() {
  for (const p of OCR_PY) { try { if (fs.existsSync(p)) return p; } catch {} }
  return null;
}

/** 对一批图片跑 OCR → [{file, text}]（失败返回 null） */
export function ocrImages(files, timeoutMs = 300000) {
  const py = ocrEnginePath();
  if (!py || !files.length) { globalThis.__ocrErr = 'no python' + (fs.existsSync(OCR_SCRIPT) ? '' : ' / script missing: ' + OCR_SCRIPT); return null; }
  const r = spawnSync(py, [OCR_SCRIPT, '--images', ...files, '--json'], {
    encoding: 'utf8', timeout: timeoutMs, windowsHide: true,
    env: { ...process.env, TEMP: PROJ_TMP, TMP: PROJ_TMP, PYTHONIOENCODING: 'utf-8' },
  });
  if (r.error) { globalThis.__ocrErr = 'spawn: ' + r.error.message; return null; }
  const line = String(r.stdout || '').split('\n').filter(l => l.trim().startsWith('{')).pop();
  if (!line) { globalThis.__ocrErr = 'no json (rc=' + r.status + '): ' + String(r.stderr || '').slice(-200); return null; }
  try {
    const j = JSON.parse(line);
    return Array.isArray(j.results) ? j.results : null;
  } catch (e) { globalThis.__ocrErr = 'parse: ' + e.message; return null; }
}

/** 跑某步的 OCR 断言；返回 {errors, checked, skipped} */
function checkOcr(stepDir, targets) {
  const errors = [];
  if (!Array.isArray(targets) || !targets.length) return { errors, checked: 0, skipped: false };
  const files = listFiles(stepDir);
  const jobs = [];   // [{target, file}]
  for (const t of targets) {
    const f = files.find(p => t.match.test(path.basename(p)));
    if (f) jobs.push({ t, f });
  }
  if (!jobs.length) return { errors, checked: 0, skipped: false };   // 缺图由 namedImages 报，这里不重复
  const res = ocrImages([...new Set(jobs.map(j => j.f))]);
  if (!res) return { errors, checked: 0, skipped: true };            // OCR 引擎不可用 → 交给上层提示
  const byFile = new Map(res.map(r => [path.basename(r.file || ''), String(r.text || '')]));
  for (const { t, f } of jobs) {
    const txt = byFile.get(path.basename(f)) || '';
    if (!txt.trim()) { errors.push(`截图 OCR 读不出文字：${path.basename(f)}（${t.label}）—— 空白/纯图/渲染失败都不算取证`); continue; }
    for (const m of (t.must || [])) {
      if (!m.re.test(txt)) {
        const snippet = txt.replace(/\s+/g, ' ').slice(0, 120);
        errors.push(`截图内容不合格：${path.basename(f)}（${t.label}）未识别到「${m.why}」｜OCR 前 120 字：${snippet}`);
      }
    }
  }
  return { errors, checked: jobs.length, skipped: false };
}

/** 卡点原文 → 人话：把代码路径/协议细节归一到「为什么没打通」的一句话。
 *  只做措辞归一，不添加文档里没表达的结论；匹配不到就退回通用句。 */
const REPRO_PLAIN = [
  [/参数映射链|映射链没打通|没落到|未观测到.*写入|kwargs.{0,12}(未|没)|没有落到\s*logger/i,
    '请求里的攻击参数没能传到漏洞代码，服务端一直用自己的默认配置，攻击者控制不了关键输入'],
  [/挂起|HTTP\s*000|超时|无响应|connection\s*refused/i,
    '攻击请求发出去没有正常响应（挂起或超时），没拿到任何可采信的回包'],
  [/无版本差性|不构成版本差性|新旧.{0,4}一致|两版行为相同/,
    '新旧版本表现一致，拿不到「修复前能打、修复后不能打」的对比证据'],
  [/无法实例化|起不来|启动失败|环境.{0,6}(失败|不通|未就绪)/,
    '受影响版本没真正跑起来，环境只搭到一半，漏洞逻辑没被执行到'],
  [/无回显|没有回显|uid=|回显缺失/,
    '命令执行没有回显，拿不到执行成功的证据'],
  [/没有.{0,8}漏洞.{0,4}特征|无.{0,6}特征流量|不含漏洞特征|只是.{0,6}环境就绪/,
    '抓到的流量里没有漏洞生效的特征，拿它造规则必然误报'],
  [/前置条件|配置.{0,8}未开启|依赖.{0,8}缺失|需要.{0,8}放行/,
    '触发漏洞所需的前置条件（配置项、依赖或放行开关）没满足'],
  [/凭据|凭证|凭据.{0,6}不匹配|认证.{0,6}失败/,
    '没拿到可用凭证，进不到需要认证的那一步'],
];

function toPlainReason(raw) {
  const s = String(raw || '');
  for (const [re, say] of REPRO_PLAIN) {
    if (re.test(s)) return say;
  }
  return '';
}

/** 从复现文档里摘出「为什么不可复现」——优先「卡在哪一环 / 缺什么」这类自报卡点行，
 *  跳过「详见第 N 节」这类无信息占位，也跳过流量细节行（那些说明做了什么，不说明为什么不行）。
 *  2026-12-08 用户定：主句要讲人话，原文摘录另存 reproReasonRaw 供追溯。 */
function reproReasonOf(texts, hitStr) {
  const clean = (l) => String(l || '').replace(/^[>*\-#\s|]+/, '').replace(/\*\*/g, '').replace(/\s+/g, ' ').trim();
  const junk = /(详见第\s*\d+\s*节|见第\s*\d+\s*节|^判定（首屏|^流\s*\d+|^帧\s*\d+)/;
  const lines = texts.join('\n')
    .split('\n')
    .filter((raw) => !/^\s{0,3}#{1,6}\s/.test(raw) && !/^\s*\|/.test(raw))   // 跳过标题行与表格行
    .map((l) => clean(l))
    .filter((l) => l && !junk.test(l));
  const prio = [
    /(卡在哪一环|卡在|卡点|堵点)/,
    /(缺什么|缺少|前置条件|差\s*什么)/,
    /(未打通|不可复现|无法复现|未复现|无法实例化|无版本差性|不构成版本差性|未达成)/,
  ];
  let raw = '';
  for (const re of prio) {
    const hit = lines.find((l) => re.test(l) && l.length > 18);
    if (hit) {
      // 截到整句：优先在 。/； 处收尾，避免在代码路径中间被切断
      if (hit.length > 260) {
        const cut = hit.slice(0, 260);
        const lastPunct = Math.max(cut.lastIndexOf('。'), cut.lastIndexOf('；'));
        raw = (lastPunct > 60 ? cut.slice(0, lastPunct + 1) : cut + '…');
      } else {
        raw = hit;
      }
      break;
    }
  }
  if (!raw && hitStr) raw = `文档中出现「${hitStr}」，但没有拿到漏洞生效的实测证据`;
  return { plain: toPlainReason(raw), raw };
}

/** 复现达成性：扫文档 + 步骤 note/summary，判 achieved / not-reproduced / unknown
 *  2026-12-03 用户定：文件齐 ≠ 复现成功。出现"未达成/无差分/无法实例化"字样一律判未复现（保守）。
 *  2026-12-08 用户定：判未复现必须同时给出原因（reproReason），不能只留一个状态词。 */
function checkRepro(c, stepDir, step) {
  if (!c || !c.repro) return { repro: 'unknown', reason: '' };
  const texts = [];
  try {
    for (const f of listFiles(stepDir)) {
      if (!/\.md$/i.test(f)) continue;
      try { texts.push(fs.readFileSync(f, 'utf8')); } catch {}
    }
  } catch {}
  if (step) { texts.push(String(step.note || ''), String(step.summary || '')); }
  const all = texts.join('\n');
  if (!all.trim()) return { repro: 'unknown', reason: '' };
  // 2026-12-09（CVE-2026-141500 严重复盘）：**仿真环境判定必须先于硬证据**。
  // 事故：worker 自建 AemXxeServer.java 语义等价服务器冒充真实 AEM，靶场是假的，
  // 但「uid=0 回显」「RESULT OK」等硬证据是程序自己写死的输出——按旧逻辑照样判 achieved（L1）。
  // 仿真标记一旦出现，硬证据一律作废：环境是假的，证据链全都不作数。
  // 组合词降低误伤：单字「仿真」「自建」可能在正常语境出现（如「真实容器非仿真」），
  // 用「语义等价/等价实现/自建.*服务|端点|mock|stub|未部署真实」这类结构性表述才判。
  const SIM_RE = /语义等价|等价实现|语义仿真|仿真端点|仿真环境|自建[\s\S]{0,20}?(?:服务|服务器|靶场|环境|实现)|HTTP\s*stub|mock\s*server|未部署真实|不是真实(?:环境|部署|靶场)/i;
  // 2026-12-09 修误伤（CVE-2026-142748）：SIM_RE 命中了**否定句**——
  //   文档写「非容器、**非自建服务**」，意指"不是自建、是真实环境"，
  //   但裸正则把「自建服务」当肯定，判了 simulated，整条 DPI 泳道被错误跳过。
  // 做法：逐个命中位置向前看 10 字符，若紧邻否定词（非/不是/未/无/没有/并非…）则本次命中作废。
  //   注意「未部署真实」「不是真实环境」这类**本身是否定式表达假环境**的词在 SIM_RE 内部，
  //   不受此排除影响（它们的否定词在命中串里，不在命中位置之前）。
  const SIM_NEG_BEFORE = /(?:非|不是|未|无|没有|并非|不采用|不使用|绝不|勿)\s*$/;
  const simHit = (() => {
    const g = new RegExp(SIM_RE.source, 'gi');
    let m;
    while ((m = g.exec(all)) !== null) {
      const before = all.slice(Math.max(0, m.index - 10), m.index);
      if (SIM_NEG_BEFORE.test(before)) continue;   // 「非自建服务」= 真实环境，不算仿真
      return m;
    }
    return null;
  })();
  if (simHit) {
    const rr = reproReasonOf(texts, simHit[0]);
    return {
      repro: 'simulated',
      reason: '靶场为语义仿真/自建等价实现（' + simHit[0] + '），按 2026-11-30 全局约束「仿真端点不算真实环境」，'
        + '所有「硬证据」（uid 回显/写入成功等）均为程序自身输出，不作数。' + (rr.plain ? ' ' + rr.plain : ''),
      raw: rr.raw,
    };
  }
  // 2026-12-09（用户严令）：**禁止假回显命令**。
  //
  // ⚠️ 口径修正（用户 2026-12-09 当面纠正，前一版判据是错的）：
  //   POC 的职责就是**构造漏洞触发代码和 payload**；漏洞真触发后输出 uid=0(root) / root:x:0:0 /
  //   C:\Windows\System32 —— 这些是**真实回显，完全正常**，绝不能因此判造假。
  //   所以「脚本里出现这些字符串」这件事本身没有任何问题，用字符串判定真假是错的（会误杀全部真 POC）。
  //
  // 假回显的真正定义：**POC 根本没去打目标，自己构造假的字符串打印出来冒充回显**。
  // 可静态识别的硬特征只有一个：**整个脚本里没有任何网络请求代码** —— 不联网的脚本不可能触发漏洞，
  // 它打印的任何「证据」都只能是编造的。反过来，只要脚本真的有网络交互，就应信任它（构造 payload
  // 是 POC 的本职），不再因为打印了 uid/路径而怀疑。
  //
  // 局限（必须写清）：脚本「有网络请求但打印写死」这种精心造假，静态分析看不出来，
  // 只能靠 pcap 佐证 + 人工复核。这里只抓最粗暴的形态（不请求直接 print）。
  const fakeHit = (() => {
    const OUT_CALL = /(?:print|echo|printf|console\.log|Write-Output|puts|std::cout|System\.out\.print)/i;
    // 漏洞效果的具体内容：uid 回显 / passwd 内容 / Windows 系统路径
    // 路径容忍源码里的转义写法：C:\Windows\System32 和 C:\\Windows\\System32 都要能认
    const EVIDENCE = /uid\s*=\s*\d+\s*\(|root:x:0:0|[A-Za-z]:[\\\/]+Windows[\\\/]+System32/i;
    // 执行能力：只要脚本里有任意一种真实交互，就算真打目标。
    // 三类都要覆盖（2026-12-09 第二次误伤后补齐）：
    //  ① 网络请求 —— requests/urllib/curl/socket/fetch…
    //  ② 调用别的 POC 脚本 —— python3 attack_xxx.py、bash poc.sh、./run.sh
    //     （编排脚本本身不含网络代码，攻击动作在被调脚本里，这是正常结构）
    //  ③ 本地进程/容器交互 —— docker exec、ssh、nc/ncat、telnet
    //     （回显来自容器内文件：docker exec cat /tmp/gadget-echo.txt）
    const NET_CALL = /\brequests\b|urlopen|urllib|http\.client|httplib|\bsocket\b|paramiko|telnetlib|\bcurl\b|\bwget\b|fetch\s*\(|axios|Invoke-WebRequest|Invoke-RestMethod|\.send\(|\.request\(|\bsmtplib\b|\bftplib\b|docker\s+(?:exec|run|compose)|\bssh\b|\bnc\b|ncat|\btelnet\b|(?:python3?|bash|sh|node|php|perl|ruby)\s+\S+\.(?:py|sh|js|php|pl|rb)|\.\/\S+\.(?:sh|py)/i;
    const files = [];
    try { for (const f of listFiles(stepDir)) { if (/\.(py|sh|js|mjs|ps1|php|rb|pl|java|go)$/i.test(f) && isPocFile(f)) files.push(f); } } catch {}
    for (const f of files) {
      let src = '';
      try { src = fs.readFileSync(f, 'utf8'); } catch { continue; }
      // 有真实交互（网络 / 调其他脚本 / 容器进程）→ 是真 POC，直接放行。
      // 构造 payload、打印回显、编排执行都属于 POC 的正当职责，不因打印了 uid 而怀疑。
      if (NET_CALL.test(src)) continue;
      // 无网络请求却打印了漏洞效果的具体内容 → 证据只能是编造的
      for (const line of src.split('\n')) {
        const t = line.trim();
        if (!t || t.startsWith('#') || t.startsWith('//')) continue;
        if (!OUT_CALL.test(t) || !EVIDENCE.test(t)) continue;
        return { file: f, line: t.slice(0, 120) };
      }
    }
    return null;
  })();
  if (fakeHit) {
    return {
      repro: 'fake-evidence',
      reason: '疑似假回显命令：脚本 [' + String(fakeHit.file).split(/[\\/]/).pop() + '] 里没有任何网络请求代码'
        + '（无 requests/urllib/curl/socket 等），却打印了漏洞效果的具体内容 [' + fakeHit.line + ']。'
        + '不联网的脚本不可能触发漏洞，这类「回显」只能是编造的。',
      raw: fakeHit.line,
    };
  }
  // 2026-12-04：硬证据优先，但必须排除「否定语境引用」——
  // 失败时 worker 几乎必写「响应中未出现 uid=33(www-data)，判定未达成」，裸正则会把这句话当证据。
  // 做法：逐个 pos 正则找命中位置，取该位置前后一小窗口，窗口内出现否定词则本次命中作废。
  const NEG_CTX = /(未|没有|无|不见|缺少|并未|未能|instead of|not\s+found|absent|missing)/i;
  const _posHit = () => {
    for (const re of (c.repro.pos || [])) {
      const g = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
      let m;
      while ((m = g.exec(all)) !== null) {
        const s = Math.max(0, m.index - 40);
        const win = all.slice(s, m.index + m[0].length + 40);
        if (!NEG_CTX.test(win)) return true;   // 命中且周围没有否定词 → 真证据
        if (m[0].length === 0) break;          // 防空匹配死循环
      }
    }
    return false;
  };
  const hitPos = _posHit();
  const negRe = (c.repro.neg || []).find(re => re.test(all));
  const hitNeg = Boolean(negRe);
  // 2026-12-04 用户定：硬证据优先（命中 uid 回显 / 写入成功 / RESULT OK 即判 achieved，
  // 即使文档里同时描述「某分支未达成」）。只有「无硬证据 + 有否定表述」才判 not-reproduced。
  if (hitPos) return { repro: 'achieved', reason: '' };
  if (hitNeg) {
    const m = all.match(negRe);
    const rr = reproReasonOf(texts, m ? m[0] : '');
    return { repro: 'not-reproduced', reason: rr.plain || rr.raw, raw: rr.raw };
  }
  return { repro: 'unknown', reason: '' };
}

/** 从步骤目录里挑出「文章本体」：以 # DS- 开头或含「## 一、漏洞概要」的那个 md */
function pickArticleDoc(files) {
  const cands = [];
  for (const f of files) {
    if (!/\.md$/i.test(f)) continue;
    let txt = '';
    try { txt = fs.readFileSync(f, 'utf8'); } catch { continue; }
    if (/^#\s*DS-/m.test(txt) || /##\s*一、漏洞概要/.test(txt)) cands.push({ path: f, text: txt });
  }
  // 多个命中时取最长（正文最全的那份）
  cands.sort((a, b) => b.text.length - a.text.length);
  return cands[0] || null;
}

/** 数中文字符（不含标点与英文，用于模板字数上限） */
function cnLen(s) {
  return (String(s || '').match(/[\u4e00-\u9fa5]/g) || []).length;
}

// 2026-12-08 用户定：文章对外发布，必须逐项符合 emergency-vulnerability-article 的
// articles/漏洞通告通用模板.md。此前靠人眼复查，出现过 7 类固定错误，这里全部变成硬校验。
const ARTICLE_EVIDENCE = '（依据 articles/漏洞通告通用模板.md）';

// 不得出现在对外文章里的内部术语（复盘、引擎口径、开发过程）
const ARTICLE_INTERNAL = [
  /方向性误判/, /\bL[01]\b/, /proxy-only/i, /拦截列表/, /泳道/, /判据/,
  /本团队/, /上期/, /作废/, /_request_blocked/i, /get_gcs_logging_config/i,
  /_handle_logging/i, /update_environment_variables/i, /内部编号.*口径/,
  /\\bTODO\\b/, /待补充说明/, /debug/i,
];

// 友商名称（skill 明确禁止）
const ARTICLE_COMPETITOR = [/360/, /奇安信/, /微步/, /斗象/, /长亭/, /绿盟/, /深信服/, /知道创宇/, /安恒/];

// 六个固定章节（顺序不可变）
const ARTICLE_SECTIONS = [
  { no: '一', name: '漏洞概要' },
  { no: '二', name: '受影响版本' },
  { no: '三', name: '修复方案' },
  { no: '四', name: '漏洞复现' },
  { no: '五', name: '信舱（DS）支持情况' },
  { no: '六', name: '规则问题反馈' },
];

/**
 * 文章正文校验：7 类问题
 *  1 标题句式  2 章节层级/顺序  3 内部术语  4 复现段字数
 *  5 第五节固定文案  6 5.1/5.2 模板化  7 三处截图占位
 * @param {string} md 文章 markdown 全文
 * @returns {string[]} errors
 */
export function checkArticleBody(md) {
  const errors = [];
  const txt = String(md || '');
  if (!txt.trim()) return ['文章正文为空'];

  const lines = txt.split('\n');

  // ① 标题句式（模板唯一格式；scan 不支持时按 skill 用「DS-虚拟补丁已支持 …」）
  const h1 = lines.find((l) => /^#\s+/.test(l)) || '';
  const titleOk = /^#\s+DS-(漏洞扫描，虚拟补丁已支持|虚拟补丁已支持)\s+.+（[A-Z]+-\d{4}-\d{3,}）发现与检测\s*$/.test(h1.trim());
  if (!titleOk) {
    errors.push(`标题不符合模板${ARTICLE_EVIDENCE}：应为「# DS-漏洞扫描，虚拟补丁已支持 【组件名称】 【漏洞名称】（【编号】）发现与检测」（扫描不支持时用「DS-虚拟补丁已支持 …」），实际「${h1.trim().slice(0, 80) || '无 h1'}」`);
  }

  // ② 章节层级与顺序：六章必须是 h2 且按序出现；修复方案子项必须 h4；5.x 必须 h3
  const h2s = lines.filter((l) => /^##\s+/.test(l)).map((l) => l.replace(/^##\s+/, '').trim());
  for (let i = 0; i < ARTICLE_SECTIONS.length; i++) {
    const want = `${ARTICLE_SECTIONS[i].no}、${ARTICLE_SECTIONS[i].name}`;
    if (!h2s.some((x) => x.startsWith(want))) errors.push(`缺章节或层级错：需二级标题「## ${want}」${ARTICLE_EVIDENCE}`);
    else if (i > 0) {
      const cur = h2s.findIndex((x) => x.startsWith(want));
      const prev = h2s.findIndex((x) => x.startsWith(`${ARTICLE_SECTIONS[i - 1].no}、`));
      if (prev >= 0 && cur < prev) errors.push(`章节顺序错：「${want}」应在「${ARTICLE_SECTIONS[i - 1].no}、」之后`);
    }
  }
  // 除文档标题外不得用 h1 当章节
  const badH1 = lines.filter((l) => /^#\s+/.test(l)).length;
  if (badH1 > 1) errors.push(`章节层级错：正文出现 ${badH1} 个一级标题，章节必须用「## 一、…」`);
  // 修复方案子项必须 #### （1./2./3.）
  if (/^###?\s+[123]\.\s*(立即处置|临时缓解|检测与监控)/m.test(txt)) {
    errors.push(`修复方案子标题层级错：1/2/3 必须用四级标题「#### 1. 立即处置（优先级高）」${ARTICLE_EVIDENCE}`);
  }
  for (const n of ['1. 立即处置（优先级高）', '2. 临时缓解（若无法升级）', '3. 检测与监控']) {
    if (!new RegExp(`^####\\s+${n.replace(/[()（）]/g, '.')}`, 'm').test(txt)) {
      errors.push(`缺修复方案子项：需「#### ${n}」`);
    }
  }
  // 5.1 / 5.2 必须 h3
  for (const n of ['5.1 虚拟补丁', '5.2 漏洞扫描']) {
    if (!new RegExp(`^###\\s+${n.replace('.', '\\.')}`, 'm').test(txt)) errors.push(`缺子章节或层级错：需三级标题「### ${n}」`);
  }

  // ③ 内部术语 / 友商名称
  for (const re of ARTICLE_INTERNAL) {
    const m = txt.match(re);
    if (m) errors.push(`含内部术语「${m[0]}」：对外文章不得出现复盘/引擎口径/开发过程内容`);
  }
  for (const re of ARTICLE_COMPETITOR) {
    const m = txt.match(re);
    if (m) errors.push(`含友商名称「${m[0]}」：skill 明确禁止`);
  }

  // ④ 根因 ≤50 中文字、第四节利用原理 ≤150 中文字
  const rootM = txt.match(/漏洞根因[：:]\s*([^\n]+)/);
  if (!rootM) errors.push('缺「漏洞根因：」一句（≤50 中文字）');
  else if (cnLen(rootM[1]) > 50) errors.push(`根因超长：${cnLen(rootM[1])} 中文字，限 50`);

  const sec4 = txt.split(/^##\s+四、/m)[1] || '';
  const sec4Body = sec4.split(/^##\s+五、/m)[0] || '';
  // 第四节正文：排除模板固定句与截图占位，其余段落合计计数（防止拆成多段绕过上限）
  const sec4Text = sec4Body.split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !/^#/.test(l) && !/^目前，规则团队已成功复现/.test(l) && !/^!\[/.test(l) && !/^【[^】]*截图/.test(l))
    .join('');
  if (!sec4Text) errors.push('第四节缺漏洞利用原理描述');
  else if (cnLen(sec4Text) > 150) errors.push(`第四节利用原理超长：${cnLen(sec4Text)} 中文字，限 150`);

  // ⑤ 第五节固定文案（不得改写）
  const fixed5 = '规则研发团队已完成漏洞对应的虚拟补丁和漏洞扫描规则的开发与适配。将在以下版本中支持对该漏洞的检测阻断能力。';
  if (!txt.includes(fixed5)) errors.push(`第五节缺固定文案${ARTICLE_EVIDENCE}：「${fixed5}」`);

  // ⑥ 5.1 / 5.2 必须模板句，不得塞大段说明
  const s51 = (txt.split(/^###\s+5\.1/m)[1] || '').split(/^###\s+5\.2/m)[0] || '';
  const s52 = (txt.split(/^###\s+5\.2/m)[1] || '').split(/^##\s+六、/m)[0] || '';
  if (s51 && !/新增\s*DPI\s*规则/.test(s51)) errors.push('5.1 缺模板句「新增 DPI 规则 【规则ID】 - 【规则名称】，将在 【YYYY.MM.DD】 版本中提供检测与阻断能力。」');
  if (s51 && cnLen(s51) > 140) errors.push(`5.1 内容超长：${cnLen(s51)} 中文字（限 140），模板只允许一句规则说明 + 截图`);
  if (s52.trim() && !/新增漏洞扫描规则/.test(s52)) {
    errors.push('5.2 缺模板句「新增漏洞扫描规则，将在 【YYYY.MM.DD】 版本中提供检测能力。」');
  }
  if (s52 && cnLen(s52) > 140) errors.push(`5.2 内容超长：${cnLen(s52)} 中文字（限 140），模板只允许一句 + 截图`);
  // 规则 ID 与日期必须在 5.1 出现（ID 允许 `4000889 - 名称` 形式）
  if (s51 && !/`\d{6,}[^`]*`/.test(s51)) errors.push('5.1 未写规则 ID（应为 `数字` 或 `数字 - 名称` 形式）');
  if (s51 && !/`?\d{4}\.\d{2}\.\d{2}`?/.test(s51)) errors.push('5.1 未写支持日期（YYYY.MM.DD）');

  // ⑦ 三处截图占位
  const hasImg = (re) => re.test(txt);
  if (!hasImg(/!\[[^\]]*\]\([^)]+\)|【[^】]*截图[^】]*】/)) errors.push('缺复现截图占位（![...](...) 或【…截图…】）');
  if (s51 && !/!\[[^\]]*\]\([^)]+\)|【[^】]*截图[^】]*】/.test(s51)) errors.push('5.1 缺虚拟补丁规则截图占位');
  if (s52 && !/!\[[^\]]*\]\[[^\]]*\]|!\[[^\]]*\]\([^)]+\)|【[^】]*截图[^】]*】/.test(s52)) errors.push('5.2 缺漏洞扫描规则截图占位');

  // 附：三处日期一致性（若有多个支持日期必须相同）
  const dates = [...new Set((txt.match(/\d{4}\.\d{2}\.\d{2}/g) || []))];
  if (dates.length > 1) errors.push(`支持日期不一致：出现 ${dates.join(' / ')}，必须与研判结论同一日期`);

  return errors;
}

/**
 * 校验某一步的产物是否符合契约
 * @param {string} stepKey
 * @param {string} stepDir
 * @param {object} [step] 步骤对象（用来读 note/summary 判复现达成性）
 * @returns {{ok:boolean, errors:string[], stats:object, repro:string, reproReason:string}}
 */
export function checkContract(stepKey, stepDir, step, ctx) {
  const c = contractOf(stepKey, ctx);
  const errors = [];
  const { repro, reason: reproReason, raw: reproReasonRaw } = checkRepro(c, stepDir, step);
  if (!c) return { ok: true, errors, stats: { contract: 'none' }, repro: 'unknown', reproReason: '', reproReasonRaw: '' };
  const files = listFiles(stepDir);
  const names = files.map((f) => path.basename(f));
  const images = names.filter((n) => /\.(png|jpe?g|webp)$/i.test(n));

  for (const re of (c.docs || [])) {
    if (!names.some((n) => re.test(n))) errors.push(`缺文档：需匹配 ${re}（现有文档 ${names.filter(n=>/\.md$/i.test(n)).join('/') || '无'}）`);
  }
  if (typeof c.images === 'number' && images.length < c.images) {
    errors.push(`图片不足：需 ≥${c.images} 张，实际 ${images.length} 张（${images.join('/') || '无'}）`);
  }
  for (const re of (c.namedImages || [])) {
    if (!images.some((n) => re.test(n))) errors.push(`缺指定截图：需匹配 ${re}（现有 ${images.join('/') || '无'}）`);
  }
  // 2026-12-03：可选截图（如 windows_scan.png）—— 存在就必须过 OCR；不存在时看文档有没有写 N/A
  if (c.optionalNamedImages) {
    const mdText = (() => {
      const buf = [];
      for (const f of files) { if (/\.md$/i.test(f)) { try { buf.push(fs.readFileSync(f, 'utf8')); } catch {} } }
      return buf.join('\n');
    })();
    for (const re of c.optionalNamedImages) {
      if (images.some((n) => re.test(n))) continue;                       // 有图 → OCR 会校验它
      const naOk = (c.naOk && c.naOk.requires || []).some((r) => r.test(mdText));
      if (!naOk) errors.push(`缺可选截图：${re} —— 若产品无该平台原生形态，请在本步 md（自测记录/提取逻辑）里写明「Windows N/A / 无原生形态」`);
    }
  }
  for (const re of (c.files || [])) {
    if (!names.some((n) => re.test(n))) errors.push(`缺文件：需匹配 ${re}`);
  }
  for (const re of (c.pcap || [])) {
    if (!names.some((n) => re.test(n))) errors.push(`缺流量包：需匹配 ${re}`);
  }
  // 2026-12-09 用户定：复现 POC 必须上展示层（缺了它前端只有结论没有利用链）。
  // POC 从过程目录也会被捞出来（isPocFile），所以历史任务把 attack_xxe.py 放在 过程/ 也能过。
  if (typeof c.poc === 'number') {
    const pocs = names.filter((n) => isPocFile(n));
    if (pocs.length < c.poc) {
      errors.push(`缺复现 POC：需 ≥${c.poc} 个攻击脚本/载荷（命名以 attack/poc/exploit/payload 开头，`
        + `如 attack_xxe.py、poc_rce.sh、payload.xml）——POC 是「怎么打穿的」直接证据，必须作为产物展示`);
    }
  }
  // 2026-12-09 用户定：四层真伪自检 + 环境真伪（制品来源）必须落在复现文档里。
  // 只在 dpi_deploy 主路径校验；simulated/fake-evidence 已由 checkRepro 拦截，这里不重复拦。
  if (c.reproSelfCheck || c.artifactProof) {
    let mdAll = '';
    for (const f of files) {
      if (!/\.md$/i.test(f)) continue;
      try { mdAll += fs.readFileSync(f, 'utf8'); } catch {}
    }
    if (mdAll.trim() && repro !== 'simulated' && repro !== 'fake-evidence') {
      if (c.reproSelfCheck && !c.reproSelfCheck.test(mdAll)) {
        errors.push('缺「复现真伪自检」章节：复现文档必须逐层回答 环境/触发/效果/差分 四层真伪，'
          + '写明制品来源、版本、服务端证据行、回显来源、差分现象（答不上来的层如实写未达成）');
      }
      if (c.artifactProof && !c.artifactProof.re.test(mdAll)) {
        errors.push(`缺${c.artifactProof.label}：文档里没有可查的制品来源痕迹`
          + '（官方镜像名:tag@digest / 安装包 sha256 / 官方安装包 / 授权实例）——'
          + '证明不了打的是真产品，就无法排除自建仿真');
      }
    }
  }
  // 禁止项（2026-12-03）：出现即 failed（如 fixed.pcap、截图1.png）
  for (const re of (c.forbid || [])) {
    const bad = names.filter((n) => re.test(n));
    if (bad.length) errors.push(`不许出现：匹配 ${re} 的文件（实际有 ${bad.join('/')}）`);
  }
  if (c.groupText) {
    const f = files.find((p) => c.groupText.fileRe.test(path.basename(p)));
    if (!f) errors.push('缺发群文字文件');
    else {
      const txt = fs.readFileSync(f, 'utf8').replace(/\s+$/, '');
      // 2026-12-07 修：口径改为「去空白后的字数」。此前按原始字符数（含换行/空格）算，
      // CVE-2026-75650 的正文 387 字被算成 421 → 误判超长。用户定的 400 字指可见字数。
      const visLen = txt.replace(/\s+/g, '').length;
      if (visLen > c.groupText.max) errors.push(`发群文字超长：${visLen} 字（去空白）> ${c.groupText.max}`);
      if (!/CVE-\d{4}-\d+/.test(txt)) errors.push('发群文字缺漏洞编号');
      if (!/DS/.test(txt)) errors.push('发群文字缺 DS 支持说明');
    }
  }
  // 2026-12-08 用户定：文章正文按通用模板硬校验（标题句式/章节层级/内部术语/字数/固定文案/截图占位）
  if (c.articleBody) {
    const art = pickArticleDoc(files);
    if (!art) {
      errors.push('缺文章本体 md：应以「# DS-漏洞扫描，虚拟补丁已支持 …发现与检测」开头');
    } else {
      errors.push(...checkArticleBody(art.text));
    }
  }
  // 截图内容断言（OCR）：把图读成文本再校验提示符/回显/判定字串
  let ocrStat = { checked: 0, skipped: false };
  if (c.ocr) {
    const r = checkOcr(stepDir, c.ocr);
    errors.push(...r.errors);
    ocrStat = { checked: r.checked, skipped: r.skipped };
    if (r.skipped) errors.push('截图 OCR 未执行：OCR 引擎不可用（scripts/shot_ocr.py + OCR_LIBS 指向的 RapidOCR 依赖目录），无法证明截图内容 → 按不合格处理');
  }
  return { ok: errors.length === 0, errors, stats: { files: files.length, images: images.length, ocr: ocrStat }, repro, reproReason, reproReasonRaw };
}

/** 给 worker 的硬性产出清单（写进 prompt，让模型一开始就知道要交什么） */
export function contractPrompt(stepKey) {
  const c = contractOf(stepKey);
  if (!c) return '';
  const lines = ['', '## 本步产物硬性清单（不满足会被判 failed，必须逐项交付）'];
  if (c.docs) lines.push(`- 文档（文件名须匹配）：${c.docs.map(String).join(' 或 ')}`);
  if (typeof c.images === 'number' && c.images > 0) lines.push(`- 图片：至少 ${c.images} 张真实截图`);
  if (c.namedImages) lines.push(`- 指定截图 ${c.namedImages.length} 类（每类至少一张，文件名含对应关键词）：${c.namedImages.map(String).join(' | ')}`);
  if (c.optionalNamedImages) lines.push(`- 可选截图（有则校验 OCR，没有需在 md 里写明「Windows N/A / 无原生形态」）：${c.optionalNamedImages.map(String).join(' | ')}`);
  if (c.pcap) lines.push(`- 流量包：${c.pcap.map(String).join(' + ')}`);
  if (c.files) lines.push(`- 数据文件：${c.files.map(String).join(', ')}`);
  if (c.forbid) lines.push(`- **禁止出现**（出现即 failed）：${c.forbid.map(String).join(' 、 ')}`);
  if (c.repro) lines.push(`- **复现达成性会被判定**：出现「未达成 / 无版本差性 / 无法实例化」等字样 → 本步标「环境就绪（未复现）」，`
    + `下游 DPI 规则/DSM 泳道自动跳过（不要递一个不含漏洞特征的 pcap 给规则步）。要拿 achieved 必须给出差分或命令回显证据。`);
  if (c.ocr) lines.push(`- **截图内容硬校验（OCR，不中即 failed）**：` + c.ocr.map(t =>
    `${t.label} 必须能识别到 ${t.must.map(m => m.why).join(' + ')}`).join('；'));
  if (c.groupText) lines.push(`- 发群文字：单独文件，≤${c.groupText.max} 字符，须含漏洞编号与 DS 支持说明`);
  if (c.articleBody) lines.push(
    '- **正文必须严格套用 articles/漏洞通告通用模板.md**（不满足即 failed）：'
    + '①标题「DS-漏洞扫描，虚拟补丁已支持 【组件】【漏洞名】（【编号】）发现与检测」；'
    + '②章节用「## 一、…六、」，修复方案子项用「#### 1./2./3.」，5.1/5.2 用「### 」；'
    + '③不得出现 L0/L1/判据/泳道/本团队/上期等内部术语与友商名称；'
    + '④「漏洞根因：」≤50 中文字，第四节利用原理 ≤150 中文字；'
    + '⑤第五节固定文案不可改写；⑥5.1/5.2 各≤140 中文字且含规则 ID + 支持日期；'
    + '⑦复现/虚拟补丁/漏洞扫描三处截图占位齐全。');
  return lines.join('\n');
}
