// worker：执行单个任务步骤的 agent 循环（ReAct + tool calling）v3
// 独立于 DSH，直接调 DeepSeek API；事件实时回调给调度器（SSE 推送源）
// v3 变化：① skill 动态解析（支持通配/模糊）② 上游产物带正文摘要 ③ 结果写独立 result.json，不再整篇覆盖 status.json
import fs from 'node:fs';
import path from 'node:path';
import { executeTool, TOOL_DEFS } from './tools.mjs';
import { mcpPool } from './mcp.mjs';
import { contractPrompt } from './contract.mjs';
import { canResume, restoreMessages, resumeNote } from './resume.mjs';
import { search as kbSearch, touch as kbTouch } from './kb.mjs';
import { ROOT, P, SKILLS, AGENT_SKILLS, HOME, which } from './paths.mjs';
import { execFileSync } from 'node:child_process';

// 2026-12-11：项目内路径全部由 engine/paths.mjs 推导，不再写死盘符
const AI_ROOT = ROOT;

// 提示词里统一用 <ROOT> 占位符表示项目根（相对路径思想），真正发给模型前替换成当前实际绝对路径。
// 这样源码与 agents.json 里都不再写死盘符，项目整体搬到任何目录都成立；旧盘符文本也会被兜底映射。
const ROOT_TOKEN = '<ROOT>';
const OCR_LIBS = process.env.OCR_LIBS || path.join(ROOT, '_tools', 'ocr-libs');
const ROOT_SLASH = ROOT.replace(/\\/g, '/');
export function injectRoot(text) {
  return String(text == null ? '' : text)
    .split(ROOT_TOKEN).join(ROOT_SLASH)
    .split('<OCR_LIBS>').join(OCR_LIBS.replace(/\\/g, '/'))
    // 兜底：SKILL.md / KNOWLEDGE.md / agents.json 里没改完的旧盘符路径，自动映射到当前项目根
    .replace(/E:\\AI-应急响应/g, ROOT_SLASH)
    .replace(/E:\\AI(?=[\\\s"'`/，。、）)])/g, ROOT_SLASH);
}

// ---- 本地情报库优先（2026-12-11 用户定：研判先查本地库，再走大模型/联网）----
// 读 D:\test\DPI 的 nvd_poc_sync 离线库（NVD/KEV/exploitdb/metasploit/nuclei/GitHub PoC），
// 命中就把事实与本地 POC 路径直接塞进 user prompt，省掉联网与重复工具调用。
const PYTHON_BIN = process.env.LAUNCHER_PYTHON || which(['python', 'python3']) || 'python';
const INTEL_SCRIPT = P('launcher', 'scripts', 'intel_query.py');
const _intelDigestCache = new Map();
function formatIntelDigest(j) {
  const n = j.nvd || {};
  const cv = n.cvss || {};
  const lines = ['', '## 本地情报库命中（离线 SQLite，0 网络；来源写「本地情报库」）'];
  if (n.description) lines.push('- 描述：' + String(n.description).replace(/\s+/g, ' ').slice(0, 420));
  const meta = [];
  if (cv.baseScore != null) meta.push(`CVSS ${cv.baseScore}${cv.baseSeverity ? ' ' + cv.baseSeverity : ''}${cv.vector ? '（' + cv.vector + '）' : ''}`);
  if (n.published) meta.push('发布 ' + String(n.published).slice(0, 10));
  if (n.vulnStatus) meta.push('状态 ' + n.vulnStatus);
  if (meta.length) lines.push('- ' + meta.join(' ｜ '));
  if (n.cwes && n.cwes.length) lines.push('- CWE：' + n.cwes.join(', '));
  if (j.kev && j.kev.in_kev) lines.push(`- **CISA KEV 已收录**：${j.kev.vendor} ${j.kev.product}，${j.kev.date_added}，勒索利用=${j.kev.ransomware || '-'}`);
  const arts = (j.artifacts || []);
  if (arts.length) {
    lines.push(`- POC 制品 ${arts.length} 条（${[...new Set(arts.map(a => a.source))].join('/')}），本地文件可用 ${arts.filter(a => a.exists).length} 条：`);
    for (const a of arts.slice(0, 5)) {
      lines.push(`  - ${a.source}｜${String(a.title || '').slice(0, 70)}｜${a.exists ? a.local_path : (a.url || '')}${a.quarantined ? '｜隔离' : ''}`);
    }
  } else {
    lines.push('- POC 制品：本地库无（下方联网/复现补证）');
  }
  const refs = (n.references || []).filter(r => r.poc_like).slice(0, 3);
  if (refs.length) lines.push('- POC 相关参考：' + refs.map(r => r.url).join(' ; '));
  lines.push('**用法**：以上字段直接作为事实源（报告注明来源）；已给本地 POC 文件路径的用 read_file 读原文，不要重复联网抓同一份 POC；本地缺的字段再联网（TIP/MCP/NVD）。需要更细的制品/正文时调 local_intel_query。', '');
  return lines.join('\n');
}
function localIntelDigest(task, step) {
  const key = String(step && step.key || '');
  if (!/^(judge1|judge|kf_judge)$/.test(key)) return '';
  const raw = (task.params && (task.params.id || task.params.cve || task.params.cve_id)) || '';
  const cve = String(raw).trim().toUpperCase();
  if (!/^(CVE|AVE|CNVD|CNNVD)-\d{4}-\d+/.test(cve)) return '';
  if (_intelDigestCache.has(cve)) return _intelDigestCache.get(cve);
  let out = '';
  try {
    const r = execFileSync(PYTHON_BIN, [INTEL_SCRIPT, '--cve', cve, '--limit', '5', '--content-bytes', '600'],
      { encoding: 'utf8', timeout: 25000, windowsHide: true, maxBuffer: 8 * 1024 * 1024 });
    const j = JSON.parse(String(r || '').trim());
    out = (j && j.ok) ? formatIntelDigest(j) : `\n## 本地情报库（离线）\n- 未命中：${(j && j.err) || '查无此编号'}；按原流程联网取证。\n`;
  } catch (e) {
    out = `\n## 本地情报库（离线）\n- 不可用（${String((e && e.message) || e).slice(0, 120)}）；按原流程联网取证。\n`;
  }
  _intelDigestCache.set(cve, out);
  return out;
}

// ---- Agent 角色定义（2026-12-02 对齐 ARTEX：roles 外置 + 提示词覆盖 + 模型绑定 + MCP 授权）----
// 结构：launcher/agents.json { roles: { "<skill>": { model, prompt, mcp: [] } } }
// prompt 非空 → 替换该角色所有步骤的内置 STEP_GUIDES 正文（ARTEX 的 agent_prompts 行为）；
// model 非空 → 该角色步骤优先用这个 LLM profile（llmpool 显式指定成员）。
const AGENTS_FILE = P('launcher', 'agents.json');
let __agentsCache = { mtime: 0, data: { roles: {} } };
export function roleConfig(skill) {
  try {
    const st = fs.statSync(AGENTS_FILE);
    if (st.mtimeMs !== __agentsCache.mtime) {
      __agentsCache = { mtime: st.mtimeMs, data: JSON.parse(fs.readFileSync(AGENTS_FILE, 'utf8')) };
    }
  } catch { /* 文件缺失时用缓存/空 */ }
  const role = (__agentsCache.data.roles || {})[skill || ''] || {};
  return role;
}


// ---- skill 解析 ----
// 1) <项目根>\skills\<name>\SKILL.md  2) <用户目录>\.agents\skills\<name>\SKILL.md  3) <项目根>\<name>\SKILL.md
// 4) name 含 * → 通配匹配目录名    5) 旧的显式路径表兜底
const SKILL_ROOTS = [
  SKILLS,
  AGENT_SKILLS,
  ROOT,
].filter(Boolean);
const SKILL_ALIASES = {
  'cloud-security-vuln-judge-skill': P('skills', 'cloud-security-vuln-judge-skill', 'SKILL.md'),
  'cloudeyes-detection': P('skills', 'cloudeyes-detection', 'SKILL.md'),
  'ds-dpi-rule-create': P('skills', 'ds-dpi-rule-create', 'SKILL.md'),
  'vulscan-script': P('vulscan-script', 'SKILL.md'),
  'vul-verify': P('vul-verify', 'SKILL.md'),
  'aistip': P('skills', 'aistip', 'SKILL.md'),
  'emergency-vulnerability-article': P('skills', 'emergency-vulnerability-article', 'SKILL.md'),
  '漏洞研判同步表格': P('skills', '漏洞研判同步表格', 'SKILL.md'),
  'daily-vuln-brief': P('skills', 'daily-vuln-brief', 'SKILL.md'),
  'dpi-dsm-cve-deploy': P('dpi-dsm-cve-deploy', 'SKILL.md'),
  'lark-sheets': P('skills', 'lark-sheets', 'SKILL.md'),
  'lark-doc': P('skills', 'lark-doc', 'SKILL.md'),
  'lark-drive': P('skills', 'lark-drive', 'SKILL.md'),
  'lark-base': P('skills', 'lark-base', 'SKILL.md'),
  'lark-im': P('skills', 'lark-im', 'SKILL.md'),
  'lark-cli': P('skills', 'lark-shared', 'SKILL.md'),
};
const SKILL_MAX = 30000;   // 注入上下文的 skill 上限（v3 从 12k 提到 30k）

function listSkillDirs() {
  const out = [];
  for (const root of SKILL_ROOTS) {
    try {
      for (const d of fs.readdirSync(root, { withFileTypes: true })) {
        if (d.isDirectory() && fs.existsSync(path.join(root, d.name, 'SKILL.md'))) out.push({ name: d.name, md: path.join(root, d.name, 'SKILL.md') });
      }
    } catch {}
  }
  return out;
}

export function resolveSkill(name, log) {
  if (!name) return null;
  const want = String(name).trim();
  const dirs = listSkillDirs();

  const hitByFile = (md, via) => {
    try {
      let c = fs.readFileSync(md, 'utf8');
      const truncated = c.length > SKILL_MAX;
      if (truncated) c = c.slice(0, SKILL_MAX) + '\n...[skill 截断，完整内容见 ' + md + ']';
      return { name: want, path: md, content: c, via, truncated };
    } catch (e) {
      log && log({ type: 'warn', text: `skill 读取失败 ${want}: ${e.message}` });
      return null;
    }
  };

  // ① 通配（如 ds-*-release）
  if (want.includes('*')) {
    const re = new RegExp('^' + want.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$', 'i');
    const m = dirs.find(d => re.test(d.name));
    if (m) return hitByFile(m.md, 'glob');
  }
  // ② 精确目录名
  const exact = dirs.find(d => d.name.toLowerCase() === want.toLowerCase());
  if (exact) return hitByFile(exact.md, 'dir');

  // ③ 旧路径表
  if (SKILL_ALIASES[want] && fs.existsSync(SKILL_ALIASES[want])) return hitByFile(SKILL_ALIASES[want], 'alias');

  // ④ 宽松：去掉后缀 -skill / _skill 再比
  const bare = want.replace(/[-_]skill$/i, '').toLowerCase();
  const loose = dirs.find(d => {
    const n = d.name.toLowerCase().replace(/[-_]skill$/i, '');
    return n === bare || n.includes(bare) || bare.includes(n);
  });
  if (loose && bare.length >= 3) return hitByFile(loose.md, 'fuzzy');

  log && log({ type: 'warn', text: `skill 未找到「${want}」，本步按通用逻辑+STEP_GUIDES 执行。可用 skill: ${dirs.map(d => d.name).join(', ').slice(0, 400)}` });
  return null;
}

const STEP_GUIDES = {
  dpi_ruleverify: `## 本步专属规范（DSM 平台发包验证 · 2026-12-03 用户定：本步只做 DSM）
**重要边界（用户 2026-12-03 定）：本地静态语法校验（rule_validator + DSC）与 pcap 报文验证（attack 命中 / benign 不命中）
已经在「规则生成（经过误报漏报分析后）」步做完并通过，那一步是唯一做本地校验的地方。
所以本步不再重复做本地校验，只做：导入 DSM → 发包回放 → 四张取证截图。**
**一条命令（禁止手搓 dsm_rule_import / dpi_cve_poc_test 参数）：**
  python <ROOT>/launcher/scripts/dpi_ruleverify_all.py --cve <编号> --rulexml <上游规则路径> --attack <上游 attack.pcap> --out <本步 artifacts 目录> [--identifier 4000xxx] [--name-zh "<中文名>"] [--name-en "<英文名>"] --dsm-only
- \`--dsm-only\` 会跳过静态校验与离线回放两段（那两段属于上游步骤），直接按「平台已有该 CVE 规则 → 换规则；没有 → 生成条目并走导入向导」执行，然后回放 + 截图。
- 若上游没给 rulexml / attack.pcap：**不要自己重写规则或重造包**，直接 status=failed 并写清缺哪个上游交付件。
- 退出码：0 全通过；3 导入失败；4 发包校验失败 —— note 里必须写清卡在哪一段。
- 产物（展示层，只这三类）：验证报告.md（含导入结论 + 回放命中结论）+ DSM 四张图（规则开启 / 发包合成 / 事件列表 / 事件数据）+ ruleverify-report.json。
- **禁止**在本步再产 rule.xml / rulexml（规则归上游），也禁止把中间件留在展示层（归「过程」）。
- 跑完写 result.json（artifacts 指向报告与四张截图）。`,
  dpi_create: `## 本步专属规范（规则文件生成 · 产物统一在 dpi_create）
- 依据 dpi_rulegen 的候选特征 + dpi_adversarial 的对抗结论写 RuleXML 裸片段（无注释）。
- 产出（本步 artifacts 目录内，文件名固定）：
  - {编号}.rulexml（规则正文，供导入/脚本直接引用）
  - {编号}_规则说明.md（状态机逐条语义、判据取值理由、边界与已知漏报面）
  - 测试 pcap：attack（必带）/ benign（必带）/ nearmiss（可选），用 build_attack_pcap 一类脚本可复现生成
- 自检门槛（做完必须自己跑一遍，全过才写 result.json）：
  1) rule_validator.py check-rulexml → 0 错 0 警
  2) offline_pcap_validate.py 对 attack 命中、对 benign 不命中
  3) 判据不得只锚弱特征（如单个字符/单字段名），必须有强不变量（如序列化流头、状态机组合）
- **禁止**：把规则说明写进 rulexml 注释；把 pcap 生成脚本放展示层（归「过程」）。`,
  dpi_adversarial: `## 本步专属规范（误报漏报对抗分析 · 产物统一在 dpi_adversarial）
- 先读 <ROOT>/skills/误报漏报分析/SKILL.md（五维框架）+ KNOWLEDGE.md（案例库，命中同类直接引用）
- 产出：误报漏报对抗分析.md（本步 artifacts 目录），含 误报场景/漏报场景/绕过方式（按成本排序）/改进建议（按优先级）
- **必须含「误报率（FP）/漏报率（FN）量化与工程合理性」一节**（缺该节 = failed）：
  表格列 FP（优化后判据，类型=实测/推算，给公式）、FP（宽松时）、FP（合法语料实测）、FN（对已知族）、FN（旧判据对比）、FN（残余边界）；
  结论段必须答：按单机百万请求/日折算误报几条、是否可接受、漏报残余是否有兜底、判据变更前后变化、能否直接进生产。
- 结论用 kb_write 回写知识中枢（type=pattern/pitfall，title 带漏洞编号）；**禁止只读资料不产出**；KNOWLEDGE.md 已冻结为只读索引，不再 append。`,
  dpi_rulecreate: `## 本步专属规范（规则生成（误报漏报分析后）及校验（静态语法校验+pcap命中验证） · 2026-12-03 合并步）
**本步内部固定四段，顺序不可换、不可跳段。每段结束必须先 write_file 落盘并自检，再进下一段。**
**本步是整条流水线里唯一做「本地语法校验 + pcap 报文验证」的地方**（用户 2026-12-03 定）：
后面的「规则验证（DSM 发包验证）」不再重复静态校验与回放，所以本步的三项自检必须真跑、真过，不许留到下一步。**

### 段 1｜对抗分析（产出 误报漏报对抗分析.md）
- **不要重读 attack.pcap 全文**：上游根因分析步已完整读过并写进 根因分析.md，其中 §POC / §形态变体矩阵 / §判据候选 三节就是你要的输入。需要具体报文行时用 grep 在上游文档里取，或 read_file 局部读；只有确实缺字节级证据时才读 pcap 的局部段（禁止整份重读）。
- 基于上游的「判据候选」构造变体矩阵（URL 编码/双重编码/大小写/分块/路径变形/载体切换），逐条实测或推算命中。
- **必须含「误报率（FP）/漏报率（FN）量化与工程合理性」一节**（缺该节 = failed）：表格列 FP（优化后判据，类型=实测/推算，给公式）、FP（宽松时）、FP（合法语料实测）、FN（对已知族）、FN（旧判据对比）、FN（残余边界）；结论段必须答：按单机百万请求/日折算误报几条、是否可接受、漏报残余是否有兜底、判据变更前后变化、能否直接进生产。
- 落盘 → 自检（量化节齐全、结论明确）→ 进段 2。

### 段 2｜判据定稿（产出 验证报告.md 的「判据定稿」节）
- 从变体矩阵里选最优判据：写清采用什么不变量、为什么淘汰其它候选（决策留痕，含 R0/R1/R2 各档的 FP/FN 对比）。
- 判据不得只锚弱特征（单字符/单字段名），必须有强不变量（序列化流头、状态机组合、结构键共现）。
- 落盘 → 进段 3。

### 段 3｜规则文件生成（产出 {编号}.rulexml / {编号}_规则说明.md）
- **用模板，别从零编字段**：先 read_file <ROOT>/dpi-dsm-cve-deploy/reference/templates/规则XML模板.md，
  复制骨架后只替换 {{...}} 占位符；结构、字段顺序、固定值（ConnectionTypeID=533、Mode=1、Severity 等）一律不动。
- RuleXMLCLOB 走 base64，由脚本生成（rules_create.py / dsm_update_rule.py），**不要手写 base64**。
- Issued 必须取当前毫秒时间戳，**禁止沿用存量 XML 的旧值**（曾有规则继承 5 月时间戳的坑）。
- 按定稿判据写 RuleXML 裸片段（无注释）；规则说明单独成文件，**禁止写进 rulexml 注释**。
- 测试 pcap：attack（必带）/ benign（必带）/ nearmiss（可选），用脚本可复现生成；生成脚本归「过程」。

### 段 4｜本地校验（产出 验证报告.md 的「本地校验」节 + 校验日志）— **本步必过，不许推到下一步**
校验工具固定在 <ROOT>/rule_create/dpi-rule-validator-1.5.14-windows-x64/tools，三条都要跑（命令照抄，不要改参数顺序）：
1) 静态语法：python rule_validator.py check-rulexml <规则.xml> → **0 错 0 警**
2) 报文验证：python offline_pcap_validate.py <规则.xml> <attack.pcap> 应命中；对 <benign.pcap> 应不命中。
   （chunked 响应会让校验器整体输出「无法判定」，此时按节点级轨迹「到达 drop/log」判命中）
3) DSC 编译：python dsc_compile_rule.py <规则.xml> → **退出码 0**
- 三条结果**逐条写进 验证报告.md 的「本地校验」节**（命令 / 退出码 / 关键输出行），日志落到本步目录后归「过程」（展示层只留报告 md）。
- 任一条不过 → 回段 3 改规则再跑；修不动就 status=failed，note 写清哪条不过、错在第几行。

### 合并步额外铁律
- 四段产物都落在**本步** artifacts 目录（不再有 dpi_adversarial / dpi_create 两个目录）。
- 前端展示只留三类：**误报漏报/对抗分析 文档、验证报告/规则说明 文档、*.rulexml|*.xml**；其余（造包脚本、日志、语料 json）归「过程」，不上展示层。
- 任一段自检不过 → 修完再进下一段；修不动就 status=failed 并写清卡在第几段、什么错。
- 判据与产物一致：rulexml 里实际用的判据，必须与段 2 定稿、段 1 量化表里的判据逐项对得上。`,
  dpi_rulegen: `## 本步专属规范（漏洞根因分析 · 产物统一在 dpi_rulegen · 前端只显示 根因分析.md）
- 先读知识库：<ROOT>/漏洞复现知识库/VULN_TYPES.md（判类型）、KNOWLEDGE.md（避坑）、RCE_LEVELS.md（定交付级别）
- 产出（本步 artifacts 根目录只放 根因分析.md；攻击/良性请求样本、脚本、证据原文一律归「过程」子目录）：
  根因分析.md，含：
  ① 根因三层链（组件缺陷 → 数据/状态演化 → 危险操作）② 攻击面与前置条件（认证/配置/交互）
  ③ 检测面取舍：哪些环节网络可见、哪些不可见（不可见的要明确写出来）
  ④ DPI 候选特征（字节级，能直接喂给规则编写）⑤ 与服务端时序/竞态的关系
- 上游输入：dpi_deploy 的复现文档、攻击 pcap、证据原文；**禁止**重新复现。
- 案例文档写 CASES\\{编号}.md（扫描器自动入索引）；一句话教训用 kb_write 回写知识中枢（type=case/pitfall）。`,
  dpi_deploy: `## 本步专属规范（环境部署及复现 · 本步直接产出实测 pcap；2026-12-02 起同时服务两条泳道）
- **共享口径**：本步同时把 Linux（10.22.16.81）与 Windows（10.22.16.83，仅产品有原生形态时）环境准备好，并登记「双平台环境记录」；扫描泳道后续步骤直接复用，不再单独部署。产出里写清：哪台机、容器/安装路径、版本、端口，供扫描步直接引用。
- **靶机不可用快速失败（2026-12-17 省 token）**：开工先探活 1 次（TCP/SSH/docker health），不可用换备机再试 1 次（如本地 VM 192.168.70.133，见知识库）；全部不可用就写 status=failed、error_kind=env 收工，**禁止对同一目标连续多轮 SSH/重试**（12-16 实测 81 不可用时空转烧掉 79 轮 / 1 小时）。
- **环境证据形式（2026-12-02）**：环境就绪用 term_transcript.py 记录**真实终端会话**（提示符 + 命令 + 输出，形如 root@vuln-scan-env:~# sdpython /root/xxx/vuls.py 或 C:\\Users\\Administrator>python C:\\vuln-scan\\scripts\\xxx.py），不必为环境单独截图；但 **PoC 取证仍必须真实终端截图**（终端PoC取证 / 服务端日志取证），这条不降要求。
**本步同时完成「复现」与「实测流量包」，流程里不再有独立的 traffic 步。**
0. **⚠️ 开工前先做「资料穷尽」，别急着猜方向（2026-12-09 用户定，CVE-2026-142748 复盘）**：
   本步最容易翻车的地方不是环境，是**方向猜错**。142748 那次 worker 跳过这一步，
   自己猜了个「vbc.exe 命令行注入」，跑了 20 分钟打满屏 500；而长亭通告 12:47 就发了正确方向
   （「全角标点突破动态编译生成源码的指令边界」），根本不用猜。
   **按顺序查完再动手**：
   ① 原始研究方博客 —— NVD reference 里 xxx.io/research/... 那条，第一手
      （可能明说「暂不公开细节」，那就往下走，别死磕）
   ② **国内安全厂商通告** —— 长亭/360/奇安信/深信服/微步，披露后几小时就发，往往比原始研究方更早给技术线索。
      搜「{CVE} 复现」「{CVE} 分析」「{产品} {CVE}」，必查微信公众号与厂商响应中心。
      **142748 的关键线索（全角标点 + 源码指令边界）就只在这里，漏了就白跑。**
   ③ 厂商缓解措施文档（Azure WAF 自定义规则等）—— 里面的正则常暴露攻击字符集
   ④ 补丁 diff（见「漏洞复现知识库\\研究级复现.md」路线 1/2）
   ⑤ GitHub 相关仓库 —— 注意甄别，未必是原始 PoC
   **查完在复现文档里写一节「资料调研」：查到什么、采信哪条、为什么。**
   无公开 PoC 时不等于无公开信息，三件事要分清：公开 PoC（能跑的 exploit）/ 公开技术细节（怎么触发）/ 什么都没有。
1. 起环境 → 抓包 → 打 PoC → 修复版对照，四件事一条龙（先读知识库定套路，重栈优先 docker 镜像）。
   **共享靶机拉镜像纪律（2026-12-15 定，CVE-2026-42138 复盘：同机 6 个并发 docker pull 把带宽占满，
   postgres/redis 两个小镜像卡 fs layer 超时 4 次、整步失败）**：
   - 拉镜像前先 ssh 靶机执行 pgrep -af 'docker pull'：
     已有 ≥2 个拉取在跑 → 先把本步要用的 compose/.env/脚本备好，每 3 分钟查一次，空下来再拉；
   - 基础镜像（postgres/redis/nginx 等小镜像）**先单独拉完**再 compose up，别让 compose 并发拉；
   - docker pull 必须包 timeout（小镜像 600s、大镜像 1800s），超时先查是不是被别人占带宽，别直接判死；
   - 复现文档「环境记录」里写明拉取时的并发实况（几个在拉、各自什么镜像），失败时这就是根因证据。
2. 抓包硬要求（2026-12-03 用户定：两份 pcap，不再抓修复包）：
   - 起 PoC 前在靶机开抓完整链路：tcpdump -i any -s0 -w /root/<CVE>.attack.pcap "tcp port <PORT>" 后台运行（覆盖从探测到利用成功的整条攻击链）
   - 再单独抓「漏洞核心触发起」的短包：同一端口重启抓包为 /root/<CVE>.attack_root.pcap，只跑触发那一发请求（首行请求 + 核心响应），停抓
   - **修复版不用抓包**（fixed.pcap 一律不要产出；修复后「不写入/不执行」用截图证明即可）
   - scp 两份 pcap 到本步 artifacts 目录，命名为 **attack.pcap** 与 **attack_root.pcap**，并在 result.json 的 artifacts 里登记（type=pcap）
3. 产物（展示层只留这**五类**，其余归「过程」子目录）：
   - **复现文档.md**（首位，含环境记录、复现步骤、证据表）
   - **复现截图**（环境 + 页面/服务端状态，文件名要有意义，如 01-vuln-admin-page.png、02-fixed-no-write.png；**禁止截图1.png / 截图2.png 这种命名**）
   - **终端 PoC 取证截图**（term-poc-*.png，强制见第 5 条）
   - **attack.pcap + attack_root.pcap**
   - **POC 攻击脚本/载荷**（2026-12-09 用户定：POC 必须作为前端产物展示，它是「怎么打穿的」直接证据）。
     命名以 attack/poc/exploit/payload 开头，如 attack_xxe.py、poc_rce.sh、payload.xml，
     与 attack.pcap 配套；**必须登记进 result.json artifacts**（type=file，展示名「POC攻击脚本」/「POC载荷」）。
   - **例外**：纯工具脚本（capture_*.sh 抓包、shots_*.py 截图、traffic_pack 等）、复测指令、txt 证据原文仍归「过程」，不上展示层。
     区分标准：**能直接重现攻击动作的 = POC（上展示层）；只为取证/整理的辅助工具 = 过程文件**。
4. 真实截图三条纪律不变：浏览器实访、终端实机抓屏、服务端日志原文；文本渲染不算。
   **⚠️ 交卷前必须做「四层真伪自检」（2026-12-09 用户定，硬要求）**：复现文档里必须有一个
   「## 复现真伪自检」章节，逐层回答下列问题，答案要具体（写出制品名/版本/日志行/响应片段），
   不许写「已确认」「正常」这种空话。**任一层答不上来 → 不得标 achieved，按未达成自报。**
   章节格式（照这个写）：
     ## 复现真伪自检
     ### 1. 环境真伪（打的是不是真产品）
     - 制品：<官方镜像名:tag@digest / 安装包文件名+sha256 / 授权实例>
     - 版本：<版本号>，从 <制品本身读出的位置：--version 输出 / version.json / 包元数据> 读出
     - 是否自建仿真：<否 / 是——若是，本步只能记 L0 语义仿真，禁止标 L1>
     ### 2. 触发真伪（请求是否真到漏洞代码）
     - 服务端证据：<服务端日志里能看到该请求的原文行，粘贴一行>
     - 根因对齐：<命中的函数/接口与补丁 diff 的修改点，写出来>
     - 前置条件：<公告要求的鉴权/配置/依赖，逐条确认满足>
     ### 3. 效果真伪（回显是否来自真实执行）
     - 回显来源：<来自哪个响应包/服务端副作用，不是脚本自己 print 的>
     - 可重复：<重跑 N 次结果一致>
     - 目标侧痕迹：<文件路径/进程/日志行/DNS 回连，可独立验证>
     ### 4. 差分真伪（差异是否由该根因造成）
     - 单变量：<两版只有什么不同>
     - 方向：<漏洞版成功现象> vs <修复版拒绝现象>
     - 业务未误伤：<修复版正常业务请求仍 200 的证据>
   **四层的意义（记牢，别抄成形式）**：环境是假的 → 后面越像真的越危险；触发没到代码 → 只是"发了包"；
   效果是编的 → 证据链作废；差分管用但归因错 → 写出的规则必然误报。
   顺序不能颠倒：**先证明「打的是真东西」，再证明「真打进去了」，最后才谈「拿到了什么效果」**。
   详细口径见 漏洞复现知识库\\复现成功判据.md（四层递进验证链）。
   **复现级别只能用知识库口径（漏洞复现知识库\RCE_LEVELS.md），且级别必须配证据，禁止自造：**
   - **L0 记账差分**（<10min，首选）：漏洞版可达 / **修复版不可达**的对照差分（越界被接受 vs GOAWAY、写入 vs 拒绝）。证据 = 两版对照截图或日志。
   - **L1 可控利用级**（<30min）：命令执行 / 敏感操作实际效果（id、whoami、以服务权限执行）。**注入类/反序列化/协议类/逻辑未授权类，L1 即完整 RCE。**
   - **L2 完整 RCE 链**：**仅限内存破坏类**（堆喷→泄漏→ROP→shell）。资源不达标就别硬凑，按 L0 + 引用公开复现记录写。
   - **禁止**「L2 — RCE 未达成」这类自相矛盾的写法；**禁止**把 WS 101 握手成功 / HTTP 200 / 容器起得来 说成复现达成。
   - **没打通就必须自报**：note 与 复现文档.md 第 6 节都要写清「复现级别：L0 未达成（环境就绪）」+ 卡在哪一环 + 缺什么（gadget 骨架 / 差分 / 版本差性）。
     引擎会扫这些字样：一旦出现「未达成 / 无版本差性 / 无法实例化」，本步标「环境就绪（未复现）」，并**自动跳过下游 DPI 规则与 DSM 泳道**
     ——所以别为了"看起来跑通"而模糊表述，那会把不含漏洞特征的 pcap 递给规则步，必然产出误报规则。
5. 终端 PoC 取证标准（2026-12-02 定基准 + 2026-12-03 用户加强约束）：
   - **在靶机侧真跑**：python <ROOT>/launcher/scripts/linux_term_shot.py --host <靶机> --cmd "<复现命令>" --out <本步目录>/shots/term-poc.png --title "<CVE> POC" --wait 20（Xvfb + xterm 130x42、Monospace 11、黑底绿字，截的是真实终端窗口）。
   - **画面必须包含四样，缺一项这张图就不合格**：
     ① **终端提示符 + 当前路径**（形如 root@vuln-scan-env:~# 或 root@<靶机>:/root/<任务目录>#）——证明是真机真终端；
     ② **完整的攻击命令行**（脚本路径 + 目标 URL/端口/参数都在画面里，不许截半行）；
     ③ 逐条 [+] 步骤输出（请求 → 状态码 → 关键响应字段 → 判定结论），结尾 [verify done]；
     ④ **RCE 类漏洞必须有命令回显**（如 id 输出 uid=0(root)、whoami、写入文件的 cat 内容），只打「命中」不算。
   - **引擎会 OCR 校验这张图（不中即 failed）**：必须能识别到 ①root@ 提示符 + 当前路径 ②完整命令行（脚本路径/curl 参数）③判定结论（RESULT OK / [verify done] / HTTP 200 / uid=0 / 写入成功）。所以图要真终端、字迹清晰、别缩放。
   - **OCR 校验**：截图后必须能识别出判定字串（HTTP 200、VULNERABLE、administrator、uid=0 等）；空白/纯文本渲染/浏览器页面都不算。
    - **命令行防折行（2026-12-15，86793 误杀复盘）**：取证前先 cd 到脚本目录、用**短相对路径**执行
      （cd /root/sg_run && python3 attack_x.py --url …），别用超长绝对路径——xterm 只有 130 列，
      长命令折行后脚本扩展名掉到下一行，OCR 可能认不出完整命令行导致整步被判不合格。
   - **服务端日志**：另拍一张 shots/term-<组件>-log.png（靶机服务端日志原文的真实终端），不是复制粘贴文本。
   - **命名与登记**：shots/term-poc-<版本>.png、shots/term-<组件>-log.png；展示名固定「终端PoC取证」「服务端日志取证」，都登记进 result.json（type=png）。
   - **复现文档证据表**：写成「终端实机抓屏 | term-poc-xxx.png（在靶机 xterm 真跑脚本，含 root@ 提示符 + 命令行 + uid=0 回显，OCR 通过）、term-xxx-log.png（服务端日志原文）」，逐图说明证明了哪一行输出。
6. 完成前跑一次 traffic_pack.py（--src 本步目录 --out 本步目录）补 pcap 摘要/DPI 特征/SHA256，供规则编写直接引用（摘要归「过程」）。
6. 远端脚本交付：禁止用 PowerShell Get-Content 管道直接 ssh（易截断/编码错/无输出）；统一先 scp 脚本到靶机 /root/<name>.sh，再 ssh 执行 bash /root/<name>.sh。起容器前先 docker images 查本地镜像，优先复用 node:20-slim/daocloud 镜像；禁止无超时 docker pull，先 timeout 60 docker pull 或直接用本地镜像；发现残留 docker pull/旧 p14 进程先 pkill。
7. **断点续跑（2026-12-15 借鉴 DeltaGuard checkpoint 机制，42138 复盘：失败后重试=重做调研，烧 token）**：
   - 开工第一件事：读 artifacts/03-dpi_deploy/checkpoint.json，存在就按里面 completed 数组**跳过已完成子阶段**（镜像已拉就别再拉、环境已起就直接验证）；
   - 每完成一个子阶段就更新该文件：{"completed":["research","images","env_up","poc","pcap","diff"],"facts":{"images":["..."],"urls":["..."],"ports":{...}},"updated_at":"..."}；
   - facts 里记可复用事实（已落地的镜像名、起好的容器名、端口、入口 URL），重试时直接用，不重新调研；
   - 重试只清 steps/ 下的执行记录，**artifacts/ 目录保留**——checkpoint 放这里就是为了跨重试存活。
8. **license 绕过例外（2026-12-15 借鉴 DeltaGuard §9.2）**：漏洞若只存在于 Enterprise/premium license 代码路径，
   允许**只针对 license/entitlement** 的绕过（伪造 license key、patch premium 开关、本地 license 替身服务），
   但：①被测组件本身必须是官方制品、漏洞代码/路由/认证逻辑一行不改；②复现文档「环境真伪」一节必须写明
   「企业授权态模拟」+ 具体绕过操作 + 无许可的默认 OSS 部署不受影响；③这不是「自建仿真」——环境仍是真产品。
   需要 admin/role/tenant 等非 license 前置时，只能走官方正常配置流程，不许改权限标志。`,
  // ===== DPI 发版文件生成（2026-11-25）=====
  rel_precheck: "## 本步专属规范（生成前预检 · 编号/名称/作者 + 9 字段，人工确认闸门）\n**说明（用户 2026-11-25）：每条漏洞的泳道只产出「规则内容」（RuleXML 正文），不产出标准格式条目；\n标准条目（Identifier/Name/Description/Priority/CVECacheClob/ZhName/ZhDescription/RuleRequirements/Author）\n统一在本步生成并一次确认，不再单设「确认编号/名称/作者」步。**\n\n### 字段来源优先级（用户定 2026-11-25）\n**表格有数据 → 用表格；表格没有 → NVD；NVD 没有 → TIP**\n- Description = 英文漏洞描述；Name = 英文漏洞名；Priority = 1-4（**4=严重/极危**，由 CVSS 映射：≥9→4，7-8.9→3，4-6.9→2，<4→1）\n- MSCache = **POC 链接**（表格 POC 链接 → 本地已复现线索 → NVD/TIP 参考）\n- ZhName = 中文漏洞名；ZhDescription = 中文描述\n- Author = 表格「AI」列=是 → `ai开发，wr评审`；否 → `wr开发，wr评审`\n\n### 两条命令\n```\npython <ROOT>/launcher/scripts/dpi_nvd_meta.py --manifest <manifest> --out <步骤目录>/02-nvd\npython <ROOT>/launcher/scripts/dpi_precheck_fields.py --manifest <manifest> --selection <selection.json> ^\n    --rules <规则目录> --out <步骤目录> --nvd <02-nvd>/nvd-meta.json [--zh zh-fields.json] --static\n```\n`dpi_nvd_meta.py` 内部已含 TIP 回退；无法自动取得的字段（如 NVD/TIP 都无记录）写入 zh-fields.json 补齐后再跑。\n\n### 校验项\n- Identifier：6-9 位数字、台账无冲突、**批内唯一**（输出 identifier-map.json，rel_build 必须复用）\n- Name 非空/无中文/≤200；Description 非空；Priority ∈ {1,2,3,4}\n- RuleXMLCLOB：base64 可解码、含 rule 行、静态校验通过\n- MSCache：POC 链接（http/https）；空则提示人工补\n- CVECacheClob 含本 CVE；ZhName 含 CVE 编号；ZhDescription 非空；RuleRequirements 非空\n\n产出 字段预检.md + 字段预检.json + identifier-map.json；note 写「N 条通过 / M 条有问题」；\ngate=true 等人工确认。**禁止**在本步生成任何 XML/pcap 文件。\n\n### 本批注意点（2026-11-26 定稿，预检必须逐项核对）\n1. dpi_vul 批号必须台账递增（rule_create/state/dpi_vul_batch.json，下期 ≥202600251），禁止硬编码\n2. Name=英文名且无 wr_；仅 ZhName 带 wr_ 前缀（平台列表/事件展示用 ZhName）\n3. RuleRequirements：仅 CVE-2026-76850 = 2026-AI漏洞专项常规增补，其余 = 2026-应急漏洞增补\n4. Remark 固定为空字符串 \"\"，不拼内容\n5. dpi_vul 注释头 rule_name = 中文名、不带 wr_\n6. 两段文字（每期 build 必产出，格式固定）：\n   提交说明：add N rules by wr: <CVE>、<CVE>、…（纯编号，无标签无名称；by wr 必须带）\n   规则说明：<KEV|AI组件|满分>-<CVE>、…（标签+编号，无名称、无 add 前缀）\n   标签判定：KEV 收录→KEV；AI/ML 组件→AI组件；其余 CVSS≥9.0→满分\n\n### 上期沿用（2026-11-25 复盘铁律摘要）\n7. Priority 固定 2；Severity 按 CVSS（≥9→4 / 7-8.9→3 / 4-6.9→2 / <4→1）\n8. 描述/名称/POC 链接来源 表格→NVD→TIP；禁兜底文案\n9. 导入 XML 必带引用块 + ConnectionTypeID=533 + PayloadFilter2 id 唯一；文本必 XML 转义\n10. 平台操作：先读当页→按内容定位→写→回读验证；删除前取消主机分配；测试只回放不改名\n11. 回放必须显式 --pcap；离线判定双口径（模型命中 ∨ 节点到达 drop/log）\n12. 素材三级真实度；有真实复现包不造包；造包必过 pcap_selfcheck（≥1 条判据）\n13. LLM 只编排不落码：生成/校验/打包/导入/写回全部脚本化",
  rel_fetch: "## 本步专属规范（读增补表 + 素材探测，只读不改表）\n1. 唯一动作：跑脚本\n  python <ROOT>/launcher/scripts/dpi_fetch_batch.py --url \"<飞书表格链接>\" --out <本步产物目录>\n2. 产出 batch-manifest.json：每行 cve / rule_text（规则内容）/ ai_col（AI 列，只读）/ poc / hasPcap / pcapPath / note\n3. 素材判定以实测为准：pcap 必须能解析且含 HTTP 明文请求行；只有文件名像不算\n4. 禁止：改表、写任何单元格、按文件名猜是否复现过\n5. 写完 result.json（artifacts 指向 batch-manifest.json）；note 写清「N 个漏洞，其中 M 个已有真实流量」。",
  rel_select: "## 本步专属规范（人工勾选，不派 AI）\n本步在前端展示候选表，由用户勾选「根因分析 / 误报漏报分析」（两者独立）。\nworker 无需产出文件；若被派单，直接写 result.json 说明「等待人工勾选」，不要自行决定勾选结果。",
  rel_verify_local: "## 本步专属规范（本地校验 · 生成之前必须过）\n对每条泳道跑：\n  python <ROOT>/launcher/scripts/dpi_ruleverify_all.py --cve <CVE> --rulexml <r> --attack <a> --out <产物> --local-only\n只做静态 + 离线回放（不导入、不改平台）。全过 → rel_build；任一失败 → failed，note 列 CVE 与阶段。",
  rel_dsm_verify: "## 本步专属规范（DSM 发包测试 · 生成之后做）\n**固定顺序（用户定）**：取消主机分配 → 删除本期规则 → 导入交付件（每周发版规则文件/<CVE>.xml）→ 回放 → 事件列表截图。\n一条命令（只回放不改名）：\n  python <ROOT>/launcher/scripts/dsm_verify_run.py --cve <CVE> --pcap <每周发版规则文件/<CVE>.attack.pcap> --out <产物>\n产物：payload_logs_list_<CVE>.png + payload_composite_<CVE>.png + rule_open.png。\n**禁止**：再改名（平台名称是资产）、用 pack_release 路径的旧 XML（会字段漂移）。\n6/6 通过 → rel_writeback；否则 failed。",
  rel_build: "## 本步专属规范（生成发版文件 · 交付件）\n前置：rel_verify_local 全通过。\n一条命令：\n  python <ROOT>/launcher/scripts/pack_weekly.py --task <任务目录> --batch <批号>\n产出到 <ROOT>/rule_create/每周发版规则文件：\n- 每漏洞 3 件：<CVE>.xml（平台导入，含引用块）+ dpi_vul_<批次>_<组件>.xml（规则源，注释头+正文）+ <CVE>.attack.pcap\n- 合并包 Intrusion_Prevention_Rules.xml + 合并总表.md + 提交说明.md\n字段口径：Priority 固定 2、Severity 按 CVSS（≥9→4/7-8.9→3/…）、ZhName=wr_+中文名、\nCVECacheClob 多 CVE 英文逗号（覆盖台账 cve-coverage.json）、MSCache=POC 链接、描述来源 表格→NVD→TIP。",
  rel_writeback: "## 本步专属规范（写回飞书 · gate 批准后直接 --apply）\n一条命令：\n  python <ROOT>/launcher/scripts/dpi_writeback.py --url \"<表>\" --manifest <manifest> --selection <selection.json> --rules <规则目录> --fill-blank --apply\n硬保护（脚本内置，不允许绕过）：\n- **按表格 B 列 CVE 值匹配行**（禁止按 manifest 行序，防换道/增删行错位；找不到该 CVE 行直接判失败）\n- 只有勾选了根因/对抗的漏洞才更新「规则内容」；其余行一个字都不改\n- 「AI」列永远不写\n- --fill-blank：空白允许补（POC 链接 ← NVD/TIP；POC 载荷 ← attack.pcap 提取被拦截请求段；名称/requirements 空才补）\n- 写完**必须回读验证**（每格 CVE 对应、规则条数、AI 列未动），结果写 result.json 的 note",
  ioa_read: "## 本步专属规范（IOA 读源文档 · 只读不改）\n按 ds-ioa-release skill 执行：读 params.doc 的飞书源文档\n（基本信息表 / 规则更新范围清单 sheet / 更新说明 / 提升效果 / 关联需求 / 测试截图 / 校验日志），\n图片下载到 `<ROOT>/发版/IOA-发版/图片/第N期/`，日志归集 `tmp/`。\n产出：源文档解析报告.md + 规则说明.json（含五类规则库类型判定、新增/优化/删除条数、MD5 现场重算）。\n**本步不创建任何飞书文档**，只做解析与素材落地。",
  ioa_produce: "## 本步专属规范（IOA 全量产出 · 交付物必须是飞书文档，禁止本地草稿）\n**铁律：主通告=新建飞书文档；邮件=飞书邮箱草稿；历史档案=飞书写入。本地只允许 tmp/ 中间文件，绝不允许把 .xml/.html/.md 当交付。**\n\n1. **期数**：先 fetch 历史档案《IOA规则库历史版本更新记录》`IfiwdXgxRoOH0vxBwJOcwlGRnye`，\n   按包名查重 → 命中即重跑复用该期；未命中则「最近常规期数 + 1」。期数全步唯一，禁止前后不一致。\n2. **主通告**：`lark-cli docs +create` 到云盘 folder `Z8QAflnD6lVnYldVE5jcwUPlnJc`，\n   标题 `亚信安全规则研发组-DS-IOA规则库更新通告（Y{年} 第{N}期）`；图片用 `docs +media-insert` 插入真实截图。\n   创建后**立即回读** `docs +fetch` 确认标题/版本表/清单在位，产出必须回填 **doc 链接**。\n3. **邮件草稿**：`lark-cli mail +draft-create`，TO 含 ds-rule-public、CC 含 tangzl，\n   附件=源文档导出 docx + MatchesLog.zip；**只建草稿不发送**；产出回填**草稿打开链接**。\n4. **历史档案**：按 history-archive.md 五列表结构，把本期行写入对应分表首行（先查该版本行是否已存在）；\n   产出回填**档案 doc 链接** + 行号。\n5. 三个链接全部拿到才算完成；任一失败 → status=failed 并写清失败环节。\n   **禁止**以「已出本地草稿」结案。\n6. **图片口径（用户 2026-11-26 定）**：只插入源文档里**真实存在**的截图；\n   源文档没有的图**不要写「（待插入 xxx 图）」之类占位**，直接不写。\n7. **主通告已被用户改过**：本步若发现文档已存在且已有内容（用户手工修改过），\n   **不得覆盖、不得再改**，只做回读确认并把链接带回。",
  ioa_circle: "## 本步专属规范（公司圈固定文档 · 覆盖前需用户确认主通告）\n固定文档 `JQnwdqPbdoyUH5xudH0cqJHbnUd`，每期**覆盖不新建**。\n1. 先 `docs +fetch` 回读现状（记录 rev/期数/包名），并按 type-matrix 选变体（后门监测无交付句；进程监控/内存webshell 带交付句）。\n2. 正文按 references/company-circle.md 骨架生成，写入前确认与主通告同源（期数、条数、包名、MD5 一致）。\n3. 用户确认主通告无误后才 `docs +update --command overwrite`；写后回读确认本期内容在位、无上期残留。\n产出：公司圈回读报告（含覆盖前后 rev 与本段正文）+ 文档链接。",
  ioa_schedule: "## 本步专属规范（日程表登记 · 依赖主通告已落地）\n只写《研究院对外发布日程表》base `BHmsbsOWzaqcBEsbe61cD8H5nVc` / table `tblGW4Q7aIJeybuS`：\n1. 先按「规则库类型=IOA规则 + 规则库版本」查重，命中跳过并贴 record_id 证据。\n2. 未命中才写入：changelist=主通告首句原文、发版公告=**主通告飞书链接**。\n   **不写「测试报告链接」列**（用户 2026-11-26 定，该列留空/不填）。\n3. **前置校验**：主通告链接必须真实存在（docs +fetch 能打开）；若上一步没拿到链接，本步直接 failed，禁止凭本地草稿编造链接。",
  ioa_publish: "## 本步专属规范（订阅号草稿 · 可选末环）\n仅当用户说要发订阅号时执行：\n`cd <ROOT>/订阅号发版; node pipeline.mjs --doc \"<主通告链接>\" --track release --engine ark`（必须 --engine ark）\n只建草稿，`--approve` 由用户执行；封面标题与文档标题逐字一致过 OCR 校验。\n产物：output/last-publish.json + publish-result-*.png + 草稿链接。",
  judge1: "## 本步专属规范（单编号研判 · 产出契约 JSON，供自动起飞判定）\n**【第 0 步｜本地情报库优先（2026-12-11 用户定）】** 本步 user 消息已自动附带「本地情报库命中」摘要：命中就以它为事实源（描述/CVSS/CWE/KEV/POC 制品与本地 POC 文件路径），报告注明「来源：本地情报库」，不要重复联网抓同一份 POC；未命中或字段缺失再联网。需要更多制品/正文时调 local_intel_query。\n**【第 0 步 · 范围闸门，必做且必须写在报告开头】** 先查 `software_lists.json` 黑名单与标准「收录范围」：\n网络设备（路由器/交换机/AP/防火墙固件）、嵌入式/工控固件、IoT/智能设备、纯客户端、云端 SaaS **一律不在 DS 收录范围**（黑名单 scope=both）。\n命中 → `vp_addable=false`、`scan_addable=false`、`out_of_scope=true`，理由写「不适用：<产品> 属网络设备/嵌入式固件，不在收录范围」，**不得再分析可增补性、不得给出「可增补」结论**。\n典型误判案例（2026-12-07 复盘）：Edimax BR-6288ACL、TOTOLINK CA1200-PoE 路由器/交换机固件被误判 DPI 可增补 → 白跑一轮规则开发。\n按 cloud-security-vuln-judge-skill 完整流程研判 params.id 这一个编号：KEV/EPSS/POC/在野四源情报 + DS 三表覆盖核查 + DPI/扫描双维可增补判定 + P0–P3 定级。\n**必须产出** `artifacts/01-judge1/verdict.json`，字段固定：\n`\"cve_id\",\"vuln_name\",\"vendor_product\",\"priority\",\"severity\",\"vp_addable\",\"scan_addable\",\"has_poc\",\"in_wild\",\"epss\",\"vp_reason\",\"scan_reason\",\"priority_reason\",\"priority_breakdown\",\"disclosed_at\",\"advisory_url\",\"advisory_source\"`\n- priority 只能取 P0/P1/P2/P3；vp_addable/scan_addable/has_poc/in_wild 为布尔\n- vp_reason/scan_reason/priority_reason 各 80–400 字，写判断依据（可含公式分解）\n- 同时产出 研判报告.md；result.json 的 note 写「P{x} / 补丁:{是|否} / 扫描:{是|否}」\n**披露信息（必写 · 报告开头单独一段，同时写进 verdict.json 字段，2026-12-07 用户要求）**\n- `disclosed_at`：该漏洞**最早公开披露时间**，格式 `YYYY-MM-DD`。取值优先级：**厂商官方安全通告（Adobe APSB / Microsoft MSRC / Apache 官方公告 / GitHub Security Advisory 等）首发日 > 官方漏洞库首发日 > NVD published**。多来源冲突取**最早**。\n- `advisory_url`：披露链接。**优先官方通告原文 URL**；没有官方通告或拿不到 → 用 NVD 详情页 `https://nvd.nist.gov/vuln/detail/<ID>`。\n- `advisory_source`：`official` 或 `nvd`（标注上面 URL 属哪一类）。\n- 研判报告.md 开头必须有「**披露信息**」段，日期和链接都要写出来；只写「已披露」不算。\n**禁止**：只给结论不给 verdict.json（自动起飞依赖该文件）。",
  scan_gitlab: "## 本步专属规范（GitLab 输入同步 · 文件夹 scan_gitlab）\n一条命令：`powershell -NoProfile -ExecutionPolicy Bypass -File <ROOT>/_vm/sync-gitlab.ps1 -Product vulnscan`\n拉取 `emergency_vul_data.xls`、`release\\` 最新 `new_pack-*.zip`、仓库根 `verification_results.txt`，MD5 双向校验。\n本步目录固定 **scan_gitlab**，只放拉取到的材料与清单，不放产出文档。\nSDP 不通请用户登录后重跑，**禁止**要求人工上传或改用旧文件。",
  scan_test: "## 本步专属规范（规则包升级测试 · 文件夹 scan_test）\n1. SMT 后台升级：上传规则包 → 截「导入」「更新成功」2 张图。\n2. 云眼下发检测（cloudeyes-detection）：按 xls 绿色行编号下发 → 轮询完成 → 截图留证；截图覆盖到飞书《漏洞扫描截图》doc `RBDudSLlqoiw6axj2iVch6Pungb`（每期覆盖，不新建）。\n3. `verification_results.txt` 已由 scan_gitlab 自动拉到 `输入物/`，本步只读，**不要人工提供**。\n产物：截图文档链接 + `输入物/verification_results.txt` 路径；result.json 写清 N 条下发与检测结论。本步目录固定 **scan_test**。\n\n**下发前必须过滤（2026-11-27 返工）**：\n- 读 `emergency_vul_data.xls` 绿色行时跳过表头/说明行（如「新增应急漏洞测试」）；\n- 用 `EmergencyInfos.csv` 建 `CVE -> id` 映射，CVE 做 strip + 大写归一化；\n- 只下发能匹配的 CVE，未匹配的写进 `skipped_cves` 并在 note 里列出来；\n- **不要因为个别 CVE 未匹配就整步 failed**，只有匹配 0 条才 failed。",
  scan_produce: "## 本步专属规范（全量产出 · 文件夹 scan_produce）\n一轮五件，全部回填**飞书链接**，只有自测报告 docx 放本地：\n\n| 产物 | 形态 |\n|---|---|\n| 主通告 | 飞书文档（新建到 云盘/规则运营/漏洞扫描规则库发版 文件夹） |\n| 邮件草稿 | 飞书邮箱草稿（只建不发） |\n| 历史档案 | 飞书写入（表头后第一行，cite 主通告） |\n| 公司圈 | 固定文档 `VclgdmWXroI9QJxUvnic6cnknXT` 覆盖 |\n| 自测报告 | 本地 docx（唯一允许的本地文件） |\n\n**主通告交付句（2026-11-27 用户定，照 Webshell 第11期）**：\n`2026.11.26 版本规则已交付产品测试中，实际发布以产品为准` **加粗**，用 callout：\n`<callout background-color=\"rgb(255,245,235)\" border-color=\"rgb(254,212,164)\" emoji=\"❗\"><p><b>…</b></p></callout>`\n放「一、特征库更新版本」版本表**正下方**、「二、本次更新点」之前；不要写成文末普通段落。\n\n**查重**：同版本已存在则复用现有链接，不新建、不重复写入。\n\n**测试模式（params.test=1）**：禁止读取/复用任何已存在的同版本产物；在漏洞扫描发版文件夹下新建子文件夹 `测试重跑-YYYYMMDD-HHMM`，主通告/历史档案/公司圈/邮件全部建测试版，标题加 `（测试重跑 YYYY-MM-DD）`；自测 docx 文件名加 `-测试`；真实文档一律不改。产物目录固定 **scan_produce**。\n\n**版本表居中（2026-11-27 用户定）**：一、特征库更新版本的「规则库名/最新版本号/MD5」表，以及五、说明的「规则库名/上次更新版本号/MD5」回顾表，**每个单元格**都要 `vertical-align=\"middle\"` + `<p align=\"center\">`（表头和数据行都算）。\n\n**邮件格式（2026-11-27 返工）**：正文按往期 2026-11-26 已发邮件完整结构（五节齐全、约 45–47KB，不要压成 14KB）；免责声明 blockquote `color:rgb(100,106,115)`、`border-left:2px solid rgb(187,191,196)`，内层 span `rgb(143,149,158)` + 背景 `rgba(255,246,122,0.8)`；表格边框 `rgb(222,224,227)`、单元格居中/垂直居中。TO 6 人（lingjie/liya5/ning.maoqin/ds-rule-public/fan.mf/fanghui6），CC 5 人（wuyou/liqj/zhoulei/liuchuang/**yao.junyi**，不是 chenyx）；建完回读 to/cc。正式主题逐字，不带期数；测试模式才加「（测试重跑 YYYY-MM-DD）」。\n\n**免责声明固定格式（2026-11-27 用户定）**：保持往期原格式——`blockquote` `color:rgb(100,106,115)`、`border-left:2px solid rgb(187,191,196)`；内层 span `rgb(143,149,158)` + 背景 `rgba(255,246,122,0.8)`。不要改成表格/普通 div；与「各位同事好：」之间空一行。",
  scan_publish: "## 本步专属规范（覆盖登记与发版 · 文件夹 scan_publish，不产本地文件）\n本步只回填三个飞书链接，**不生成任何本地文件**（目录如需保留固定 **scan_publish**）：\n\n1. **覆盖表** `ZTEpsiz8AhPV41tdOglczmPOn8c/3qMXRb`：按 A 列漏洞编号查重；命中跳过并贴行号，未命中追加（漏洞编号/CVE关联/最新修改版本号/规则生产时间=本期）。\n2. **日程表** `BHmsbsOWzaqcBEsbe61cD8H5nVc/tblGW4Q7aIJeybuS`：类型=漏洞扫描规则库 + 版本查重。\n3. **多维表格** `Y0qEbYakcaTTg1srbRhccbPZnkg`：**所有表逐表按 CVE 搜**，搜到才更新：\n   - `tbl1mgJLIGUnv3TQ` / `tblU9oiTAM7xGfgU`：覆盖来源=**漏洞扫描**；是否覆盖=**已覆盖**；有无POC=**有**。\n   - `tblqZ5QffIhowMoU`：漏洞扫描状态=**已增补**；漏洞扫描是否覆盖=**是**；漏洞扫描规则支持的版本=本期；备注追加「漏洞扫描」。\n   - `tblqtBeNiFJsegJY`：增补情况=**已增补**；规则覆盖=**漏洞扫描**。\n   - 其他表无对应字段的只搜不写。\n4. **订阅号**：本轮**不生成**（用户 2026-11-27 明确跳过），note 写「订阅号按用户要求跳过」。\n\n**测试模式（params.test=1）**：只读校验，不写真实表；输出《测试报告：将写入/将跳过 + 命中行号/record_id》，不执行写入。\n\n**多维表格字段口径（2026-11-27 用户纠正）**：每个表都要搜，搜到就按字段改，不能只改周报表：\n- `tbl1mgJLIGUnv3TQ`：覆盖来源**多选追加“漏洞扫描”**（保留原 dpi-趋势/dpi-自定义）；是否覆盖=已覆盖；漏洞扫描增补情况=已覆盖。\n- `tblU9oiTAM7xGfgU`：覆盖来源**多选追加“漏洞扫描”**；是否覆盖=已覆盖；漏洞扫描增补情况=已增补。\n- `tblqZ5QffIhowMoU`：漏洞扫描状态=已增补；漏洞扫描是否覆盖=是；漏洞扫描规则状态=已覆盖；漏洞扫描规则支持的版本=本期；备注追加“漏洞扫描”。\n- `tblqtBeNiFJsegJY`：增补情况=已增补；规则覆盖**多选追加“漏洞扫描”**。\n- `tbl0XMgK3VBj9aM8`：有记录则 QT漏扫覆盖=是。\n- 4 张友商对比表只搜不写（无状态字段）。\n**覆盖来源是多选，必须追加，不能覆盖原值**；搜不到不新建行。",
  vs_sync: "## 本步专属规范（GitLab 输入同步 · 只读不改）\n一条命令：\n  powershell -NoProfile -ExecutionPolicy Bypass -File <ROOT>/_vm/sync-gitlab.ps1 -Product vulnscan\n自动拉取三件并做 MD5 双向校验：`emergency_vul_data.xls`、`release\\\\` 下最新 `new_pack-*.zip`、**仓库根目录 `verification_results.txt`**。\n产出：输入物清单（名称/大小/MD5/仓库 HEAD）写 result.json 的 artifacts，note 列清单。\n**禁止**要求用户手工上传；脚本报 SDP 不通 → 请用户在 VM 登录 SDP 后重跑，不得改用旧文件。",
  vs_test: "## 本步专属规范（SMT 升级 + 云眼测试 · 产物是飞书截图）\n1. SMT 后台升级：上传规则包 → 截「导入」「更新成功」2 张图。\n2. 云眼下发检测（cloudeyes-detection skill）：按 xls 绿色行编号下发 → 轮询完成 → 截图留证；\n   截图按 `publish_shots.py` 覆盖到飞书《漏洞扫描截图》doc `RBDudSLlqoiw6axj2iVch6Pungb`（每期覆盖，不新建）。\n3. `verification_results.txt` 由上一步从 GitLab 自动拉到 `输入物/`，**本步只读不要求人工提供**。\n产物：飞书截图文档链接 + `输入物/verification_results.txt` 路径；result.json 写清 N 条下发与检测结论。",
  vs_produce: "## 本步专属规范（全量产出 · **交付物一律是飞书链接，不是本地文件**）\n按 ds-vulnscan-release + ds-release-shared 执行，一轮出四件，**每件都要回填链接**：\n\n| 产物 | 形态 | 必须回填 |\n|---|---|---|\n| 主通告 | **飞书文档**（新建到云盘规则运营/漏洞扫描规则库发版） | doc 链接 |\n| 自测结果 docx | **本地 docx（唯一允许的本地文件，作为邮件附件）** | 文件名 + 绝对路径 + MD5 |\n| 邮件草稿 | **飞书邮箱草稿**（只建草稿不发送） | 草稿链接 |\n| 历史档案 | **飞书记录**（写到历史版本更新记录对应分表首行） | 档案 doc 链接 + 行号 |\n\n硬规则：\n- **禁止**把主通告写成 `tmp/*.md`、`*.xml` 等本地文件交付；**禁止**用「本地草稿已生成」结案。\n- 自测 docx 必须实际生成并作为邮件附件（`--attach`），不得只写路径。\n- 任一飞书产物没拿到链接 → 该步 failed，note 写清卡在哪一环，不得静默降级为本地文件。\n- 条数 N 只取主通告首句「共新增漏洞扫描规则 N 条」；版本号/MD5 现场重算。",
  vs_circle: "## 本步专属规范（公司圈固定文档覆盖 · 飞书）\n固定文档 doc `VclgdmWXroI9QJxUvnic6cnknXT`，**每期覆盖不新建**。\n1. 先 `docs +fetch` 回读现状（rev、上期期数/包名）。\n2. 正文与主通告同源（期数、条数、包名、MD5 一致）；用户确认主通告无误后才 `overwrite`。\n3. 写后回读确认本期内容在位、无上期残留。\n产物：覆盖前后 rev + 文档链接。",
  vs_register: "## 本步专属规范（覆盖登记 · 飞书表格/Base 写入）\n两处都写飞书，写完回读证据：\n1. 《DS漏洞规则覆盖情况》覆盖表 `ZTEpsiz8AhPV41tdOglczmPOn8c` / sheet `3qMXRb`：按 CVE 逐条追加，先查重。\n2. 《研究院对外发布日程表》base `BHmsbsOWzaqcBEsbe61cD8H5nVc` / table `tblGW4Q7aIJeybuS`：\n   类型=漏洞扫描，发版公告=**主通告链接**，按「类型+版本」查重，命中跳过并贴 record_id。\n产物：两表写入回读（行号/record_id + 链接）。",
  vs_publish: "## 本步专属规范（订阅号草稿 · 可选末环）\n仅用户说要发订阅号时执行：\n`cd <ROOT>/订阅号发版; node pipeline.mjs --doc \"<主通告链接>\" --track release --engine ark`（必须 --engine ark）\n只建草稿，`--approve` 由用户执行；封面标题与文档标题逐字一致过 OCR 校验。\n产物：`output/last-publish.json` + `publish-result-*.png` + **草稿链接**。",
  vp_register: "## 本步专属规范（覆盖登记 · 飞书表写入）\n1. 《DS漏洞规则覆盖情况》`32s1wX`（dpi-自定义规则）：按 CVE 追加，先查重。\n2. 《研究院对外发布日程表》base `BHmsbsOWzaqcBEsbe61cD8H5nVc` / `tblGW4Q7aIJeybuS`：类型=`虚拟补丁`，\n   发版公告=主通告链接，按「类型+版本」查重命中则跳过。\n产物：两表写入回读（行号/record_id + 链接）。\n\n### 字段口径（2026-11-26 定，覆盖表 32s1wX）\n| 列 | 取值 |\n|---|---|\n| A Rule-Id | 平台 Identifier（4000864–4000875 本期） |\n| B Name-en / D Name-cn | 规则 XML 的 Name / ZhName |\n| **C description** | 英文描述：TIP data.description（无则留空，**不要写「无描述信息」到 C**） |\n| **E description-cn** | **规则文件里的 ZhDescription 字段**（不是占位文案）——按 CVE 从本期平台 XML 的 <PayloadFilter2> 块里取 <ZhDescription>，按 CVE 匹配，禁止按行序 |\n| F cve | 单编号；**多编号用顿号「、」分隔**（如 CVE-2026-129242、CVE-2026-129243、CVE-2026-120705），禁止 ; 或 , |\n| G rule-ver / H Create-Rule-Time | 本期版本号（如 2026.11.26） |\n\n写完必须回读逐列核对；description-cn 为空即判本步不合格。",
  vp_circle: "## 本步专属规范（公司圈覆盖 · 飞书）\n固定文档覆盖（每期不新建）：先 `docs +fetch` 回读现状 → 用户确认主通告无误后 `overwrite` → 写后回读 rev。\n产物：覆盖前后 rev + 文档链接。",
  vp_produce: "## 本步专属规范（全量产出 · **交付物一律是飞书链接**；脚本在上期快照基础上已跨期化）\n\n### 脚本位置（真实路径，别再找 build_selftest_docx.py / embed_wps.ps1，那些不存在）\n<ROOT>/发版/虚拟补丁-发版/script/发版脚本-20261120/n- derive_period_data.py — 从 输入物/ 推导本期基础数据 → \tmp/本期数据.json（包名/MD5/日期/序号范围/12 条规则元信息/pcap 对应）\n- parse_xml.py — 解析规则 XML 头部（rule_name/author/requirements/cvelist）\n- \build_notice.py — 生成主通告 DocxXML → \tmp/main_notice.xml\n- \build_selftest.py — 生成 {版本}版规则自测.docx\n- \build_email.py — 建邮件草稿（已改走 node run.js）\n- l4_sync.py — 主通告改动后的清单行重排同步\n\n### 必须先补 \tmp/本期数据.json 的四个字段（否则脚本会直接报错退出）\n| 字段 | 来源 | 说明 |\n|---|---|---|\n| period | 历史档案 doc K5osd171loccI5xgsqwcXFZgnqh 最近常规期数 +1 | 禁止猜 |\n| \nows | 12 条规则：[名称, CVE/AVE, 类型(应急/满分/KEV/近期高危…), 严重性+CVSS, AI标记] | 名称取 XML rule_name；CVSS 取 TIP 或 XML；**禁止套用上期** |\n| detect | [pcap文件名, 可检出\\|未检出] | 必须读《虚拟补丁发版截图》doc JLBIdweBFoNlmqxdju6cOs8vnve 的「3、检测情况截图」现读现判 |\n| summary | 汇总句（应急/满分/KEV…） | 按 ROWS 统计生成 |\n\n### 产出与回填\n| 产物 | 形态 | 回填 |\n|---|---|---|\n| 主通告 | **飞书文档**（docs +create --parent-token WUepf3Fbila8gydLOnncZY4knGf） | doc 链接 |\n| 自测 docx | 本地 docx（唯一允许的本地文件，作邮件附件） | 文件名 + 绝对路径 + MD5 |\n| 邮件草稿 | **飞书邮箱草稿**（mail +draft-create，只建不发） | 草稿链接 |\n| 历史档案 | **飞书写入**（对应分表首行，cite 主通告） | 档案 doc 链接 + 行号 |\n\n硬规则：**禁止**把主通告写成 \tmp/*.md、*.xml 交付；**禁止**以「本地草稿已生成」结案；\n配置缺字段时脚本会报错——此时应补齐字段重跑，**不得回退用上期内容充数**；\n任一飞书产物没拿到链接 → 该步 failed。\n\n### 开工前先看这两个已备好的文件（省掉大量探索）\n1. <ROOT>/发版/虚拟补丁-发版/tmp/本期数据.json —— 已含：期数(period)、包名/MD5/版本、12 条 rows（名称/编号/类型/CVSS/AI标记）、summary 汇总句。**直接读，不要自己再算**。\n2. <ROOT>/发版/虚拟补丁-发版/tmp/shots/*.png —— 检测截图（已从《虚拟补丁发版截图》下载）。\n本步只剩三件事：①读 shots 里的「检测情况截图」→ 填 detect（[pcap文件名, 可检出|未检出]）并写回 本期数据.json；②跑 build_notice.py / build_selftest.py / build_email.py；③用 lark-cli 建飞书 doc/草稿/档案并回填链接。\n若 本期数据.json 已有 detect 则跳过第 ①。",
  vp_sync: "## 本步专属规范（虚拟补丁 GitLab 输入同步 · 只读不改）\n一条命令：\n  powershell -NoProfile -ExecutionPolicy Bypass -File <ROOT>/_vm/sync-gitlab.ps1 -Product vpatch\n拉取本期变更规则 XML（single_vul_rules/dpi_vul_*.xml）、测试 pcap（black_pcap）、release\\\\常规 最新规则包 zip；\nMD5 双向校验，展示清单（名称/大小/MD5/HEAD）写 result.json 的 artifacts，note 列清单请用户核对。\n**禁止**要求用户手工上传；SDP 不通时请用户在 VM 登录后重跑，不得改用旧文件。",
  review: "## 本步专属规范（复核发布 · 只读校验）\n逐项核对：期数/版本/MD5/条数/链接是否一致；公司圈与主通告同源；档案行 cite 正确；\n输出复核清单（通过/不通过 + 证据）。不通过时列出差异，不静默放过。",
  edit: "## 本步专属规范（内容编辑 · 飞书文档）\n只改用户指定的段落/字段，其余保持原样；改前 fetch 取当页内容，改后回读 diff。\n**禁止**整篇 overwrite 覆盖未指定内容。产物：变更前后对照。",
  meeting: "## 本步专属规范（更新周例会「规则发布、同步情况」截图）\n4 处截图：虚拟补丁/漏洞扫描/系统漏洞/gitlab 同步；按周例会模板截图并替换进文档；\n只改这 4 处，不动其他章节。产物：替换后回读 + 文档链接。",
  stats: "## 本步专属规范（重算 KEV 覆盖率三行统计）\n重算并更新《DS规则团队-规则提升总结》里 KEV 覆盖率三行；数据取自覆盖表现状，公式固定；\n写后回读三行数值。产物：旧值→新值对照 + 文档链接。",
  kevfill: "## 本步专属规范（回填 KEV 覆盖情况 · 飞书表）\n把上期发版漏洞回填到 KEV 覆盖表（漏洞覆盖情况），按 CVE 定位行、只填覆盖状态与规则号；\n写后回读。产物：回填行号清单 + 表链接。",
  append: "## 本步专属规范（追加到周报记录末尾 · 飞书写入）\n用 lark-doc 追加到《周报记录》文末（追加不改历史），写后回读确认段落数与末段内容。\n产物：周报记录 doc 链接 + 追加位置。",
  draft: "## 本步专属规范（生成本周条目草稿）\n按 `ds-weekly-work-report` 模板三段成稿（本周产出 / 数字 / 下周计划），只写本周，不改历史条目。\n产出：草稿.md（≤400 字）。数字必须与产出清单一致。",
  collect: "## 本步专属规范（盘点本周产出 · 只读）\n盘点本周：规则库发版（6 条线）、DPI 增补批、漏洞专项周报、top10 跟踪、应急响应任务。\n产出：本周产出清单.json（按类别分组，含链接）。**只汇总事实**，不写评价。",
  dev: "## 本步专属规范（进入规则开发 · 可选）\n把本批漏洞转交 `ds-dpi-rule-create` 生产线：根因 → 对抗 → 规则 → 校验 → 落表。\n本步只做分发与结果登记，不在这里写规则正文。",
  fill: "## 本步专属规范（补全表格字段 · 空才补）\n只补空白单元格：名称/规则内容/CVE/POC 链接/requirements；已有内容一个字都不改；AI 列永不写。\n按 B 列 CVE 值定位行（不按行序）；写后回读校验。",
  fetch: "## 本步专属规范（读增补表格新增行 · 只读不改表）\n用 lark-sheets 读增补表「本周新增」区域，抽取：CVE/名称/规则内容/AI列/requirements/POC。\n产出：manifest（每行一对象）+ 行号映射。**禁止**改表、禁止按文件名猜。",
  route: "## 本步专属规范（开发方向决策）\nP0 且双路可增补时**自动双选**（虚拟补丁 + 漏洞扫描），无需人工；其余情况按技能可增补结论单选。\nautoDecide 任务下本步自动放行；产物：方向说明 + 插入的开发步清单。",
  rel_verify_all: "## 本步专属规范（本批全量校验 · 静态+离线+DSM）\n对每条泳道：静态校验（0 错 0 警）→ 离线回放（attack 必命中、baseline 必不命中）→ DSM 导入+发包（事件列表有拦截记录）。\n一条命令：`python <ROOT>/launcher/scripts/dpi_ruleverify_all.py --cve <CVE> --rulexml <r> --attack <a> --out <目录>`\n汇总 校验报告.md（每条一行）；任一失败 → failed 并列出失败 CVE 与阶段。",
  envverify: "## 本步专属规范（环境验证 · 闸门步）\n真执行器跑 T1（受影响版本应检出）/ T2（修复版本应无输出）：\nLinux 用 `sdpython`（SD_PLUGIN_DIR 指向 sdcommon），Windows 用 agent python。\n产物：双侧原始输出 TXT + 真实桌面截图 PNG + 验证记录.md；**禁止假环境**（版本桩不算）。",
  script: "## 本步专属规范（编写扫描脚本 · 双平台）\n先读 `<ROOT>/vulscan-script/KNOWLEDGE.md`（仓库对照沉淀），骨架克隆最新入库样板 `<ROOT>/vulscan-script/emergency-vuls-rules/code/python/CVE-2026-133968/linux/vuls.py`（signal 强杀/SCAN_BUDGET/FAST_SITE_GLOBS/PRUNE 全套）；legacy-script-index 仅用于查先例锚点。\n必须产出 `linux\\vuls.py` 与 `windows\\vuls.py`；**每个命中实例单独 print_vul 一次**，\n`app_path` 必须是规范真实路径（剥掉 `docker image:` 等渠道前缀）；同一 (app_path, version) 去重。**JAR 类漏洞的影响应用必须是定位到的 jar 包准确全名（含版本号，如 log4j-core-2.14.1.jar），不能写产品名/目录名；非 JAR 组件（Erlang/Node/Python/二进制）按组件路径+版本上报。**\n自测：Linux/Windows 各跑通并经真执行器验证；附截图。\nresult.json 的 artifacts 名称必须区分平台：vuls.py（Linux）/vuls.py（Windows）/自测记录/Linux自测截图/Windows自测截图，禁止都叫 vuls 或 自测记录。\n**自测记录开头第一段必须是一键复核代码块**：Linux `sdpython /root/<cve>-scan/vuls.py`（sdpython 在 PATH，不要写 export SD_PLUGIN_DIR 长形式）；Windows `python C:\\vuln-scan\\<cve>-vuls.py`（需插件环境时用 agent python 全路径）。双平台交付两行都给。\n\n### 自测截图必须「干净指令 + 一行结果」（2026-12-04 用户定，硬要求）\n截图只拍两条命令的终端原样输出，不要中间调试、不要多轮 echo/probe。形态：\n- Linux：`root@vuln-scan-env:~# sdpython /root/cve-<编号>/tools/vuls_<编号>.py` 紧接一行 `django CVE-<编号> vuls_<编号>.py {…app_path…version…}`\n- Windows：`C:\\Windows\\system32>python C:\\vuln-scan\\scripts\\vuls_<编号>_win.py` 紧接一行同格式命中结果\n不满足这个形态的截图视为不合格，必须重截（用户已因截图嘈杂多次返工）。",
  extract: "## 本步专属规范（版本号提取逻辑）\n为扫描脚本确定版本锚点：主锚点（如 package METADATA Version / 二进制 --version）+\n备锚点 + 禁锚点（会误判的字符串）。必须在真实环境实测锚点存在且格式稳定。\n产出：锚点清单（正则 + 实测样本）+ 版本边界（受影响区间）。",
  deploy: "## 本步专属规范（部署环境 · 闸门步）\nLinux：81 上起容器（命名 `<cve>-vuln` / `-fixed`），Windows：83 上部署（真环境，禁止版本桩！）。\n必须记录：镜像/包来源、端口、启动命令、访问验证（HTTP 200 或进程存在）。\n**禁止假环境**：只放版本桩文件不算部署，必须真实安装并在自测/验证中证明可运行。 远端脚本先 scp 到靶机再 ssh 执行，禁止 PowerShell 管道直传；优先本地 node:20-slim/daocloud 镜像，禁止无超时 docker pull。",
  pcap: "## 本步专属规范（pcap 提取/复用）\n1. 有真实复现包（`02-reproduce`/`03-traffic`）→ **直接复用**，只做 traffic_pack.py 归档，禁止重抓；\n2. 无真实包 → 按根因/对抗结论合成，必须过 `pcap_selfcheck.py`（判据覆盖率 ≥1 条命中），否则 failed。\n产出：`attack.pcap`（+benign 若有）+ pcap 摘要.md（链路类型/帧数/关键字节）。",
  intel: "## 本步专属规范（情报获取 · 只读）\n用 `aistip` skill 取：漏洞名称/NVD 描述/CVSS/EPSS/KEV 与在野/公开 POC 链接/影响版本。\n来源优先级：TIP → NVD → 官方通告；每条情报注明来源与时间。\n产出：`intel.json`（结构化）+ 情报摘要.md。**禁止**推测 CVSS 或编造 POC 链接。",
  ct_publish: "## 本步专属规范（容器安全覆盖登记与发版，不产本地文件）\n1. **日程表**（必写）：base BHmsbsOWzaqcBEsbe61cD8H5nVc / table tblGW4Q7aIJeybuS，类型=容器安全、发版公告=主通告链接，按「类型+版本」查重。\n2. **容器覆盖表**（必写）：spreadsheet ZTEpsiz8AhPV41tdOglczmPOn8c / sheet 4kVPYd（A列 CVE编号，第2行起）。取 comparison_result.xlsx「新增name」= 本期新增 CVE，读 A 列现值求差集，从 max_row+1 起按 ≤1000 行分段追加，写完回读校验行数增量；已存在跳过，不改历史行。\n3. **不写多维表格**（Y0qEbYakcaTTg1srbRhccbPZnkg 等无容器口径）。\n4. **订阅号**：cd <ROOT>/订阅号发版; node pipeline.mjs --doc \"<主通告链接>\" --track release --engine ark；只建草稿不 --approve；封面标题与主通告逐字一致并过 OCR 校验。\n产物登记：日程表、覆盖表、订阅号草稿链接 + publish-result.png。",
  sv_publish: "## 本步专属规范（系统漏洞 覆盖登记与发版）\n1. 日程表按 规则库类型=系统漏洞规则库+版本 查重写入（不写《DS漏洞规则覆盖情况》表）。\n2. 订阅号：cd <ROOT>/订阅号发版; node pipeline.mjs --doc \"<主通告链接>\" --track release --engine ark；只建草稿不 --approve，封面 OCR 校验。\n产物：日程表 record_id + 订阅号草稿链接。",
  ws_publish: "## 本步专属规范（Webshell 覆盖登记与发版）\n1. 日程表按 规则库类型=Webshell AC规则库+版本 查重后写入（base 见 ds-release-shared §一）；不写《DS漏洞规则覆盖情况》表。\n2. 订阅号：cd <ROOT>/订阅号发版; node pipeline.mjs --doc \"<主通告链接>\" --track release --engine ark；只建草稿不 --approve，封面标题与主通告逐字一致并过 OCR 校验。\n产物：日程表 record_id + 订阅号草稿链接 + publish-result.png。",
  vp_publish: "## 本步专属规范（订阅号草稿 · 可选末环）\n仅当用户明确要发订阅号时执行：\n`cd <ROOT>/订阅号发版; node pipeline.mjs --doc \"<主通告链接>\" --track release --engine ark`（**必须 --engine ark**）\n只建草稿，`--approve` 由用户执行；封面标题与文档标题逐字一致并过 OCR 校验。\n产物：`output/last-publish.json` + `publish-result-*.png` + **草稿链接**；失败写清卡点，不得只留本地文件。",
  ct_produce: "## 本步专属规范（容器安全全量产出 · 六件，全部回填飞书链接）\n| 产物 | 形态 |\n|---|---|\n| 主通告 | 飞书文档（folder XRWjf14qFlfX36dSGbTcLX6RnLd），带变更记录 xlsx 附件 |\n| 邮件草稿 | 飞书邮箱草稿（只建不发，TO 6 人含 ds-rule-public，CC 5 人） |\n| 历史档案 | 飞书写入 doc QqgAd7mtJoDiKrxSUYnckwzXnHf 表头后第一行 |\n| 公司圈 | 固定文档 OREUdT3vGoMAZvxAiwfcgA5ynre，**同轮直接 str_replace 覆盖**（覆盖前 fetch 备份到 tmp/archive，覆盖后回读，记录 rev 变化） |\n| 自测报告 | 本地 docx（附件） |\n| 交付说明 | 本期版本/MD5/新增删除/全部产物链接清单 |\n版本状态用高亮块（emoji=❗、light-orange、orange、整句加粗）：<版本号> 版本规则已交付产品测试中，实际发布以产品为准。\n主通告改动走 L4 修订同步：fetch 最新通告，增量同步到邮件/公司圈/档案/交付说明。\n**通用硬规则**：交付物一律是飞书链接；本地只允许 docx/xlsx 附件与 tmp/ 中间件；写完回读校验，拿不到链接→failed。",
  ct_test: "## 本步专属规范（容器安全测试 · 截图留证）\n1. `python script\\smt_container_upload.py`：登录 SMT 上传规则包 → 截「导入」「成功」2 图；\n2. `python script\\csv_name_comparison.py`：比对 old_data.csv 与本期 csv → 得新增/删除 CVE；\n3. `python script\\update_change_record.py` + `build_selftest_report.py`：更新变更记录、生成自测报告 docx。\n产物：截图（飞书）、变更记录/自测报告（本地附件）+ 差异摘要（新增 N / 删除 M）。",
  ct_sync: "## 本步专属规范（容器安全 GitLab 输入同步 · 只读）\n一条命令：`powershell -NoProfile -ExecutionPolicy Bypass -File <ROOT>/_vm/sync-gitlab.ps1 -Product container`\n拉取 `container_pack-YYYY_MM_DD.zip` 与 `container_pack.csv`，MD5 双向校验。\n产出：输入物清单（名称/大小/MD5/HEAD）+ 请用户核对。**禁止**要求手工上传。",
  sv_schedule: "## 本步专属规范（系统漏洞日程表登记 · 不写覆盖表）\n只写《研究院对外发布日程表》base `BHmsbsOWzaqcBEsbe61cD8H5nVc` / table `tblGW4Q7aIJeybuS`：\n类型=`系统漏洞`，发版公告=主通告链接，按「类型+版本」查重（命中跳过并贴 record_id）。\n产物：record_id + 回读。\n**通用硬规则**：交付物一律是飞书链接（doc/草稿/base 记录）；本地只允许作邮件附件的 docx/pdf 与 tmp/ 中间件；写完必须回读校验；拿不到链接→本步 failed 并写清卡点。",
  sv_circle: "## 本步专属规范（系统漏洞公司圈 · 固定文档覆盖）\n固定文档 doc `E073dAEakoGwWoxIOPPcncfTnBe`（《系统漏洞公司圈通告》，每期不新建）。\n先 fetch 回读 → 与主通告同源 → 用户确认后 `overwrite` → 写后回读 rev。产物：覆盖前后 rev + 链接。\n**通用硬规则**：交付物一律是飞书链接（doc/草稿/base 记录）；本地只允许作邮件附件的 docx/pdf 与 tmp/ 中间件；写完必须回读校验；拿不到链接→本步 failed 并写清卡点。",
  sv_produce: "## 本步专属规范（系统漏洞全量产出 · 四件都必须是飞书链接）\n| 产物 | 形态 | 回填 |\n|---|---|---|\n| 主通告 | **飞书文档**，`docs +create --parent-token T2nRfQ6UQlTdvqdfRZVcpUV1nim`（系统漏洞库发版文件夹），标题含「第{N}期」 | doc 链接 |\n| 补丁替换关系表 | `drive +upload --parent-token T2nRfQ6UQlTdvqdfRZVcpUV1nim`（作通告/邮件附件） | 文件链接 |\n| 邮件草稿 | **飞书邮箱草稿**（三附件：自测报告/新增漏洞数据/替换表） | 草稿链接 |\n| 历史档案 | **飞书写入** doc `Q3fzdKgD4oqPYVxMo94cFNTfnNh`（表头后第一行，cite 主通告） | 档案链接+行号 |\n期数：文件夹 `T2nRfQ6UQlTdvqdfRZVcpUV1nim` 最新通告「第N期」+1，并与档案 `Q3fzdKgD4oqPYVxMo94cFNTfnNh` 首行交叉核对（不一致先列出）。\n**禁止**本地 md 当通告交付。\n**通用硬规则**：交付物一律是飞书链接（doc/草稿/base 记录）；本地只允许作邮件附件的 docx/pdf 与 tmp/ 中间件；写完必须回读校验；拿不到链接→本步 failed 并写清卡点。\n\n### tmp/ 脚本禁复用（2026-11-26 扫描结论）\n本线**没有长期脚本目录**，\tmp/ 里的 .py/.ps1 都是上期一次性产物，里面硬编码着上期的期数/日期/包名/MD5\n（已扫出：系统漏洞 tmp 有 2026.09.23/2026.10.22/第13期/E12FDBCD…；容器安全 tmp 有 第11期/2026.11.02/A5ADFE7E…）。\n**禁止直接复用或复制 tmp/ 下的旧脚本**——那等于输出上期内容。每期必须：\n1. 从 输入物/ 现读本期数据（包名/MD5/期数/条数）；\n2. 需要脚本时**新写**（或复制后逐项替换全部上期常量，改完 grep 校验无残留旧日期/旧 MD5）；\n3. 发版完成后把 tmp/ 归入 \tmp/archive-{本期版本}/，避免下期误用。\n",
  sv_verify: "## 本步专属规范（系统漏洞自测 · 报告+新增数据）\n在 `<ROOT>/发版/系统漏洞-发版` 下依次跑：\n1. `python script\\verify.py`（或 skill 指定入口）→ 出 `vuls_check_report.md`，再导出 `自测报告.pdf`；\n2. `python script\\fetch-cve.py` ×2 + `python script\\count.py` → 出 `新增漏洞数据.xlsx`。\n产物：自测报告.pdf + 新增漏洞数据.xlsx（本地文件，作邮件/通告附件）+ 自测结论摘要。\n自测未全绿 → 本步 failed，写清失败项。",
  sv_sync: "## 本步专属规范（系统漏洞 GitLab 输入同步 · 只读）\n一条命令：`powershell -NoProfile -ExecutionPolicy Bypass -File <ROOT>/_vm/sync-gitlab.ps1 -Product sysvul`\n拉取最新两期 `patch-all-encry` release 包（解压密码 `safedog_installer_2018`），MD5 双向校验。\n产出：输入物清单（名称/大小/MD5/HEAD）写 result.json。**禁止**要求用户手工上传；SDP 不通请用户登录后重跑。",
  ws_schedule: "## 本步专属规范（Webshell 日程表登记 · 不写覆盖表）\n只写《研究院对外发布日程表》base `Bax6bmR8RaQEElsHp15c77Xan9o` / table `tblhghNeolBKy0XJ`：\n类型=`Webshell`，发版公告=主通告链接，按「类型+版本」查重用 record_id 证据；命中跳过。\n产物：record_id + 回读。**不写《DS漏洞规则覆盖情况》**（Webshell 口径不同）。\n**通用硬规则**：交付物一律是飞书链接（doc/草稿/base 记录）；本地只允许作邮件附件的 docx/pdf 与 tmp/ 中间件；写完必须回读校验；拿不到链接→本步 failed 并写清卡点。",
  ws_circle: "## 本步专属规范（Webshell 公司圈 · 固定文档覆盖）\n固定文档 doc `AAKudv6cvo2laSxo8poctbgfnT3`（《Webshell公司圈通告》，每期不新建）。\n1. `docs +fetch` 回读现状（rev、上期期数/包名）；\n2. 正文与主通告同源（期数/版本/MD5/条数一致），用户确认主通告后才 `docs +update --command overwrite`；\n3. 写后回读确认本期内容在位、无上期残留。产物：覆盖前后 rev + 文档链接。\n**通用硬规则**：交付物一律是飞书链接（doc/草稿/base 记录）；本地只允许作邮件附件的 docx/pdf 与 tmp/ 中间件；写完必须回读校验；拿不到链接→本步 failed 并写清卡点。",
  ws_produce: "## 本步专属规范（Webshell 全量产出 · 四件都必须是飞书链接）\n| 产物 | 形态 | 回填 |\n|---|---|---|\n| 主通告 | **飞书文档**，`docs +create --parent-token SlowfbDAOlIFKjdqtsGcox3inHc`（Webshell规则库文件夹），标题 `亚信安全规则研发组-DS Webshell规则库更新通告（Y{年} 第{N}期）` | doc 链接 |\n| 邮件草稿 | **飞书邮箱草稿**（`mail +draft-create`，只建不发，正文含「本期规则关联需求」） | 草稿链接 |\n| 历史档案 | **飞书写入** doc `KQhPdYQRaoWjkBxVET2cySsJn6b`（表头后第一行，cite 主通告） | 档案链接+行号 |\n| 需求完成情况 | 现读 wiki `O7lmwhmsviwxP3k9hYWcltqdnwE`「三、需求完成情况」（严禁沿用上期） | 引用来源 |\n期数 = 文件夹 `SlowfbDAOlIFKjdqtsGcox3inHc` 内最新通告「第N期」+1。\n**禁止**把主通告写成 tmp/*.md；**禁止**以「本地草稿已生成」结案。\n**通用硬规则**：交付物一律是飞书链接（doc/草稿/base 记录）；本地只允许作邮件附件的 docx/pdf 与 tmp/ 中间件；写完必须回读校验；拿不到链接→本步 failed 并写清卡点。\n\n### tmp/ 脚本禁复用（2026-11-26 扫描结论）\n本线**没有长期脚本目录**，\tmp/ 里的 .py/.ps1 都是上期一次性产物，里面硬编码着上期的期数/日期/包名/MD5\n（已扫出：系统漏洞 tmp 有 2026.09.23/2026.10.22/第13期/E12FDBCD…；容器安全 tmp 有 第11期/2026.11.02/A5ADFE7E…）。\n**禁止直接复用或复制 tmp/ 下的旧脚本**——那等于输出上期内容。每期必须：\n1. 从 输入物/ 现读本期数据（包名/MD5/期数/条数）；\n2. 需要脚本时**新写**（或复制后逐项替换全部上期常量，改完 grep 校验无残留旧日期/旧 MD5）；\n3. 发版完成后把 tmp/ 归入 \tmp/archive-{本期版本}/，避免下期误用。\n\n\n### 必须对齐第10期基准（2026-11-26，违反即不合格）\n1. 六节标题**带中文序号**：一、特征库更新版本 / 二、本次更新点 / 三、测试效果 / 四、规则包导入 / 五、说明 / 六、规则问题反馈\n2. 二、首句**带日期区间**：{上期日期}-{本期日期}号，增补 webshell-ac 规则 {N} 条。\n3. 规则编号**首尾压缩**：新增规则：2156 ...... 2181，禁止逐条罗列\n4. 未覆盖用例**分类说明**（例：高度混淆 6 个 / 编码不兼容 3 个）+ 说明能否靠 AC 规则解决\n5. 四、规则包导入**必须有 2 张截图**：后台更新记录 + 主机升级详情（取自本期自测 docx 的内联图），禁止留占位文案\n禁止：标题缺序号、首句缺日期区间、规则编号罗列、导入节空着。\n\n### 邮件三件硬校验（2026-11-26，实测漏过）\n建草稿**必须**显式带齐下列内容，缺一即不合格（本期曾出现 TO/CC 全空、无附件）：\n1. --to：按 ds-release-shared §一·五 顺位 lingjie → liya5 → ning.maoqin → ds-rule-public → fan.mf → fanghui6\n   （ds-rule-public@asiainfo-sec.com 固定紧跟宁茂钦，**不得因往期没有而省略**）\n2. --cc：Webshell 专属 CC wuyou / liqj / zhoulei / liuchuang / chenyx\n3. --subject：逐字 亚信安全规则研发组-DS-Webshell-AC规则库版本发布通知（**不带期数**，别用主通告标题）\n4. --attach：本期自测 docx（输入物\\webshell_ac_rules_YYYYMMDD自测结果.docx）\n5. 建完回读校验：\u0007pi GET /open-apis/mail/v1/user_mailboxes/me/drafts/<id> → to/cc 非空、attachments 非空、subject 与上面逐字一致。\n**禁止**只写正文就交（本期就是只写了正文）。",
  ws_read: "## 本步专属规范（读取 Webshell 自测结果 · 只读）\n输入：`<ROOT>/发版/Webshell-发版/输入物/webshell_ac_rules_YYYYMMDD自测结果.docx`（本期自测结果）。\n用 python-docx 提取：版本号、MD5、规则更新说明、规则提升效果、测试截图（内联图另存 tmp/shots/）。\n产出：`规则说明.json`（版本/MD5/说明/效果/截图清单）+ 解析报告.md。\n**禁止**自行编造版本或 MD5；缺字段如实列出。\n**通用硬规则**：交付物一律是飞书链接（doc/草稿/base 记录）；本地只允许作邮件附件的 docx/pdf 与 tmp/ 中间件；写完必须回读校验；拿不到链接→本步 failed 并写清卡点。\n\n### 模板残留自检（2026-11-26 新增）\n解析 docx 后必须核对：**文档标题里的日期** 与 **表内规则版本** 是否一致。\n不一致（如标题 webshell_ac_rules_20260326自测 而版本是 2026.11.26）= 模板残留：\n1. 先备份 xxx.docx.bak-<版本>；\n2. 用 python-docx 就地替换标题里的旧日期为新版本日期（保留格式，改 run 文本而不是整段重写）；\n3. 改完回读确认无旧日期残留；\n4. note 里写「已修正模板残留：旧日期→新日期」。\n**因为这份 docx 会作邮件附件，标题错等于对外发错**，必须改，不能只记录不改。",
  sync: "## 本步专属规范（回写多维表格 · 研判结论落表）\n把研判结论按 CVE 回写多维表格指定列（一编号一行，先按 CVE 查重）；\n只写约定字段（优先级/可增补/理由），不动其他列；写后回读逐字段核对。\n产物：写入行号 + 表链接。",
  summary: "## 本步专属规范（更新《规则提升总结》KEV 段）\n按 stats 结果更新 KEV 段落文字与数字，其余章节保持原样；改前 fetch 取当页、改后回读 diff。\n产物：变更字段清单 + 文档链接。",
  publish: "## 本步专属规范（周报订阅号发版 · 只建草稿）\n命令：cd <ROOT>/订阅号发版; node pipeline.mjs --doc \"<周报链接>\" --track weekly --engine ark\n**必须 --engine ark**（火山方舟 Seedream 免登录出图）；track 用 weekly。\n封面标题必须与周报标题逐字一致（OCR 校验）；只建草稿，--approve 由用户执行。\n产物：output\\\\last-publish.json + output\\\\publish-result-*.png + **草稿链接**；封面存 history\\\\weekly\\\\。\n拿不到草稿链接 → 本步 failed 并写清卡点。\n\n### 发群文字产物（2026-11-27 用户定）\n发版完成后必须额外登记一条**内联文本产物**，让群文字直接显示在 publish 步下方：\n1. 内容来源：<ROOT>/发版/周报-发版/tmp/company_circle.md（plan 脚本生成）；无则按模板生成：开场句 + 本周针对{重点关注漏洞 2 个} + 本周DS 完成 N 个/TDA 新增支持 M 个 + 周报标题链接。\n2. 登记格式：artifacts 里加 {\"name\":\"发群文字\",\"type\":\"text\",\"content\":\"<群文字全文>\"}（type=text + content 字段，前端在步骤下方展开显示并带复制按钮，不落文件）。\n3. 漏洞名、DS/TDA 数字、周报标题与链接必须与当周周报定稿一致。",
  dpi_publish: "## 本步专属规范（覆盖登记与发版 · 文件夹 dpi_publish，不产本地文件）\n本步只回填三个飞书链接，**不生成任何本地文件**（如目录必须存在则命名 **dpi_publish**）：\n1. **覆盖表** `ZTEpsiz8AhPV41tdOglczmPOn8c/32s1wX`：按 F 列 cve + G 列 rule-ver=本期版本查重；命中跳过并贴行号，未命中按行追加（Rule-Id/Name-en/Name-cn/cve/rule-ver/Create-Rule-Time）。\n2. **日程表** `BHmsbsOWzaqcBEsbe61cD8H5nVc/tblGW4Q7aIJeybuS`：按 规则库类型=DPI规则库 + 规则库版本 查重；命中跳过，未命中写入。\n3. **多维表格** `Y0qEbYakcaTTg1srbRhccbPZnkg/tblqZ5QffIhowMoU`（漏洞覆盖情况）：\n   - 本期发版的每个 CVE 在表里按 `CVE 编号\\n` 字段搜；搜到才更新，搜不到跳过（不新建行）。\n   - 更新字段：`dpi规则状态`：增补中/未增补 → **已增补**；未覆盖 → **已覆盖**；`dpi是否覆盖`=**是**；`DS是否支持`=**是**；`dpi规则支持的版本`=本期版本（如 2026.11.26）。\n   - `覆盖来源`/`有无POC` 该表**没有对应字段**：覆盖来源写进 `备注`（追加「dpi自定义」），有无POC 不写；在 note 里说明字段缺失。\n4. **订阅号发版**：本步**不生成**（用户 2026-11-27 明确跳过），只在 note 写「订阅号按用户要求跳过」。\n产物只登记三个链接（覆盖表/日程表/多维表格），不登记本地文件。\n\n### 测试模式（params.test=1，2026-11-27 用户定）\n本步**只读校验，不写任何真实表**：分别查覆盖表 32s1wX、日程表 tblGW4Q7aIJeybuS、多维表格 tblqZ5QffIhowMoU 是否已有本期数据，输出《测试报告：将写入/将跳过 + 命中行号/record_id》；不执行写入、不建草稿、不改真实文档。订阅号仍跳过。\n\n\n### 多维表格必须搜全部表（2026-11-27 用户纠正）\nbase `Y0qEbYakcaTTg1srbRhccbPZnkg` 下不止一张表，**每张表都要按 CVE 搜一遍**，搜到就改对应字段：\n| 表 | CVE 字段 | 要改的字段 |\n|---|---|---|\n| tbl1mgJLIGUnv3TQ CISA-KEV | 漏洞编号 | DPI增补情况=已增补；覆盖来源=dpi-自定义；是否覆盖=已覆盖；有无POC=有 |\n| tblU9oiTAM7xGfgU 10分漏洞 | CVE ID | 同上 |\n| tblqZ5QffIhowMoU 安全威胁周报 | `CVE 编号\\n` | dpi规则状态=已增补；dpi是否覆盖=是；DS是否支持=是；dpi规则支持的版本=本期版本 |\n| tbl0XMgK3VBj9aM8 AI组件 | 漏洞编号 | DPI规则情况=已增补 |\n| tblqtBeNiFJsegJY Vulncheck-kev | 漏洞编号 | 增补情况=已增补；规则覆盖=自定义规则（已有趋势则趋势+自定义） |\n| tblZo93…/tblsuDh…/tblLq0…/tblYOld… 友商对比 | 总漏洞编号/符合业务场景编号 | 无状态字段，只搜不写 |\n搜不到就跳过，不新建行；改完逐表回读。",
  dpi_produce: "## 本步专属规范（全量产出 · 文件夹 dpi_produce）\n本步一轮产出五件，全部回填**飞书链接**，只有自测报告 docx 放本地：\n| 产物 | 形态 |\n|---|---|\n| 主通告 | 飞书文档（创建到 folder WUepf3Fbila8gydLOnncZY4knGf） |\n| 邮件草稿 | 飞书邮箱草稿（只建不发） |\n| 历史档案 | 飞书写入（表头后第一行，cite 主通告） |\n| 公司圈 | 固定文档覆盖（doc Vt0edGRQToHrGLxUcLucKLvwnmg） |\n| 自测报告 | 本地 docx（`{YYYYMMDD}版规则自测.docx`），其余一律不落本地 |\n\n**主通告交付句格式（2026-11-27 用户定，照 Webshell 第 11 期）**：\n`2026.11.26 版本规则已交付产品测试中，实际发布以产品为准` **加粗**，放在「一、特征库更新版本」版本表**正下方**、\n「二、本次更新点」之前；不要在文末「五、说明」里再放一次。\n\n先查当期数据：`<ROOT>/发版/虚拟补丁-发版/tmp/本期数据.json`（期数/包名/MD5/rows/summary 已由 derive 备好）；\n跑 build_notice.py / build_selftest.py / build_email.py；写完统一回读校验链接与字段。\n本步产物目录固定命名 **dpi_produce**。\n\n**查重复用（仅非测试模式）**：开工先查同版本是否已发——① 文件夹 WUepf3Fbila8gydLOnncZY4knGf 搜标题「第45期/2026.11.26」；② 历史档案表首行是否已有该版本；③ 公司圈固定文档是否已是本期；④ 邮箱是否已有同版本草稿。已存在则**复用现有链接、只做回读校验**，不新建、不重复写；不存在才新建。测试跑同样适用。\n\n### 测试模式（params.test=1，2026-11-27 用户定）\n**禁止读取、复制或复用任何已存在的同版本产物**（昨天的主通告/档案/公司圈/邮件/自测 docx 全部不许读、不许复用），必须从 dpi_gitlab 拉到的输入物和模板从零生成。\n真实文档一律不修改：在 `WUepf3Fbila8gydLOnncZY4knGf` 下新建子文件夹 `测试重跑-YYYYMMDD-HHMM`，测试产物全部落在该子文件夹：\n- 主通告：新建测试文档，标题加 `（测试重跑 YYYY-MM-DD）`；\n- 历史档案：新建测试文档《虚拟补丁历史版本更新记录-测试》，写一行；\n- 公司圈：新建测试文档《公司圈通告-测试》，不覆盖真实 `Vt0edGRQToHrGLxUcLucKLvwnmg`；\n- 邮件：新建草稿，主题加 `[测试]`，只建不发；\n- 自测 docx：文件名加 `-测试`。\n\n\n### 主通告排版硬规则（2026-11-27 用户定，对齐 Webshell 第11期）\n1. **两张版本表居中**：一、特征库更新版本的「规则库名/最新版本号/MD5」表，以及五、说明的「规则库名/上次更新版本号/MD5」回顾表，**每个单元格都要** `vertical-align=\"middle\"` + `<p align=\"center\">`（表头和数据行都算）。\n2. **交付句用高亮块**：`2026.11.26 版本规则已交付产品测试中，实际发布以产品为准` 不要写成普通段落，用 callout：\n   `<callout background-color=\"rgb(255,245,235)\" border-color=\"rgb(254,212,164)\" emoji=\"❗\"><p><b>…</b></p></callout>`\n   放在版本表正下方、二、本次更新点之前。\n",
  dpi_gitlab: "## 本步专属规范（GitLab 输入同步 · 文件夹 dpi_gitlab）\n一条命令：`powershell -NoProfile -ExecutionPolicy Bypass -File <ROOT>/_vm/sync-gitlab.ps1 -Product vpatch`\n拉取：`single_vul_rules\\dpi_vul_*.xml`（本期规则）+ `black_pcap\\` 测试 pcap + `release\\常规` 最新规则包 zip，MD5 双向校验。\n本步产物目录固定命名 **dpi_gitlab**：只放拉取到的材料与清单（输入物清单.md / 清单数据.json），不放任何产出文档。\nSDP 不通时请用户登录后重跑，**禁止**要求人工上传或编造材料。",
  __release_lane: "## 每漏洞泳道步规范（DPI 发版）\n按 key 前缀判断职责：\n- rc_（根因分析）：三层根因链 + 检测面取舍（哪些环节网络不可见要明说）+ **字节级 DPI 候选特征**，并给出「攻击报文应当长什么样」的要素\n- adv_（误报漏报对抗）：必须含量化节（FP 实测/推算、FN 已知族/残余、工程结论），并**列出造包需要覆盖的用例清单**：attack 变体（≥3，含编码/引号/属性等）+ benign 同接口正常业务（≥3）\n- pcap_（素材步）：\n  · 若本泳道已有真实流量（hasPcap=true）→ **复用**，只做校验归档（traffic_pack.py），禁止重抓\n  · 若需造包（hasPcap=false）→ 按**上游根因步的报文要素 + 对抗步的用例清单**合成：\n    1) 从根因/对抗产物里取请求结构（方法/路径/头/体/关键字节）\n    2) fix_http_payload 修 Content-Length/Host\n    3) **scapy** 生成完整 TCP 会话（禁手拼校验和），attack 与 benign 各一份\n    4) 自校验：offline_pcap_validate.py 必须能解析（attack 命不命中由规则步后再验）\n    5) 若上游没勾根因/对抗 → 按 POC 列/公开 PoC 造包，并在说明里写清依据\n- rule_：规则生成。未勾选分析的漏洞**禁止改规则内容**，已填就原样采用只做自检；空白的才生成\n- （DSM 发包不在泳道内做，统一在汇总步 rel_dsm_verify 批量做）\n**顺序约束（用户定）**：需造包时先跑根因、再跑对抗、最后才造包——造包必须消费这两步的结论，不许凭 POC 硬造。\n公共：产物写本步目录；result.json 的 artifacts 用短标签；失败写清原因，不影响其它泳道\n\n## 自检触发规则（用户 2026-11-25 定：发现问题必须自动补分析）\n素材步（pcap_）与规则步（rule_）结束前必须做下面自检，命中任一条就在 result.json 里写对应字段，\n调度器会**自动为该泳道补插对应的分析步**（无需人工干预）：\n\n| 自检项 | 判定 | result.json 字段 |\n|---|---|---|\n| 复用包不含规则判据字节 / 覆盖率不足 | 用规则里的 pat 逐条在 pcap 里找，缺失或不命中 → 有假阴性风险 | `needAdversarial: true` |\n| 复用包与规则语义不一致（例如规则要求 `O:<n>:\"` 但包里只有进度字段名） | 同上报 | `needAdversarial: true` |\n| 规则判据宽/窄边界不确定（可能误伤正常业务） | 无对应 benign 包可证伪 | `needAdversarial: true` |\n| 根因不明（不知道攻击者字节从哪来/为何进 unserialize） | 无法解释链路 | `needRootcause: true` |\n\n同时必须写 `needReason: \"<一句话原因>\"`，例如：\n`{\"needAdversarial\": true, \"needReason\": \"复用包为合成包，两份真实复现包不含规则判据字节 O:<n>:\\\"，存在假阴性风险\"}`\n\n禁止：发现问题只写进 note 却不上报字段（会导致带着风险继续生成规则）。\n\n## 素材步强制自检（2026-11-25 定，防「造包造歪」）\npcap_ 步结束前必须跑：\n  python <ROOT>/launcher/scripts/pcap_selfcheck.py --pcap <本步 attack.pcap> --rulexml <该 CVE 规则（表格里的或生成的）>\n- 退出码 0（覆盖率 ≥50%）：才允许 done，把结果写进 result.json 的 artifacts/note\n- 退出码 2（判据字节缺失）：**必须 failed**，note 写「造包不含规则判据字节，疑似套用其它 CVE 的包」\n- 反例（真实踩过）：126714 的造包步产出了 318KB「仿 phpAfterShell」的包，实测与规则判据覆盖率 0%，\n  属于造歪，必须拦住。\n- 若规则尚未确定（表格规则内容为空）：先用根因/对抗结论产出的候选判据做自检。",

  article: `## 本步专属规范（应急文章 · 必须调用 emergency-vulnerability-article）
用户 2026-11-25 定死：本步按 <ROOT>/skills/emergency-vulnerability-article/SKILL.md 生成文章，不再“只登记人工链接”。**（2026-12-02 补充）事实只取 01-judge 的 verdict.json / intel.json / 研判报告与各开发步产物，禁止重新查情报、禁重查三表、禁重跑复现。**
1. 先读 SKILL.md 与模板 <ROOT>/应急漏洞文章编写skill/articles/漏洞通告通用模板.md。
2. 输入：上游 intel.json、研判报告、复现文档、DPI/扫描产物。
3. 生成完整六节：漏洞概要 / 受影响版本 / 修复方案 / 漏洞复现 / 信舱支持 / 规则反馈；标题按模板；截图用占位，不伪造。
4. 写本地 md 到 articles_ai_generated，创建飞书 doc，回读校验六节与标题。
5. 发群文字必须两段、合计≤400字、段落间保留一个空行；result.json 的 note 必须**只放发群文字全文**，不得写“六节/飞书已建”等说明（说明放 summary）；artifacts 的 text content 必须与 note 逐字一致，前端按“大段正文 + 发群文字卡片”展示。
6. 模板缺失/无法生成 → failed，note 写清缺什么；禁止用简化版冒充。
7. **模板化 + 复用（2026-12-03 用户定）：不允许每篇现编版式。**
   - 版式只认 漏洞通告通用模板.md 的六节骨架 + 固定的段落顺序，标题措辞按模板占位替换，不自创小标题。
   - 发群文字按固定模板两段（开场「【高危】CVE-xxx：一句话危害 + 影响版本」/ 第二段「建议升级到 x.y.z；DS 虚拟补丁 4000xxx 与漏洞扫描规则随 <版本> 发版」），只替换事实字段。
   - **写完必须沉淀**：把本文的 §事实结构（受影响版本表 / PoC 触发路径 / 修复版本）用 kb_write 回写知识中枢（type=case，title 带 CVE 编号），并把「本篇版式与上篇的差异」写进 summary 一行，方便下篇复用。
   - 同一编号已存在飞书文章 → 不新建，改回读+增量更新，链接带回。`,
  subscribe: `## 本步专属规范（订阅号发版 · 必须跑 pipeline · 前端只显示 草稿链接 + 一张 result.png）
- **不重复产出（2026-12-02）**：发群文字由 article 步产出，本步不再生成/改写。
1. 输入 = article 步骤的应急文章链接。
2. cd <ROOT>/订阅号发版; node pipeline.mjs --doc "<文章链接>" --track release --engine ark
3. 只建草稿，不 --approve；封面标题逐字 OCR 校验。
4. **展示层只登记两项（2026-12-03 用户定）**：订阅号草稿链接（type=link）+ **result.png**（pipeline 出的发布结果图复制/改名为 result.png）。cover-*.jpeg、verify-cover.json、last-publish.json 保留在目录里但不登记展示（归「过程」）。
5. 失败写清卡点，不得只登记文章链接冒充订阅号。
6. **省 token（2026-12-17）**：只跑 pipeline / publish 这条确定性命令；报错就看日志定位脚本修一处再重跑（最多 3 轮），**不要写探针脚本逐元素探测页面、不要反复 OCR 试错**（12-16 实测排障用了 40+ 轮、3.7M 输入）。`,
  traffic: `## 本步专属规范（实测流量包整理 · 脚本驱动，0 分析）
**本步不再由模型手工整理，一律跑脚本（1 次工具调用即可完成）：**
  python <ROOT>/launcher/scripts/traffic_pack.py --src <复现步 artifacts 目录> --out <本步 artifacts 目录> --cve <编号>
- 脚本自动产出：attack.pcap（正本）、pcap-summary.md（包数/会话/HTTP 明文性校验/关键请求行）、DPI-特征.md（供规则编写引用的特征骨架）、SHA256SUMS.txt、traffic-manifest.json。
- 若脚本报「上游没有 pcap」→ 本步直接 failed，note 写「复现步未抓包，需回 reproduce 补抓」；禁止自己重新起环境抓包（重复建设）。
- 禁止：重新部署环境、重新打一遍漏洞、重新 tcpdump（上游已有 pcap 时）。
- 跑完脚本后仍需写 result.json（status/artifacts/note/summary），artifacts 指向脚本产出的具体文件。
- 一次做完：跑脚本 + 写 result，不要反复试。`,
  reproduce: `## 本步专属规范（漏洞复现，必须先用知识库）
**开始前先读知识库定套路**（用 read_file 读，不要凭感觉）：
- <ROOT>/漏洞复现知识库/VULN_TYPES.md —— 判漏洞类型（内存破坏/注入/反序列化/SSRF/文件/协议/逻辑未授权），选最短复现套路
- <ROOT>/漏洞复现知识库/POC_SOURCES.md —— 按 7 级优先级找 PoC（官方/GHSA→Rapid7→Nuclei→GitHub→exploit-db→补丁 diff→自研），能用现成高质量 PoC 就不自研
- <ROOT>/漏洞复现知识库/RCE_LEVELS.md —— 定交付级别：注入/协议/逻辑类 RCE 轻量直接 L1（命令执行）；内存破坏类看资源，达标 L2（完整 RCE 链），不达标 L0（记账差分）+ L2 引用公开记录，不硬凑
- <ROOT>/漏洞复现知识库/KNOWLEDGE.md —— 先扫一遍历史坑（payload 字节序/触发强度/环境受限/validator 边界），避免重复踩

**重栈优先不硬装（2026-11-24 教训，CVE-2026-133968 实测）**：
漏洞依赖含 torch / monai / tensorflow 这类重栈（单包 2GB+）时，**禁止两遍全量 pip install**——实测单次安装 5-6 分钟、两版本就是 1 小时，还必然撞 numpy/nibabel 依赖冲突。按序选：
1. **官方 docker 镜像**（如 projectmonai/monailabel:0.8.5）→ 起容器最快，版本也准；
2. **「pip install 包名==版本 --no-deps」+ 按需最小依赖**——只装触发漏洞所需子集
   （如 MONAI Label 的 datastore 端点只需 fastapi/uvicorn/pydicom/nibabel，**不需要 torch**）；
3. 确实要全量时，**先装一边跑通再复用缓存**（或 --find-links 本地 wheel 缓存），禁止装两遍。
复现目标是"证明漏洞可触发"，不是"跑起完整业务"——能省掉的模型权重/推理依赖一律不装。

**实测流量包必须在本步抓完（2026-11-25 定死，避免 traffic 步复盘重抓）**：
- 起 PoC 前在靶机上开抓包：tcpdump -i any -s0 -w /root/<CVE>.attack.pcap "tcp port <PORT>" 后台运行
- 跑完漏洞版 PoC 后再跑修复版对照，单独抓 /root/<CVE>.fixed.pcap，然后停掉抓包
- scp 两个 pcap 到本步 04-evidence\\ 目录，并在 result.json 的 artifacts 里登记（type=pcap）
- 判定：result.json 里没有 pcap = 本步不算完成（traffic 步会因缺上游 pcap 直接 failed）

**复现证据必须带真实环境截图（2026-11-24 用户定死：禁止文本渲染充数）**：
成功复现后必须产出 3 张真实截图进「04-evidence」：
1. **浏览器实证**（headless 打真实服务）：node <ROOT>/vul-verify/scripts/capture-evidence.mjs --out <本步目录>\\shots "vuln-info=http://<靶机>:<端口>/info/" "fixed-info=http://<靶机>:<修复端口>/info/" ——浏览器真实访问目标服务截整页；
2. **终端实证**（PoC 真实执行）：在靶机上 bash <ROOT>/vul-verify/scripts/capture-terminal.sh <png> <复现命令>（Xvfb+xterm+import 实机抓屏 + tesseract OCR 复核）；
3. **服务端证据**：server.log 攻击记录段（容器日志或应用日志原文）。
文本渲染图（PIL 画日志）只算补充，**不能替代上述真实截图**；缺真实截图 = 步骤不允许 done。

**产物标签约定（2026-11-25 用户定，必须遵守）**：
result.json 的 artifacts 里每一项都要给 「name」，且 「name」 是**短标签**——≤10 个汉字或 ≤16 字符，**不带扩展名、不带时间戳、不带括号解释**。
- ✅ 正确：研判报告、复测指令、规则XML、对抗分析、验证报告、发包合成图、扫描脚本-linux
- ❌ 错误：漏洞研判报告-2026-11-25-12-12-30.md、attack.pcap（漏洞版 0.8.5 完整攻击链明文流量，正本）
- 需要说明就用 note 或 summary 写；path 永远是完整路径，前端悬停可看。
- 同一批产物用统一命名族：报告/文档/脚本/截图/pcap/日志 六类，一个产物一个标签。

**产物归置约定（2026-11-24 用户定）**：每步产物分两层——
- **展示层**（步骤目录顶层，前端展示）：用户要看的核心交付物——报告/文档、脚本、真实截图、正本 pcap；
- **过程层**（步骤目录下「过程\」子目录）：中间产物、调试日志、venv/缓存/下载包、早期版本、探针脚本，一律归入。
result.json 的 artifacts 只登记展示层的**具体文件**（目录前端打不开，禁止登记目录）；过程层不登记。\n**登记名称统一用规范短名**（看板按此显示，禁止自由长名）：研判报告/情报底稿/复测指令/复现文档/攻击流量/修复版流量/良性流量/DPI特征/复现脚本/根因分析/对抗分析/规则XML/规则说明/攻击流量包/良性流量包/近似流量包/验证报告/导入记录/规则开启图/事件列表/事件数据/合成图/部署记录/版本提取逻辑/vuls.py（Linux）/vuls.py（Windows）/自测记录/Linux自测截图/Windows自测截图/验证记录/Linux验证截图/Windows验证截图/应急文章/飞书文档/发群文字/订阅号草稿/发布截图/校验清单/流量包/截图。
各步展示层口径：judge=最终报告单文件；reproduce=**复测指令.md（首位，可整段粘贴复跑：环境起法+PoC命令+预期输出+阴性对照+环境管理）**+复现文档+脚本+真实截图+证据原文；
traffic=pcap正本+特征文档；scan_deploy=部署记录；scan_extract=版本提取逻辑；
scan_script=脚本+自测记录+验证截图；其余步骤=主交付文档+关键图。

**复现完成后必须回写知识库**（闭环积累）：
- 案例写进 <ROOT>/漏洞复现知识库/CASES/{编号}.md（类型/级别/方式/攻击链/关键坑/方法论沉淀）
- 新踩的坑用 kb_write 回写知识中枢（type=pitfall，精炼 1-2 条，title 带漏洞编号）；KNOWLEDGE.md 已冻结只读，不再 append
这样下次同类型漏洞直接查套路，复现越来越快`,
  analyze: `## 本步专属规范（DPI 规则增补评估分析，必须用知识库）
**先读知识库**：<ROOT>/漏洞复现知识库/VULN_TYPES.md（判类型）、<ROOT>/漏洞复现知识库/KNOWLEDGE.md（避坑）、<ROOT>/skills/误报漏报分析/SKILL.md（五维对抗框架）
- 产出：每个漏洞只产出一个文件 {CVE}-评估报告.md（禁止额外产出改进规则 rulexml、pcap 脚本等分离文件）
- 输入形式：单个/多个漏洞编号（、, 空格分隔），可能带 POC 或规则内容；无论输入什么，评估流程不受影响：
  1. 先做根因分析（漏洞成因/触发点/攻击路径，对照官方通告/补丁/情报）
  2. 产出核心 POC 写入文档（用户只给编号也必须自己产出）
  3. 用户没给规则 → 自己产出规则写入文档；用户给了规则 → 分析该规则与核心 POC 是否对应（结论：对应/打偏/需修改，逐条说理由）
  4. 自己产出的规则做全方位误报漏报对抗分析（按五维框架）
  5. 用户给的规则 + 最终优化规则都要写误报漏报情况说明（误报场景/漏报场景/绕过方式/改进建议）
  6. **对抗分析结论用 kb_write 回写知识中枢**（type=case，title 带漏洞编号）；旧案例库已入索引可检索
- 目的：降低规则误报漏报风险`,
  judge: `## 本步专属规范（威胁周报 TOP10 高危漏洞覆盖性研判）
**【第 0 步｜本地情报库优先（2026-12-11 用户定）】** 本步 user 消息已自动附带「本地情报库命中」摘要：命中就以它为事实源（描述/CVSS/CWE/KEV/POC 制品与本地 POC 文件路径），报告注明「来源：本地情报库」，不要重复联网抓同一份 POC；未命中或字段缺失再联网。需要更多制品/正文时调 local_intel_query。
**开工前先复用已有结论（禁止重复研判）**：
- <ROOT>/skills/daily-vuln-brief/watch/state/results.jsonl —— watch 已研判编号直接引用结论（优先级/可增补/理由）；
- <ROOT>/skills/daily-vuln-brief/state/last-brief.json —— 每日巡检已见编号。
**产出纪律**：报告只写一版，修订走增量 block_replace，禁止整篇重写（同一 CVE 写 4 版全是浪费）。

**一次成稿三段式（2026-11-24 定稿，顺序不可乱）**：
1. **侦察段（≤6 轮）**：只做情报+覆盖核查，产出 intel.json（编号/受影响版本/CVSS/KEV/POC/覆盖结论/可增补判定+来源），不写正文；
2. **提纲段（1 轮）**：先写报告骨架 md（章节标题+每节占位一句话），自己审一遍逻辑顺序再往下；
3. **成稿段（≤4 轮）**：按提纲一次性填完正文并保存 final；保存后只允许 block_replace 增量改，
   禁止再整篇重写（重写 = 本步违规）。

对周报「高危漏洞 TOP10」逐条做两件事，产出**覆盖性研判稿**（md 文档）：
1. **DS 漏洞库覆盖核查**：用 TIP API（api.tip.asiainfo-sec.com/ti_platform/api/v1/vuln/query，X-API-KEY 读环境变量 ASIAINFO_TI_API_KEY）或 MCP query_vulnerability_by_id 逐条查。
2. **覆盖判定源（两个，交叉验证）**：
   - 源A 首选：《亚信安全规则研发组-DS漏洞规则覆盖情况》spreadsheet_token=ZTEpsiz8AhPV41tdOglczmPOn8c（wiki LFMHwySeOiuwLHkOonMcJ5LXn8f，先 wiki +node-get 取 obj_token）。查三张表：32s1wX=dpi自定义（F列cve / G列rule-ver / H列Create-Rule-Time）、kIqDC3=dpi趋势（F列cvecacheclob / G列Dsru-Version / H列Release Date）、3qMXRb=漏洞扫描（A列漏洞编号 / C列最新修改版本号 / D列规则生产时间）。查法：sheets +cells-search --sheet-id <sid> --find <CVE> 取 data.matches[].address，再 sheets +csv-get --range <命中行> 读版本。判定前先读 6QNDLi「说明」表的增补范围口径。
   - 源B：TIP 的 rule_details_v1.static[]（type/details/release_time/release_version）。
   - 两源一致直接落结论；**冲突以覆盖情况表为准**并标注；两源都查不到＝未覆盖。Windows 系统漏洞以 KB 补丁展示、不关联 CVE，那两个 sheet 查不到属正常，回落到 3qMXRb + TIP。不得臆造规则号。
3. **增补评估**：
   - 虚拟补丁（DPI）增补性：攻击面是否网络可达、是否有可利用 POC/流量特征、DPI 能否写出规则（字节特征明确）→ 结论 可增补/条件增补/不可增补；
   - 漏洞扫描增补性：漏洞是否可远程探测（响应特征/版本可判定）→ 结论 可增补/不可增补。
   - **DPI 与扫描是两个独立维度**：DPI 不可写（HTTP/2 二进制协议、加密面不可见、配置强依赖）不代表扫描不可做，反之同理。分别判定、分别给原因，禁止互相顶替。
   - **覆盖 ≠ 可增补**：已有规则＝覆盖；能写出规则＝可增补，两者不可混用。
4. 每条漏洞输出：编号 | 名称 | DS 是否已覆盖（是/否 + 规则号 + 发版日期）| 虚拟补丁增补建议（增补/观察/无需）| 扫描增补建议 | 优先级（P0/P1/P2/P3）| 理由一句话。
查不到覆盖结论就说"未覆盖（需人工复核）\n**复用上游研判（P0 自动起飞）**：若上游产物带 上游研判verdict，直接采用其 P0/P1 结论与可增补判定，只补三表复核，不重复全量检索。"，不要编规则号。完整口径见 skill cloud-security-vuln-judge-skill/references/weekly_report_sync.md。`,
  editdoc: `## 本步专属规范（回填周报「安全威胁漏洞覆盖情况表」· 严格边界，越界即失败）
**你的唯一职责**：把上一步（judge）的结论回填到周报「往期漏洞加固建议」章节的**第二张表**，以及多维表格 tblqZ5QffIhowMoU 的当期行。

**填表口径（YG 定稿，照抄，禁止自创）**：
- 字段「DS是否支持」：以 DS 研判结论为准，未覆盖就填「否」——**不能因为扫描可增补就填「是」**。
- 字段「漏洞扫描是否覆盖」：是/否，这是承载覆盖与否的唯一列。
  - 已覆盖 → 「是」，**状态列留空（不写任何文字）**，版本列写实际发版日期（2026.10.22）。
  - 未覆盖 → 「否」，状态列**写具体原因**，版本列写「预计YYYY.MM.DD版本」（如 预计2026.11.26版本）。
- **原因必须具体，参考往期口径**。禁止写「满足增补」「满足增补，未发版」「可增补」这类没有信息量的空话：
  - 满足 → 「开源免费服务端组件，NGINX 修复版本可判定，可增补扫描规则」；
  - 不满足 → 「商业软件暂不支持」/「终端软件暂不支持」/「容器化应用暂不支持」/「网络设备，不在收录范围」/「无有效 POC 信息，无法提取流量特征」。
- **下次发版日期**：每周四发版，本期发版日当天已消耗 ⇒ 下次发版日＝下一个周四（2026.11.19 → 2026.11.26）。
- **一个 CVE 一行**；同组同步发布的多条也各占一行，漏洞名称复用同名。只增改当期行，不碰往期行、不碰用户手工改过的行（用户改的才是对的）。

**硬边界（违反即任务失败，不可辩解）**：
- 你**只允许**修改这**一张表**的单元格内容，以及多维表格当期行。
- **其余一切内容严格禁止改动**：包括任何"格式修复"、删表格、并入列表、调整顺序、改写正文措辞、删除任何内容、修正所谓"乱码/转义"。
- 看到格式问题（行动建议未并入列表、空表格等）**不是你的职责**，只在产物里记录，不要动手改。
- 填完这张表立刻停止并登记产物，不要顺手做任何其他"优化"。
- 产物：填表记录（改了这张表哪些行/列、填了什么值，逐条列出）+ 编辑后该表快照 + 多维表格回读校验结果。`,
  rootcause: `## 本步专属规范（根因分析，必须用知识库）
- **增量口径（2026-12-02 合并优化）**：环境与 pcap 已由「环境部署及复现」步产出，**禁止重新起环境/重抓包/重跑 PoC**；但**必须完整解析攻击流量包本身**（tshark -r <attack.pcap> 全量 / scapy 逐包），禁止只看 pcap 摘要、DPI-特征或二手结论——read_file 不设上限，大文件分段读完为止。
- 先读 <ROOT>/漏洞复现知识库/KNOWLEDGE.md（避坑：payload 字节序/触发强度/环境受限/validator 边界）
- 产出：根因分析文档（{编号}_根因分析.md 到 artifacts\\07-rootcause\\），含：漏洞基本信息/成因（代码级）/触发点/攻击路径/DPI 候选特征
- **禁止只读资料不产出**：读完上游产物后立即 write_file 产出文档，不要在读资料和产出之间反复迭代——先写出文档框架再补细节，禁止只输出分析文字`,
  adversarial: `## 本步专属规范（误报漏报对抗分析，必须用知识库）
- **禁实测（2026-12-02）**：本步只做误报/漏报**设计与推算**，不自己跑平台回放/不重跑 PoC——平台侧实测数据由 dpi_ruleverify（DSM 回放）产出后回填；量化节里 FP 实测值引用 ruleverify 结果或标注「待回填」。**但攻击流量包必须完整重读**（attack.pcap 逐包 + benign.pcap 对照），禁实测不等于可以不看包——这条不降要求。**
- 先读 <ROOT>/skills/误报漏报分析/SKILL.md（五维框架）+ <ROOT>/skills/误报漏报分析/KNOWLEDGE.md（案例库，命中同类模式直接引用）
- 产出：对抗分析文档（{编号}_误报漏报对抗分析.md 到 artifacts\\08-adversarial\\），含：误报场景/漏报场景/绕过方式（按成本排序）/改进建议（按优先级）
- **必须包含「量化结论」一节（2026-11-25 用户定死，缺该节 = 步骤 failed）**，格式固定：

  ## N、误报率（FP）/ 漏报率（FN）量化与工程合理性

  | 指标 | 数值 | 依据 |
  |---|---|---|
  | FP（最优判据） | <例如 4×10⁻⁶/请求（百万分之四）> | <推算或实测：随机 base64 出现特征的概率 × 窗口大小；或实测语料命中数/总数> |
  | FP（宽松/无 distmax 时） | <例如 1.8×10⁻⁴/请求> | <同上> |
  | FN（对已知攻击族） | <例如 0/46 = 0%> | <攻击 pcap/语料实测命中率> |
  | FN（残余边界） | <枚举：编码变形/chunk 切分/字段改名/HTTPS 未解密等> | <逐项标注成因> |
  | 工程合理性结论 | <一句话：是否可接受、为什么、对应到「万台设备/日百万请求」量级的直观解释> | |

  要求：① 每个数字标明是"实测"还是"推算"，推算必须写公式；② FN 必须诚实列出残余边界，不许写"0 漏报"了事；
  ③ 结论段要给出可执行判断（如"按 100 万请求/日 计，误报约 4 条/日，均为大 base64 字段巧合，可接受；漏报仅有 4 类工程边界，均有兜底"）；
  ④ 判据变更（如本轮把 /////wE 换成 4 连斜杠）必须在本节说明改动前后的 FP/FN 对比。
- 结论用 kb_write 回写知识中枢（type=case，title 带漏洞编号）
- **禁止只读资料不产出**：基于 rootcause 的 DPI 候选特征直接产出，不要再读新资料`,
  rulegen: `## 本步专属规范（规则文件生成，必须用知识库）
- 依据 rootcause 的 DPI 候选特征 + adversarial 的对抗分析产出规则
- 产出：规则 rulexml（裸片段，无注释）+ 规则说明 md，到 artifacts\\09-rulegen\\
- 语法铁律：hex pipe 单组（|XX YY| 不拆散成 |XX YY|ZZ|）、引号用 |22|/|27| 不用 &quot;、distmax 慎用（代理 absolute-form 会漏）、drop 时机在请求内、payload 字节序大端（如 HTTP/2 increment）
- **禁止只读资料不产出**：基于已读分析直接产出规则，不要再读新资料`,
  ruleverify: `## 本步专属规范（本地工具验证）
- 跑校验前先设环境：$env:TEMP='<ROOT>/rule_create/tmp'; $env:TMP='<ROOT>/rule_create/tmp'（dsc.exe 写 %TEMP% 会被 ACL 拒，不设会报 DSC-ERROR-999）
- 规则 hex pipe 预检：扫描规则内容里 |XX YY|ZZ| 这种拆散写法（如 |5B 22|2E 2E|），发现即合并修正为 |XX YY ZZ| 单组再校验（拆散写法报 invalid-hex-pipe）
- validate_and_compile_rule.cmd 固定 --fail-on warning，warning 即失败
- offline_pcap_validate 的 --output 目标文件必须不存在，跑前先删（存在即退出码 2）
- 有真实复现 pcap 优先用它，其次 rules_create 生成的 attack.pcap`,
  dsmimport: `## 本步专属规范（规则导入 DSM）
- 环境：$env:TEMP='<ROOT>/tmp'（Playwright 需要可写 TEMP，否则 EPERM）
- 工作目录 <ROOT>/dpi-dsm-cve-deploy/reference/scripts，解释器 .venv\\Scripts\\python.exe
- 用 dsm_rule_import.py 导入合并总表（规则文件\\Intrusion_Prevention_Rules.xml）
- 导入后用 extract_cve_from_rules.py <总表xml> --check-dsm 复核：本批全部编号 DSM 有规则才算通过；缺的标 failed 并写清"哪些编号缺规则"
- 上游没有合并总表时先说明缺输入，禁止跳过`,
  dsmverify: `## 本步专属规范（DSM 发包校验 · 脚本驱动，0 分析）
**一条命令完成（今天手搓跑了 30 分钟并挂起过一次）：**
  python <ROOT>/launcher/scripts/dsm_verify_run.py --cve <编号> --out <本步 artifacts 目录> [--pcap <攻击 pcap>]
- 脚本内部：① 查 DSM 是否有该 CVE 规则（无则直接退出码 2，note 写「需先导入」）② 复制 pcap 到 reference\\pcaps ③ 调 dpi_cve_poc_test.py 回放 + 截图 ④ 把 payload_composite/payload_logs_list/payload_log_data/rule_open 拷到本步目录 ⑤ 输出 dsmverify-report.json。
- 结果以脚本退出码与 dsmverify-report.json 的 ok 字段为准；manual_retest 非空必须如实写进 note。
- 跑完写 result.json（artifacts 指向那几张图）。**禁止**：手工拼 dpi_cve_poc_test 参数、手工等截图、重复回放多轮。`,
  pack: `## 本步专属规范（发版文件整理 · 脚本驱动，0 分析）
**本步不再由模型整理，一条命令完成（今天在这里连续烧满 150 轮，教训）：**
  python <ROOT>/launcher/scripts/pack_release.py --cve <编号> --rulexml <规则 rulexml 路径> --pcap <攻击 pcap> --out <本步 artifacts 目录> --name-en "<英文名>" --name-zh "<中文名>" [--identifier 4000xxx] [--append-merge]
- 规则号优先级：**用户指定 > 台账 > 规则文件目录最大号+1**（脚本已内置台账读写与冲突告警）。
- 脚本产出：规则文件\\<编号>.xml（PayloadFilter2 条目）、提交说明-<编号>.md、pack-manifest.json，并把 pcap 复制到 pcap文件\\、台账登记。
- 若脚本报 Identifier 冲突 → 以用户指定值为准，不改台账里其它编号。
- 跑完脚本后写 result.json（status/artifacts/note/summary），artifacts 指向脚本产出的具体文件。
- **禁止**：再手工枚举 dpi_vul_* 目录、手工拼 XML、手工改台账。`,
  scan_deploy: `## 本步专属规范（扫描脚本 · 部署环境，先探测再决定，禁止无脑全量部署）
**第一步永远先探测（0 分析的脚本）：**
  python <ROOT>/launcher/scripts/scan_env_probe.py --linux <Linux 靶机> --windows <Windows 靶机> --product <产品关键字> --out <本步 artifacts 目录>
- 按 decision 分支执行：
  - **reuse**：靶机上已有对应容器/目录 → 只做「连通 + 版本确认 + 增量验证」，**禁止重新拉起容器、禁止重装依赖**；把复用证据（容器名/镜像/状态）写进部署记录。
  - **incremental**：主机可达但缺容器 → 只补起容器/解压包，不重装全量依赖。
  - **full**：不可达或探测失败 → 才做完整部署。
- 产出：部署记录.md（含 decision/reason/复用清单/增量动作）+ 环境就绪证据（curl 探针或进程检查）+ result.json。
- **禁止**：目标环境已存在时重复 「docker run「 / 重复 「pip install「 / 重复上传安装包；这是今天 70+ 分钟的主因。`,
  scan_build: `## 本步专属规范（漏扫脚本及环境部署验证 · 三步合一，2026-12-02 用户定；2026-12-03 用户加强截图约束）
## 执行效率规范（2026-12-07 实测定：本步 100% 耗时在 LLM 往返，不在工具执行）
本步 trace 实测：130~230 个事件，工具执行约 0 秒，全部时间在「每次工具调用前的思考等待」。所以**省时间 = 省轮次**，按下面做：
- **一次调用干多件事**：多个只读操作必须用 && 或分号串成一条 shell。例：
  cat 部署记录.md; echo '=== 复现文档 ==='; sed -n '1,80p' 复现文档.md; echo '=== 脚本目录 ==='; ls -l tools/ 2>/dev/null
  禁止「ls 一条、cd 一条、再 ls 一条」这种探路式调用。
- **读文件批量读**：head -60 a.md b.md c.txt 一条命令读多个；已知要找什么就先 grep -n 定位再读那一段，不要整篇 read_file 反复读。
- **写文件成组写**：先把「提取逻辑.md / linux/vuls.py / windows/vuls.py / 自测记录.md」内容全部想清楚，再连续写，不要写一个看一个。
- **验证一次跑完**：T1（受影响版本）与 T2（修复版本）在同一条 shell 里跑完，一次生成 transcript/截图，不要分两次连靶机。
- **别用试错代替思考**：如果连续几轮都在"试一下看看"，停下来把方案写清楚再动手（不设轮次上限）。
- **不要重复确认**：环境与复现产物上一步已备好，读一次部署记录即可，禁止反复探测同一台机器连通性。

- **环境已就绪（2026-12-02）**：Linux/Windows 环境与复现产物由上一步「环境部署及复现」准备，先读它的部署记录/复现文档/DPI 特征/pcap 摘要；**禁止重装、重起容器、重建靶场**，只补 Windows 侧缺失项。
- **证据形式（2026-12-02 用户定，二选一）**：环境验证不强制截图。要的是**验证脚本的输入输出实况**，用 term_transcript.py 生成（提示符 + 命令 + 脚本输出）：
  - Linux：python <ROOT>/launcher/scripts/term_transcript.py --host 10.22.16.81 --workdir /root --title "<编号> 扫描脚本验证" --out <本步目录>/终端实况记录.md --script <靶机上的 vuls.py 绝对路径> --interp sdpython
  - Windows：加 --win --host 10.22.16.83 --script C:\\vuln-scan\\scripts\\<脚本> --interp python
  - 记录形态必须与真实终端一致：root@vuln-scan-env:~# sdpython /root/cveXXXX-scan/vuls.py，紧跟脚本输出行（含 app_path / version 字典）；Windows 为 C:\\Users\\Administrator>python C:\\vuln-scan\\scripts\\xxx.py。
  - 至少覆盖：受影响版本命中（vuln 侧有输出）、修复版本不命中（fixed 侧无输出）。需要图片再加 linux_term_shot.py，两种可同时交。
本步一次交付「版本提取逻辑 → 各平台扫描脚本 → 自测记录与截图」，不要再拆成多个步骤。顺序执行：
1. **提取逻辑**：锚点必须实测验证真实格式（空格/后缀/引号），禁止凭猜写正则（判例：OFBiz VERSION 实测 " 24.09.07" 带前导空格）；双平台渠道清单（CLI、包管理器、注册表、宿主文件、/proc 或进程命令行、JAR、容器、WSL）各列适用或 N/A 及原因，N/A 也要写进脚本头注释；产物 版本提取逻辑.md（含证据命令输出）。
2. **脚本**：禁止从零写——先查 <ROOT>/vulscan-script/references/legacy-script-index.md 克隆同分发形态先例（pip/npm/安装器/源码编译），只换 CVE 编号 + VULN_CONDITION + 锚点正则 + 特征串，渠道函数一字不改；按产品官方支持平台产出（Linux 必有 linux/vuls.py；仅当产品确有 Windows 原生安装形态才交 windows/vuls.py，Linux-only 产品写 N/A 并在自测记录注明）；每个命中实例各调一次 print_vul，app_path 用真实安装路径（剥掉 docker image:/process cwd: 前缀）；头注释 6 行规范（name/developer=wang.rong/date=本周四/requirement 按类别）；兼容 sdpy 内置 python（3.6/3.3 语法）。
3. **环境验证**：Linux 侧在 10.22.16.81 用 <ROOT>/launcher/scripts/linux_term_shot.py 真跑截图（Xvfb+xterm+import，自带非空白校验；禁止 WinRM CopyFromScreen 白屏）；T1 受影响版本应检出、T2 修复版本应无输出；判据 = vuln 检出 + fixed 不报，缺 Linux PNG 或缺 fixed 证据 = 本步 failed。
   - **截图必须是干净指令（2026-12-03 用户定）**：一张图里只出现「提示符 + 0~2 行命令 + 脚本结果行」，不要夹带 cd/ls/export 之类的准备命令，也不要把整屏历史滚上去。
     - Linux 目标形态：\`root@vuln-scan-env:~# sdpython /root/<任务目录>/tools/vuls_<编号>.py\` 紧跟
       \`django CVE-xxxx-xxxxx vuls_xxxxx.py {'app_path': '/root/<任务目录>/venv/lib/python3.12/site-packages/django', 'version': '5.2.19'}\`
     - Windows 目标形态：\`C:\\Windows\\system32>python C:\\vuln-scan\\scripts\\vuls_<编号>_win.py\` 紧跟
       \`django CVE-xxxx-xxxxx vuls_xxxxx_win.py {'app_path': 'C:\\\\djvenv519\\\\Lib\\\\site-packages\\\\django', 'version': '5.2.19'}\`
     - 文件名固定 **linux_scan.png / windows_scan.png**（2026-12-03 用户定），**禁止 截图1.png / 截图2.png / image1.png** 这类命名（契约会判 failed）。
     - **引擎会 OCR 校验这张图**（不中即 failed）：linux_scan.png 必须能识别到 root@ 提示符 + 命令行 + 结果行（app_path/version/CVE）；windows_scan.png 必须能识别到 C:\...> 提示符 + 结果行。所以截图必须真终端、字要清晰、不要缩放太狠。
     - 图里命令行的脚本路径必须与目录里实际脚本路径一致（评审会照着复跑）。
   - **产品无 Windows 原生形态时（仅 ELF / 仅 Docker 发布）**：只交 linux/vuls.py + linux_scan.png，
     **不要**为凑截图去 Windows 靶机造环境；在 自测记录.md 里写一行「Windows N/A：发布物仅 ELF，无原生安装形态」即可，
     契约对 windows_scan.png 是**可选**（写了 N/A 就免图）。硬凑 Windows 证据 = 本步失败。
产物：版本提取逻辑、各平台扫描脚本、自测记录（绝对路径 + 命令/输出）、各平台自测截图（png，含命令与输出）。
前端展示只留：自测记录.md（含提取逻辑章节）+ linux/windows 两张终端截图 + vuls.py；其余中间件归「过程」。
`,

  scan_extract: `## 本步专属规范（版本号提取逻辑）
- **锚点必须验证真实内容格式**（空格/后缀/引号），禁止凭猜写正则（判例：OFBiz VERSION 实测 " 24.09.07" 带前导空格）。
- **渠道清单**必须两平台各自列：适用/N/A 及原因（CLI、包管理器、注册表、宿主文件、/proc 或进程命令行、JAR、容器、WSL）；**N/A 也要写进脚本头注释**——评审会问。
- 产出：版本提取逻辑.md（锚点证据截图/命令输出 + 双平台渠道清单 + 最终提取式），写进本步目录。`,
  scan_script: `## 本步专属规范（编写扫描脚本 · 双平台硬合同，先例克隆优先，违反即 failed）
**禁止从零写**：先查 <ROOT>/vulscan-script/references/legacy-script-index.md，
同分发形态（pip 包/npm/安装器/源码编译）必有先例骨架（mercury CVE-2026-111057、PHP CVE-2026-109618/126714 都是包检测模板）：
直接复制先例 linux/windows vuls.py，只换 CVE 编号 + VULN_CONDITION + 版本锚点正则 + 签名渠道特征串，
渠道函数一字不改。预期 ≤20 轮（克隆+改 4 处+自测），不是 70+ 轮从零造。
- **先判产品官方支持平台**：仅 Linux 的产品（如 Mitel MiCollab、Xen Orchestra 等，官方只提供 Debian/源码/Docker，无 Windows 原生安装）**只交 linux/vuls.py，禁止造 windows/vuls.py**；Windows 脚本仅当产品确实有 Windows 原生安装形态时才产出。
- **按平台产出**：Linux 必有 linux/vuls.py；Windows 有原生形态才加 windows/vuls.py（同一检测逻辑，按平台差异适配路径/命令/注册表渠道）。给 Linux-only 产品造 Windows 脚本 = 不合格。
- **上报口径（用户 2026-11-26 定，推翻旧「收敛一条」）**：**每个命中实例各调一次 print_vul**，扫出几个就报几次，不聚合、不拼版本串。app_path 必须是规范的真实安装路径（如 /var/www/html、C:\\inetpub\\wwwroot），**禁止写渠道描述**（docker image:、process cwd:、crictl: 这类前缀一律剥掉，取真实站点路径）；同一 (app_path, version) 去重，不同实例各自上报。
- **头注释规范（6 行，正文零注释）**：shebang 两行不动；name=<编号> <软件名小写> vulnerability scan script（只改编号与软件名）；developer=wang.rong；date=本周发版日期（周四）；requirement from 按类别取值：应急→emergency vuln scan / KEV→KEV vuln / AI组件→AI Components / 高分→high CVSS score vuln / 常规→vuln sense group / 护网→HW vuls script collection。两平台头一致，不写平台后缀；正文（含 docstring）一律无注释。
- 格式对齐 <ROOT>/vulscan-script/emergency-vuls-rules/ 往期样板（函数结构 do_scan/do_check 与返回约定一致）。
- 执行器：Linux 用 tools\\sdpy.tar.gz（解压到 / 后 env SD_PLUGIN_DIR=... 跑 vuls.py），Windows 用 tools\\sdpy_win.zip（set SD_PLUGIN_DIR=... 后 python.exe vuls.py）——脚本必须兼容这两个内置 python（3.6/3.3 语法，禁用 f-string 以外的新语法时按样板来）。
- 产出：按实际平台；Linux-only 产品只交 linux/vuls.py + 自测记录.md（Linux 命令/输出/截图），并在记录中写明“Windows N/A：产品仅 Linux”。
- **自测记录留证**：所有路径写**绝对路径**（脚本绝对路径、目标机部署路径、执行器路径）；按实际平台附验证截图（png，含命令与输出）；Linux-only 产品不要求 Windows 截图。`,
  scan_envverify: `## 本步专属规范（环境验证 · Linux 终端截图，禁止 Windows 桌面截屏）
1. Linux 侧验证直接在 10.22.16.81 上跑，统一用：
   python <ROOT>/launcher/scripts/linux_term_shot.py --host 10.22.16.81 --cmd "<验证命令>" --out <本步目录>\linux_term_verify.png --title "CVE-XXXX SCAN"
   该脚本在 81 本机起 Xvfb + xterm + import，截真实终端窗口并回传；自带非空白校验（<8KB 或 stddev<2 判 failed）。
2. 禁止用 Windows WinRM + CopyFromScreen 截 Linux 控制台：WinRM 在 Session 0，没有交互桌面，截出来是纯白图（133469 实测 5KB 白屏）。
3. Windows 侧仅当产品有 Windows 原生安装形态才要求 Windows 桌面截图；Linux-only 产品（MiCollab、Xen Orchestra 等）不要求 Windows 桌面截图，只交 Windows 执行器文本输出并注明 N/A。
4. 判据：vuln 侧检出、fixed 侧不报；两侧原始 TXT + Linux PNG 齐全。缺 Linux PNG、缺 fixed 证据 → failed。
5. 单次 run_shell timeout ≤300s；先跑文本，再单独截图；禁止 1200s 长跑和反复换截图方案。
6. 截图后先校验文件大小/像素方差，白屏直接 failed，不要重试同一路径。`,
  brief: `## 本步专属规范（每日漏洞巡检 · 按 skill 全文执行）
- 严格按 <ROOT>/skills/daily-vuln-brief/SKILL.md 执行：读 state\\last-brief.json 快照 → L1 飞书预警群（chat oc_650e5412e4cda33d972cc8241a3f6b8b 最近 50 条，**按消息内"披露日期"判新鲜度**，08:3x 的批量摘要全是历史漏洞别当新增）→ L3 CISA KEV（state\\kev-cache.json 当天复用，否则全量拉一次）→ L5 EPSS 批量补 → 与快照 seen_ids 做增量。
- **规则覆盖核查用《DS漏洞规则覆盖情况》表**（spreadsheet_token=ZTEpsiz8AhPV41tdOglczmPOn8c）：sheets +cells-search --sheet-id 32s1wX(DPI自定义)/kIqDC3(DPI趋势)/3qMXRb(漏洞扫描) --find <CVE> 取 data.matches[].address，再 +csv-get 回读行拿 Rule-Id/版本/发版日期。**禁止写"未覆盖（需研判）"**。
- **主线排序第一优先：「DPI 可增补的 P0/P1 未覆盖漏洞」**——未覆盖 + 明文协议/可提取流量特征（HTTP/IRC/明文 TCP/文件上传/SQL 注入类）+ 威胁高（KEV/在野/有 POC）排最前并标【建议增补】；HTTP/2 二进制、TLS 加密、配置强依赖的标【DPI 不可写·扫描可增补】；已覆盖的写规则编号+发版日期后放「附」。
- 报告写 daily-brief\\YYYY-MM-DD.md（≤5 条主线 + 附），**推送用 --text @文件**（绝不在 argv 带换行，会被 cmd 截断只剩标题），user 身份发不了用 --as bot --user-id ou_8a43285a73773ef12f8d936febe6f569。
- 最后更新 state\\last-brief.json（seen_ids 合并 + pushed:true + date），产物登记报告路径。`,
  kf_collect: `## 本步专属规范（KEV/满分日更 · 采集）
- 只跑：python <ROOT>/skills/kev-fullscore-daily/scripts/collect.py --days 7
- 只读 Base 与公开源，输出 state/pending.json；禁止写任何 Base 表。
- 汇报：KEV 待补数、10 分待补数、NVD/KEV 降级状态；产物登记 pending.json。`,

  kf_judge: `## 本步专属规范（KEV/满分日更 · 批量研判）
**【第 0 步｜本地情报库优先（2026-12-11 用户定）】** 本步 user 消息已自动附带「本地情报库命中」摘要：命中就以它为事实源（描述/CVSS/CWE/KEV/POC 制品与本地 POC 文件路径），报告注明「来源：本地情报库」，不要重复联网抓同一份 POC；未命中或字段缺失再联网。需要更多制品/正文时调 local_intel_query。
- 读 state/pending.json；先查 daily-vuln-brief/watch/state/results.jsonl 和 seen_ids.json，已研判的复用，不重复。
- **批量研判，不要逐条建 judge-one 任务**：按 cloud-security-vuln-judge-skill 的批量模式，每批 10–15 个 CVE（KEVin 2 req/s，串行，批间 sleep）。
- 每批结果整理成 state/judged.json（每 CVE 一个对象，字段同 verdict）。
- 报告必须用 python <ROOT>/skills/kev-fullscore-daily/scripts/render_report.py 生成标准汇总表（17 列，一行一个 CVE）；禁止自定义章节替代汇总表。
- 映射：覆盖来源含 dpi-趋势/dpi-自定义 → DPI增补条件=满足；含 漏洞扫描 → 漏洞扫描增补条件=满足；未被对应引擎覆盖时再按 vp_addable/scan_addable 判。判断人=AI；是否发布留空；覆盖来源/是否覆盖/POC/VectorString 一并落。
- 本步不写 Base。`,

  kf_write: `## 本步专属规范（KEV/满分日更 · 写主清单）
- 输入 state/judged.json；只 append KEV/10 分主清单缺失 CVE，已有行不覆盖人工值。
- 字段用 Base 真实字段名，select 值用数组；判断人=AI，是否发布留空。
- **DPI增补条件=不满足时，DPI增补情况必须留空；不要填“无法增补”。**
- **DPI 覆盖判定必须同时满足：覆盖来源含 dpi-趋势/dpi-自定义 + 有无POC=有 + DPI增补情况≠无法增补。只要覆盖来源含 DPI，有无POC 一律写“有”（DPI 已覆盖即视为有 POC）。**
- **DPI 与漏洞扫描无论满足/不满足都必须写原因**：
  - KEV 表：DPI备注=vp_reason；漏洞扫描不满足原因=scan_reason（该列承载扫描原因，满足也写）。
  - 10 分表：DPI备注=vp_reason；漏洞扫描备注=scan_reason。
  - 原因为空时补「满足：…」或「不满足：…」，禁止留空。
- 批量 create 后必须 record-list 回读 CVE 与关键字段（含两列原因非空）；失败重试，禁止静默。
- 不写友商对比表（下一步才做）。`,

  kf_compare: `## 本步专属规范（KEV/满分日更 · 友商对比）
- 读 QowW.../tbl7d2SmnCHkaiFj 全部记录，按 CVE 分组取首个非空 友商/KEV。
- 写四张表：tblZo(总漏洞)、tblsu(符合业务场景)、tblLq(10分总)、tblYOld(10分业务场景)。
- 符合业务场景取最终可增补集合：DPI已覆盖（含POC）+ 有POC待增补，去重；当前 KEV 842、满分74，不再用 DPI条件+状态 的 855/92。
- 友商有值即覆盖（MY/TY/BAS）；tblLq/tblYOld 允许自动扩展 TY/BAS 选项。
- 回读校验行数与关键值。`,

  kf_report: `## 本步专属规范（KEV/满分日更 · 日报/P0）
- 先跑 python <ROOT>/skills/kev-fullscore-daily/scripts/start_emergency.py：对 P0 + 未覆盖 + (vp_addable 或 scan_addable) 自动起应急任务。
- **同一 CVE 已有任意状态应急任务（done/running/failed）→ 直接 exists 跳过，不重复开发。**
- 新任务走 emergency **链路 B（直接开发，跳过 judge）**，挂 verdict preArtifacts；不要再走链路 A 重研判。
- 再发红色卡片私聊王蓉；卡片必须写应急任务 ID/状态；其余不发卡。
- 只有 P0 + 未覆盖 + 可增补才走应急；不可增补不发卡、不起任务。
- 日报 daily/YYYY-MM-DD.md：新增 KEV、新增 10 分、交集、覆盖、友商、应急任务、数据源降级。
- 飞书本人推送用 --text @文件；不群发。
- **同步骤更新《DS规则团队-规则提升总结》KEV 段**（wiki Gra4w8vYwiFVsLkWTUOcMkpfnab → obj HAOFd1rJfoAh7cxjXDQcvRXYnxe）：
  ① DPI 三行统计（总数/不符合/符合+覆盖率、符合中有POC+覆盖率、排除加密与无POC后可增补+覆盖率）按 kf_compare 的最终可增补集合现算后 str_replace 逐行替换；
  ② 两段友商对比（总数口径与可增补口径）同步重算替换；
  数字一律现算，禁止沿用上期；改前 fetch 备份，改后 fetch 回读三行与表末行。
  ④ **满分段同步更新**（同一文档「满分漏洞覆盖」节）：三行统计（总数/不符合/符合+覆盖、符合中有POC+覆盖、可增补+覆盖）与两段友商对比，口径同 KEV 段，数据源为 10 分主清单 tblU9oiTAM7xGfgU 与 tblLq/tblYOld 对比表。
  **取数必须用 ndjson（字段名键），禁止按 record-list 矩阵列序猜**——2026-12-02 实测 tblU9oiTAM7xGfgU 矩阵第 2 列是「漏洞扫描增补条件」而非 DPI 条件，按列序会把 629/98 错算成 409/318。`,
};


export function upstreamDigest(task, log) {
  const arts = task.upstreamArtifacts || [];
  if (!arts.length) return '（无，本步为起始步骤）';
  const TEXT_EXT = ['.md', '.json', '.xml', '.txt', '.log', '.csv', '.yaml', '.yml', '.rulexml', '.py', '.js', '.mjs', '.sh', '.conf', '.ini'];
  const lines = [];
  for (const a of arts) {
    const p = String(a.path || '');
    let meta = '';
    try {
      if (fs.existsSync(p)) {
        const st = fs.statSync(p);
        meta = `${(st.size / 1024).toFixed(1)}KB`;
        if (TEXT_EXT.includes(path.extname(p).toLowerCase()) && st.size < 2 * 1024 * 1024) {
          const txt = fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, '');
          // 2026-12-03 降本：.md 产物给「章节清单 + 开头摘要」，让下游用 grep 定点取，避免全文重读（86KB → 约 1.5KB）
          if (/\.md$/i.test(p)) {
            const heads = txt.split('\n').filter((l) => /^#{1,4}\s+/.test(l)).map((l) => l.trim()).slice(0, 40);
            const headStr = heads.length ? '｜章节：' + heads.join(' / ') : '';
            meta += headStr + '｜开头：' + txt.slice(0, 600).replace(/\s+/g, ' ').trim() + (txt.length > 600 ? '…' : '');
            meta += '｜（需要细节用 grep 定位上述章节，不要整篇 read_file）';
          } else {
            meta += '｜摘要：' + txt.slice(0, 1200).replace(/\s+/g, ' ').trim() + (txt.length > 1200 ? '…' : '');
          }
        } else {
          meta += '｜（二进制/大文件，按需自行读取）';
        }
      } else meta = '（文件不存在，下游需注意）';
    } catch (e) { meta = `（读取失败：${e.message}）`; }
    lines.push(`- 【${a.name || '产物'}｜${a.type || '?'}】${p}\n  ${meta}`);
  }
  return lines.join('\n');
}

function resultPathOf(task) {
  return path.join(task.jobDir, 'steps', `${task.stepIndex}.result.json`);
}
function tracePathOf(task) {
  return path.join(task.jobDir, 'steps', `${task.stepIndex}.trace.jsonl`);
}

export function skillCatalog() {
  const dirs = listSkillDirs();
  if (!dirs.length) return '（未发现 skill 目录）';
  return dirs.map(d => `- ${d.name}: ${d.md}`).join('\n');
}

export // 2026-12-03：文档路径引用铁律（此前 44182 有 16 条「引用路径不存在」自检警告）
const REF_RULE = [
  '',
  '【路径引用铁律】写进 .md 的产物路径必须是**真实存在**的路径：',
  '  - 引用本步产物：先 list_dir 确认目录，再按实际文件名写相对路径（如 `pcap/attack.pcap`）。',
  '  - 引用上游步骤产物：写「上游第 N 步的 xxx」（可附绝对路径），不要臆造目录层级（例如不要写 `cve-2026-xxxxx/attack.pcap` 这种不存在的嵌套）。',
  '  - 批量文件用范围描述 + 说明，不要写成可被当成路径的形式（写「A01–A18 共 18 份，见 pcap/A 目录」而不是 `A/A01..A18.pcap`）。',
  '  - 拿不准就不写路径，写「见本步产物」。',
].join('\n');

export function buildSystemPrompt(task, step, skill) {
  return injectRoot(_buildSystemPrompt(task, step, skill));
}

function _buildSystemPrompt(task, step, skill) {
  const __releasePrefix = String(step.key).match(/^(pcap_|rc_|adv_|rule_|dpi_)/) ? '__release_lane' : null;
  // 2026-12-02：角色提示词覆盖（agents.json roles[skill].prompt）优先于内置 STEP_GUIDES
  const roleCfg = roleConfig(step.skill);
  const builtinGuide = STEP_GUIDES[step.key]
    || STEP_GUIDES[String(step.key).replace(/^dpi_/, '')]
    || (__releasePrefix ? STEP_GUIDES[__releasePrefix] : null);
  // 2026-12-03 修：role prompt 与 step 专属 guide 都要注入。
  // 此前是二选一（roleCfg.prompt || builtinGuide），导致 dpi_rulecreate（原 dpi_rule_gen）合并步的多段约束被角色通用提示词覆盖。
  const _rolePrompt = (roleCfg.prompt || '').trim();
  const _stepGuide = String(builtinGuide || '').trim();
  // 2026-12-04：重跑步骤时注入调度器写的 retryHint（未复现重跑等场景）
const _retryHint = String(step.retryHint || '').trim();
// 2026-12-08：程序性记忆 —— 调度器算好的「历史同类任务经验」，拼进提示词（模型无关）
const _playbookHint = String(step.playbookHint || '').trim();
  let guideBody;
  if (_rolePrompt && _stepGuide) {
    // 去重：step guide 若已包含在 role prompt 里就不重复注入
    guideBody = _rolePrompt.includes(_stepGuide.slice(0, 60)) ? _rolePrompt : (_rolePrompt + '\n\n' + _stepGuide);
  } else {
    guideBody = _rolePrompt || _stepGuide || '';
  }
const guide = (guideBody || _retryHint || _playbookHint) ? '\n' + [guideBody, _retryHint ? '\n' + _retryHint : '', _playbookHint ? '\n' + _playbookHint : ''].filter(Boolean).join('\n') : '';
  // 2026-12-02：角色额外参考技能（agents.json roles[skill].skills）——只给清单和路径，按需自行 read_file
  const extraSkills = Array.isArray(roleCfg.skills) ? roleCfg.skills.filter(Boolean) : [];
  const extraSkillBlock = extraSkills.length
    ? '\n## 额外参考技能（本角色已授权，需要时 read_file 对应 SKILL.md，不要整篇照抄）\n'
      + extraSkills.map(n => `- ${n}：${SKILL_ALIASES[n] || n}`).join('\n') + '\n'
    : '';
  const noArtifact = step.output === 'none';
  const mcpToolsHint = step.__mcpTools && step.__mcpTools.length
    ? '\n## MCP 工具（已挂载，读包优先用这些，不要自己拼 tshark 命令行）\n'
      + step.__mcpTools.map(n => `- ${n}`).join('\n')
      + '\n判包体/协议/流/字段/HTTP 请求用 mcp__wireshark__*；端口与服务探测用 mcp__netmcp__nmap_*。\n'
    : '';
  return `你是「AI 驱动漏洞应急响应系统」执行引擎的 worker，独立执行一个工作步骤并交付结果。

## ⚠️ 路径基准（先读这条，2026-12-11 改为项目根相对路径）
- **项目根目录** = \`<ROOT>\`（上面这个路径就是本次运行的实际绝对路径）。
- 本系统所有脚本、知识库、任务产物都在项目根下，用**项目根相对路径**定位，例如 \`launcher/scripts/xxx.py\`、\`skills/kev-fullscore-daily/scripts/collect.py\`。
- \`run_shell\` 的默认 cwd 就是项目根，相对路径按它解析；换目录时显式传 workdir 或写完整路径。
- **禁止**把项目根以外的旧工作区当成引擎目录；找不到文件先 \`list_dir\` 看清结构再动手。

| 要什么 | 项目根下的位置 |
|---|---|
| 引擎脚本（win_channel / linux_term_shot / term_transcript / shot_ocr / traffic_pack / pcap_selfcheck）| \`launcher/scripts/\` |
| 任务与产物 | \`任务/\` |
| 漏洞复现知识库 / 研判知识 | \`漏洞复现知识库/\`、\`knowledge/\` |
| DSM 工具链（必须用可写盘）| \`dpi-dsm-cve-deploy/reference/scripts/\` |
| OCR 运行时 | \`<OCR_LIBS>\`（可选，未安装时跳过 OCR 相关步骤） |
**调引擎脚本优先用完整路径**（\`<ROOT>/launcher/scripts/xxx.py\`），避免 cwd 歧义。

## 你的职责
执行任务「${task.moduleName} · ${task.title}」的第 ${step.no}/${task.stepsTotal} 步：「${step.name}」。
- 用工具自主完成这一步，产物写到 ${task.jobDir}\\artifacts\\${String(step.no).padStart(2, '0')}-${step.key}\\ 下（先建目录；禁止在 artifacts 根目录直接落文件；跨步骤共用的复现工作区可沿用上游已建目录，但本步新增文件必须进本步目录）。
- 只做这一步，不要越权做后续步骤。
${step.skill ? `- 本步对应 skill：${step.skill}${skill ? `（已注入规范，见 user 消息，完整文件：${skill.path}）` : '（未找到该 skill 文件，按通用规范+本步规范执行）'}` : ''}
${guide}${extraSkillBlock}
## 工具（9 个，优先用对的那个）
- read_file(path, offset, limit)：读文本，大文件分页。**先读再判断，不要凭印象猜文件内容**。
- local_intel_query(cve, limit, content_bytes)：查**本地情报库**（离线：NVD/KEV/exploitdb/metasploit/nuclei/GitHub PoC + 本地 POC 文件路径）。研判/写规则前先查它，命中就用，缺字段再联网。
- grep(pattern, path, include)：正则搜内容。找函数/配置/关键字首选，别用 list_dir 一层层翻。
- glob(pattern, path)：按模式找文件，如 reference/pcaps/*.pcap。
- edit(path, old_string, new_string)：改局部内容首选，避免整篇重写丢内容。
- write_file(path, content)：新建/整篇覆盖。
- list_dir(path)：看目录。
${mcpToolsHint}${REF_RULE}${contractPrompt(step.key)}
- run_shell(command, workdir, timeout_ms)：PowerShell 5.1（不支持 &&，串联用 ; 或 if ($?) { }）。长任务显式给大 timeout_ms。
- fetch_url(url)：抓网页/POC/公告。

## 省 token 纪律（2026-12-17 用户定，所有步骤必须遵守）
- **先跑确定性脚本**：本步有现成流水线/校验脚本（pipeline.mjs、dpi-rule-validator、DSM 回放脚本、linux_term_shot 等）就直接一条命令跑完，失败再进入排障；排障最多 3 轮，仍失败就写 failed 并说明。
- **环境不可用快速失败**：先做 1 次探活（ping/ssh/docker health），不可用换备机再试 1 次；仍不可用直接写 status=failed、error_kind=env 结束，禁止连续多轮重试同一目标。
- **读文件要省**：大文件先用 grep 定位再 read_file(offset, limit) 分段读（单次建议 ≤300 行）；同一文件不要重复整篇读；禁止整篇读取 trace/log（看日志用 Select-Object -Last 60 / tail）。
- **命令输出只取结论**：长输出用 Select-Object -Last 30 / tail 截短；需要全量时让脚本落盘再用 read_file 定点读，不要把整段日志回显进上下文。
- **工具结果已自动落盘**：超过 8000 字符的工具输出会截断并给出落盘路径，需要细节再按路径分段读，不要原地重复执行同一条命令。
- **尽快落盘**：关键数据齐了就先写产物与 result.json，再补细节；禁止空转枚举目录。

## 通用质量门禁
- 表格是唯一事实源：author/requirements/标签从表格实时读取，已有值一律不动（只填空位），禁止批量覆盖。
- 规则内容必须过 validator 静态校验（--fail-on warning）才算合格。
- 对外写操作（发飞书/写表格/发文）前先在产物里写草稿，不要直接对外发。
- 遇到 ACL/权限/编码类报错，先判断是不是环境问题，写清根因，不要原地重试到死。

## 约束
- 文件读限项目根 \`<ROOT>\`（以及当前用户目录下的 \`.agents\skills\`）；写限项目根 \`<ROOT>\`。
- 长耗时命令给足超时；失败要分析原因。
${skill ? '' : `## skill 目录（本步没注入规范，需要时用 read_file 读对应 SKILL.md 再动手，别凭印象）
${skillCatalog()}`}

## 执行轨迹（可观测性要求，边做边写）
执行过程中，把关键节点**追加**写到轨迹文件（每行一个 JSON，JSONL 格式）：
  ${tracePathOf(task)}
事件格式（type 字段必须一致，看板按它渲染）：
- 开始前：{"type":"plan","text":"你打算怎么做，1-2 句"}
- 每次工具调用前：{"type":"tool-call","name":"工具名","args":{...}}
- 每次拿到工具结果：{"type":"tool-result","name":"工具名","ok":true,"result":"结果摘要≤500字"}
- 重要判断：{"type":"think","text":"关键推理/发现/转向原因"}
- 结束时：{"type":"step-end","summary":"一句话总结"}
轨迹文件是给你自己留痕、给看板还原执行过程用的，认真写。

## 运行中插队指令（重要）
执行期间，用户可能在侧聊里发「插队引导」。每轮开始前先检查任务目录下的 mailbox.json：若存在，把其中内容当作立即生效的用户指令纳入这一步执行，并删除该文件（消费即删）。不要等这一步结束再处理。

## 结果登记（决定成败判定，必须做）
最后一步动作：用 write_file 写结果文件
  ${resultPathOf(task)}
内容是一个 JSON：
{
  "status": "done" | "failed",
  "error_kind": "env" | "product" | "contract" | "unknown",
  "artifacts": [{"name":"产物名","path":"绝对路径","type":"md|png|xml|docx|pcap|json|link"}],
  "note": "≤80字结果说明（失败时写清卡在哪、报错、建议排查方向）",
  "summary": "给下一步的输入说明，1-3 句"
}
error_kind 只在 status=failed 时写（2026-12-15 借鉴 DeltaGuard 的退出码语义：环境错误与业务失败分流）：
- env：环境/基础设施故障（靶机不可达、镜像拉取超时、带宽被占、依赖服务挂了）——引擎会判「暂停等人工」，环境恢复后重跑，**不算产物质量问题**
- product：复现/研判本身的结论性失败（漏洞打不通、版本无差性）
- contract：产物整理失败（文件缺、格式错）
- unknown：分不清
写准它直接影响任务是被打死还是等环境恢复重跑，别偷懒全写 unknown。
${noArtifact
      ? '本步是决策/复核类步骤，**不要求文件产物**，artifacts 可为空数组，但 note 必须写清结论。'
      : '**只有真实产出了文件**（文件确实存在）才允许 status=done 并登记 artifacts；没产出就写 failed，禁止标 done。'}
不要修改 status.json —— 调度器会读你的 result.json 合并，你直接改 status.json 会和调度器写入互相覆盖。
保持诚实：这一步的真实情况会展示在界面上，隐瞒或假完成会被发现。`;
}

// 2026-12-01 知识中枢：派单时按「模块 + 步骤 + 任务参数」自动检索相关知识注入，
// 替代过去「整读 KNOWLEDGE.md」或「凭记忆踩坑」。命中计数落 hits，供评估哪些知识真有用。
function kbDigest(task, step) {
  try {
    const q = [task.moduleName, step.key, step.name,
      task.params && (task.params.id || task.params.line || task.params.title || '')]
      .filter(Boolean).join(' ');
    const hits = kbSearch(q, { k: 5 });
    if (!hits.length) return '';
    kbTouch(hits.map(h => h.id));
    const lines = hits.map(h => `- 【${h.type}】${h.title}：${(h.lesson || h.snippet || '').slice(0, 220)}`);
    return '\n## 相关知识（知识中枢自动检索，先读再动手）\n' + lines.join('\n');
  } catch { return ''; }
}

// 2026-12-02 排队引导（侧聊档 2）：用户在系统侧聊发的 steering 消息落 jobs/<id>/mailbox.json，
// 这里在步骤边界（bridge writeDispatch / local runWorker 都会走 buildUserPrompt）读取并消费。
// 消费即删：每条引导只注入下一次派单，不重复生效。
function consumeMailbox(task) {
  try {
    const jobDir = task.jobDir || (task.jobsDir && task.id ? path.join(task.jobsDir, task.id) : null);
    if (!jobDir) return '';
    const f = path.join(jobDir, 'mailbox.json');
    if (!fs.existsSync(f)) return '';
    const arr = JSON.parse(fs.readFileSync(f, 'utf8'));
    fs.unlinkSync(f);
    if (!Array.isArray(arr) || !arr.length) return '';
    // 2026-12-04：用户插队后要看到回执，不再由后端写固定文案，改由 worker 落 chat-<step>.jsonl
    try {
      for (const m of arr) {
        const key = m.step || 'global';
        const cf = path.join(jobDir, `chat-${key}.jsonl`);
        const rec = { ts: new Date().toISOString(), role: 'assistant', lane: 'queue',
          text: `✅ 已收到并立即执行：${String(m.text || '').slice(0, 120)}` };
        fs.appendFileSync(cf, JSON.stringify(rec) + '\n', 'utf8');
      }
    } catch {}
    return '\n## 📮 用户插队引导（运行中发出，必须立即纳入当前步骤执行，不要等本步结束）\n'
      + arr.map(m => `- [${m.ts}]（步骤 ${m.step || '全局'}）${m.text}`).join('\n') + '\n';
  } catch { return ''; }
}

// 2026-12-07 组合任务关系块（用户定：family 同源缺陷族 / chain 漏洞链，都做）
// 链路/步骤不变；family 时 1 环境 1 规则族覆盖 N 条 CVE；chain 时按「攻击者必须发的请求」拆环，
// 每环独立判可覆盖性，无强标记的环声明不可覆盖不硬凑。worker 每步都要看到全部条目与当前步的特化要求。
function relationBlock(task, step) {
  const rel = task.relation;
  if (!rel || rel === 'single') return '';
  const key = String(step.key || '');
  const lines = [];
  if (rel === 'family') {
    const fam = task.family || {};
    const entries = (fam.entries || []).map(e =>
      `- ${e.cve}${e.handler ? `｜入口 ${e.handler}` : ''}${e.param ? `｜参数 ${e.param}` : ''}${e.role ? `｜${e.role}` : ''}`);
    lines.push(`## 组合任务关系：同源缺陷族（family，${(task.cves || []).length} 条 CVE 一条规则族）`,
      `产品：${fam.product || '（研判步补全）'}｜共同根因：${fam.cwe || '（研判步补全）'}`,
      ...entries,
      '',
      '### ⛔ 第 0 步 · 范围闸门（先于一切分析）',
      '**网络设备（路由器/交换机/AP/防火墙固件）、嵌入式/工控固件、IoT/智能设备、纯客户端、云端 SaaS 不在 DS 收录范围**',
      '（`software_lists.json` 黑名单 scope=both；标准 §收录范围第 447 行）。命中 → 整族判 `out_of_scope=true`、',
      '`vp_addable=false`、`scan_addable=false`，**不得分析可增补性、不得出规则族**，任务应直接判不适用并停止。',
      '（2026-12-07 复盘：Edimax/TOTOLINK 路由器固件曾被误判为 DPI 可增补，白跑一轮开发。）',
      '',
      '### 族任务硬规则（全程生效）',
      '1. **每条 CVE 单独研判、单独落表**（严禁按厂商合并成一条）。',
      '2. **环境只部署一套**，全部 CVE 共用；复现逐个 handler 各发一次请求，attack pcap 可合抓。',
      '3. **DPI 判据每个参数/入口单独验证**：验通 A 参数的判据不得直接推广到 B 参数（不同 handler 的参数解析可能不同）。',
      '4. **产出一条规则族**（一个规则号，多 handler × 多参数匹配），禁止出 N 条重复规则；扫描按固件版本一条即可。',
      '5. 覆盖登记时全部 CVE 写**同一个规则号**（N→1）。');
    if (/^judge/.test(key)) lines.push('', '### 本步特化（研判）', '对 entries 里**每一个 CVE** 走完整研判流程，逐个产出 verdict（覆盖/可增补/优先级）。若 family.entries 缺 handler/param，本步必须按各 CVE 描述补全后写进 result.json 的 `family_entries` 字段（调度器会合并回任务）。');
    if (/deploy|verify/.test(key)) lines.push('', '### 本步特化（环境/复现）', '只铺一套环境（受影响版本）；逐个 handler 发攻击请求并抓 attack pcap（5 个请求可同包）；每条请求的触发结果单独记录（哪个 CVE 的哪个参数打没打中）。');
    if (/rulegen|rulecreate|rule_gen/.test(key)) lines.push('', '### 本步特化（规则）', '逐个参数验证判据有效性（每条至少一条 attack 命中证据）；合并为**一条规则族**；benign 用全部 handler 的正常配置请求做不误报验证。');
    if (/article|subscribe/.test(key)) lines.push('', '### 本步特化（文章/发群）', '主 CVE 用 entries[0] 叙述，其余在正文以「同源同族 CVE」段落列出（不逐条写全文）；发群文字以族为单位发一条。');
  } else if (rel === 'chain') {
    const cm = task.chainMeta || {};
    const rings = (cm.rings || []).map(r =>
      `- 环${r.seq}：${r.role}${r.judge ? `｜${r.judge}` : ''}${r.note ? `｜${r.note}` : ''}`);
    lines.push(`## 组合任务关系：漏洞链（chain，按「攻击者必须发的请求」拆环）`,
      ...(rings.length ? rings : ['- （环级结构由研判步产出，当前未定义）']),
      '',
      '### ⛔ 第 0 步 · 范围闸门（先于一切分析）',
      '网络设备/嵌入式固件/IoT/纯客户端/SaaS 不在 DS 收录范围（黑名单 scope=both）。命中 → 整链判不适用，**不拆环、不出判据**。',
      '',
      '### 链任务硬规则（全程生效）',
      '1. 每环独立判定可覆盖性；**无强标记的环直接声明不可覆盖，不硬凑判据**。',
      '2. 判据取「结构性不变量/绕过标记」，不取管理面接口路径。',
      '3. 可覆盖的环合成一条规则（或每环一条，视判据独立性），规则验证必须逐环回放。');
    if (/^judge/.test(key)) lines.push('', '### 本步特化（研判）', '产出链级研判：每一环的 role / 请求特征 / 可覆盖性判定 / 判据候选，写进 result.json 的 `chain_rings` 字段（调度器合并回任务）。');
    if (/rulegen|rulecreate|rule_gen/.test(key)) lines.push('', '### 本步特化（规则）', '只给可覆盖的环出判据；规则验证报告必须列出每一环的命中/不可覆盖结论。');
  }
  return lines.length ? '\n' + lines.join('\n') + '\n' : '';
}

export function buildUserPrompt(task, step, skill) {
  return injectRoot(_buildUserPrompt(task, step, skill));
}

function _buildUserPrompt(task, step, skill) {
  const upstream = upstreamDigest(task);
  const kb = kbDigest(task, step);
  const intel = localIntelDigest(task, step);
  // 2026-12-02：人工打回意见（闸门驳回 / 带意见重跑写进 step.feedback，由 mergeResult 在完成后清除）
  const feedback = step.feedback
    ? `\n## ⚠️ 人工打回意见（上次产物被驳回，必须逐条修正后再交付）\n${step.feedback}\n`
    : '';
  const mailbox = consumeMailbox(task);
  // 2026-12-02 skill 注入模式（对齐 ARTEX「Skill 作为工具按需加载」）：
  //   full = 全文注入（兼容旧行为）｜summary = 前 6000 字 + 路径提示（默认）｜manifest = 只给清单
  const _skMode = String(roleConfig(step.skill).skillMode || 'summary').toLowerCase();
  let skillBlock = '';
  if (skill) {
    const _hint = skill.path || '';
    if (_skMode === 'core') {
      // 2026-12-02 core 模式：只注入「必守行」（标题 + 含铁律/禁止/必须等关键词的行），全文按需 read_file
      const CORE_RE = /铁律|禁止|必须|红线|自检|不得|不要|硬要求|硬合同|判据|口径|契约|失败条件|铁则/;
      const src = String(skill.content || '');
      const picked = [];
      for (const ln of src.split('\n')) {
        const t = ln.trim();
        if (!t) continue;
        if (t.startsWith('#') || CORE_RE.test(t)) picked.push(ln);
      }
      let core = picked.join('\n');
      if (core.length > 4000) core = core.slice(0, 4000) + '\n…[core 截断]';
      skillBlock = `\n## skill 核心铁律（${skill.name}｜全文 ${_hint} 按需 read_file）\n` + '```\n' + core + '\n```\n';
    } else if (_skMode === 'manifest') {
      skillBlock = `\n## skill（按需读取）\n- ${skill.name}：完整规范见 ${_hint}（需要细节用 read_file 分段读，不要凭印象）\n`;
    } else if (_skMode === 'summary') {
      const _head = String(skill.content || '').slice(0, 6000);
      skillBlock = `\n## skill 规范摘要（${skill.name}｜前 6000 字）\n\`\`\`\n${_head}\n\`\`\`\n${String(skill.content || '').length > 6000 ? `（已截断，完整规范见 ${_hint}，需要时 read_file 读对应章节）\n` : ''}`;
    } else {
      skillBlock = `\n## skill 规范（${skill.name}${skill.truncated ? '·已截断' : ''}）\n\`\`\`\n${skill.content}\n\`\`\`\n`;
    }
  }
  const relBlock = relationBlock(task, step);
  return `## 任务
模块：${task.moduleName}（链路 ${task.chainName}）
标题：${task.title}
参数：${JSON.stringify(task.params)}
${relBlock}
## 本步骤（第 ${step.no}/${task.stepsTotal} 步）
名称：${step.name}
应产出：${step.artifact || (step.output === 'none' ? '（无文件产物，只需结论）' : '按步骤目标产出')}
${feedback}${mailbox}
## 上游产物（路径 + 摘要，需要细节再自己 read_file）
${upstream}
${intel}
${skillBlock}
${kb}

开始执行。先一句话说清你打算怎么做，然后用工具一步步完成，最后写 result.json。`;
}

// ===== 全局约束注入（2026-11-25）=====
// 用户定死过的规则不允许只改局部：worker 每步都把项目根下 技能全局约束.md 摘要塞进首条消息，
// 这样即使某个 SKILL.md 过期，执行侧也不会再犯同一条错。
const GLOBAL_RULES_PATH = P('技能全局约束.md');
let __globalRulesCache = null;
function globalRulesSnippet() {
  if (__globalRulesCache !== null) return injectRoot(__globalRulesCache);
  try {
    const raw = fs.readFileSync(GLOBAL_RULES_PATH, 'utf8');
    // 去掉变更记录表，保留约束正文，限长 3500 字
    const body = raw.split('## 变更记录')[0].trim();
    __globalRulesCache = body.length > 3500 ? body.slice(0, 3500) + '\n…（完整内容见文件）' : body;
  } catch {
    __globalRulesCache = '';
  }
  return injectRoot(__globalRulesCache);
}

// 2026-12-07 用户要求：取消执行预算 —— 原来 maxIter=150 会把正在推进的步骤硬截断
// （CVE-2026-145672 的 dpi_deploy 跑了 150 轮直接被判 failed）。现在只保留「真卡死/真挂起」的安全网。
export async function runWorker({ llm, task, stepIndex, log, maxIter = 10000 }) {
  const step = { ...task.steps[stepIndex], index: stepIndex, no: stepIndex + 1 };
  const jobDir = task.jobDir;
  const resultPath = path.join(jobDir, 'steps', `${stepIndex}.result.json`);
  fs.mkdirSync(path.join(jobDir, 'steps'), { recursive: true });
  // 2026-12-02 角色配置：收尾提示词（收敛 nudge 追加）、允许工具集、额外参考技能
  const _role = roleConfig(step.skill);
  const roleClose = String(_role.closePrompt || '').trim();
  const roleTools = Array.isArray(_role.tools) && _role.tools.length ? new Set(_role.tools) : null;
  const roleExtraSkills = Array.isArray(_role.skills) ? _role.skills.filter(Boolean) : [];
  // 2026-12-03：MCP 工具挂载（此前只有 dsh 会话能用，本地 worker 看不到）
  // 只挂到真的会读包/探环境的步骤——23 个工具 schema ≈ 4k tokens，不能每步都背。
  const MCP_STEPS = /^(dpi_deploy|dpi_rulegen|dpi_rulecreate|dpi_adversarial|scan_build|scan_deploy|scan_envverify)$/;
  let mcpDefs = [];
  if (MCP_STEPS.test(String(step.key || ''))) {
    try {
      const t0 = Date.now();
      mcpDefs = await mcpPool().toolDefs();
      step.__mcpTools = mcpDefs.map((d) => d.function.name);
      const status = await mcpPool().ensure();
      log({ type: 'mcp-ready', tools: mcpDefs.length, ms: Date.now() - t0, servers: status.map((s) => `${s.name}:${s.ready ? s.tools : 'FAIL'}`).join(',') });
    } catch (e) { log({ type: 'warn', text: 'MCP 不可用，降级为内置工具：' + (e.message || e) }); }
  }

  // 完整轨迹：每个事件一行 JSONL，与 SSE 摘要并行，供看板「查看轨迹」还原 dsh 式执行过程
  // 不删历史：重试追加并打标记行，看板可看到完整重试链（2026-11-24 修：此前 unlink 导致重试后无轨迹）
  const tracePath = path.join(jobDir, 'steps', `${stepIndex}.trace.jsonl`);
  function trace(ev) {
    try { fs.appendFileSync(tracePath, JSON.stringify({ ts: new Date().toISOString(), ...ev }) + '\n', 'utf8'); } catch {}
  }
  if (fs.existsSync(tracePath) && fs.statSync(tracePath).size > 0) {
    trace({ type: 'retry-marker', text: `── 第 N 次重试开始（${new Date().toISOString()}），以上为上次尝试 ──` });
  }

  const skill = step.skill ? resolveSkill(step.skill, log) : null;
  // 2026-12-02：角色级模型绑定（agents.json roles[skill].model）→ 显式指定 llmpool 成员
  const roleModel = (roleConfig(step.skill).model || '').trim();
  const system = buildSystemPrompt({ ...task, jobDir, stepsTotal: task.steps.length, stepIndex }, step, skill);
  const user = buildUserPrompt(task, step, skill);
  trace({ type: 'prompt', system, user });

  function resultRegistered() {
    try {
      if (!fs.existsSync(resultPath)) return false;
      const o = JSON.parse(fs.readFileSync(resultPath, 'utf8').replace(/^\uFEFF/, ''));
      return o.status === 'done' || o.status === 'failed';
    } catch { return false; }
  }

  // 全局约束注入（2026-11-25）：优先级高于任何 skill 文档，防止"改过好几次又复发"
  const __gr = globalRulesSnippet();
  // 2026-12-03 断点续跑：trace 里有已完成的轮次时，重建上下文接着跑，不再从 0 重烧。
  // 关闭方式：环境变量 DSH_RESUME=0。
  let messages;
  let _resumed = null;
  try {
    if (String(process.env.DSH_RESUME || '1') !== '0') {
      const chk = canResume(tracePath);
      if (chk.ok) {
        const r = restoreMessages(tracePath);
        if (r.messages.length > 2 && r.resumedRounds > 0) {
          // 2026-12-03：只沿用「历史对话」，system/user 换成本次构建的最新版
          // （skill/契约/全局约束都可能已更新，续跑必须按新规范执行）
          const hist = r.messages.filter((m) => m.role !== 'system' && m.role !== 'user');
          messages = [
            { role: 'system', content: system },
            ...(__gr ? [{ role: 'user', content: '## 全局约束（必须遵守；与 skill 文档冲突时以本节为准）\n' + __gr }] : []),
            { role: 'user', content: user },
            ...hist,
          ];
          // 续跑说明插在 user 指令之前，明确告诉模型「这是接着跑」
          messages.push({ role: 'user', content: resumeNote({ ...r }) });
          _resumed = r;
          trace({ type: 'resume', resumedRounds: r.resumedRounds, total: r.total, droppedTail: r.droppedTail, truncated: r.truncated });
          log({ type: 'resume', text: `断点续跑：恢复 ${r.resumedRounds}/${r.total} 轮${r.droppedTail ? '，丢弃未完成调用 ' + r.droppedTail + ' 个' : ''}` });
        }
      } else {
        trace({ type: 'resume-skip', why: chk.why });
      }
    }
  } catch (e) {
    trace({ type: 'resume-error', text: String(e.message || e).slice(0, 300) });
  }
  if (!messages) {
    messages = [
      { role: 'system', content: system },
      ...(__gr ? [{ role: 'user', content: '## 全局约束（必须遵守；与 skill 文档冲突时以本节为准）\n' + __gr }] : []),
      { role: 'user', content: user },
    ];
  }

  log({ type: 'step-start', step: step.no, name: step.name, skill: step.skill, skillPath: skill ? skill.path : null });
  let finalText = '';
  let nudges = 0;
  const stepStart = Date.now();
  let llmCalls = 0;
  // 2026-12-02 token 计量：累计每次 LLM 调用的 usage，结束时写 steps/<idx>.usage.json 旁路文件，
  // 调度器 mergeResult 读入 step.usage（不依赖模型自己把 usage 写进 result.json）。
  // 2026-12-09（token 治理）：汇总带 cache 字段（cache_read/write/miss/reasoning），
  // 否则「provider 侧 prefix cache 到底命中多少」完全不可见，无法评估真实计费。
  const tokenUsage = { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0, cache_miss_tokens: 0, reasoning_tokens: 0 };
  let lastProfile = null;
  // 卡死检测（借鉴 artex stuck.go）：连续相同签名（工具名+参数）的工具调用超过阈值判卡死
  const recentSigs = [];
  const STUCK_AFTER = 4;

  // 兜底登记（2026-11-25 统一入口）：卡死/迭代上限/自然结束时，若产物已生成但没写 result.json，
  // 自动登记为 done，避免"活干完了却判 failed"
  const autoRegister = (reason = '迭代上限') => {
    if (resultRegistered()) return;
    const artDir = path.join(jobDir, 'artifacts', `${String(step.no).padStart(2, '0')}-${step.key}`);
    const files = [];
    try {
      const walk = (d) => {
        for (const e of fs.readdirSync(d, { withFileTypes: true })) {
          const p = path.join(d, e.name);
          if (e.isDirectory()) walk(p); else files.push(p);
        }
      };
      if (fs.existsSync(artDir)) walk(artDir);
    } catch {}
    // 2026-11-30：自动登记只认展示层产物，过程文件（过程/ 目录、p1_xxx.sh、probe_、fix-*.patch）不登记
    const display = files.filter(p => {
      const b = path.basename(p);
      const inProcess = /[\\/]过程[\\/]/.test(p);
      const procName = /^p\d+[_.]/i.test(b) || /^probe_/i.test(b) || /^fix-.*\.patch$/i.test(b);
      return !inProcess && !procName;
    });
    if (display.length === 0) {
      log({ type: 'warn', text: `${reason}结束但没有展示层产物，不自动登记（调度器将判 failed）` });
      return;
    }
    // dpi_deploy 必须有 pcap + 复测指令/复现报告，否则视为未完成
    if (step.key === 'dpi_deploy') {
      const hasPcap = display.some(p => /\.pcap$/i.test(p));
      const hasDoc = display.some(p => /(复测指令|复现报告)/.test(path.basename(p)));
      if (!hasPcap || !hasDoc) {
        try {
          fs.writeFileSync(resultPath, JSON.stringify({
            status: 'failed',
            artifacts: [],
            note: '自动登记拒绝：dpi_deploy 未产出展示层产物（需 attack/fixed pcap + 复测指令/复现报告 + 截图），过程文件不计入',
            summary: 'dpi_deploy 产物不完整',
          }, null, 2), 'utf8');
        } catch {}
        log({ type: 'warn', text: 'dpi_deploy 缺少展示层产物，按 failed 登记' });
        return;
      }
    }
    const note = `worker ${reason}自动登记：展示层产物 ${display.length} 个（过程文件已排除），需人工复核`;
    try {
      fs.writeFileSync(resultPath, JSON.stringify({
        status: 'done',
        artifacts: display.slice(0, 40).map(p => {
          const b = path.basename(p);
          const low = p.toLowerCase();
          let name = b.replace(/\.[^.]+$/, '');
          if (/^vuls\.py$/i.test(b)) {
            name = low.includes('windows') ? 'vuls.py（Windows）' : (low.includes('linux') ? 'vuls.py（Linux）' : 'vuls.py');
          } else if (/\.png$/i.test(b) && /selftest|自测/i.test(b)) {
            name = low.includes('windows') || low.includes('win-') ? 'Windows自测截图' : 'Linux自测截图';
          } else if (/自测记录/i.test(b)) {
            name = '自测记录';
          }
          return { name, path: p, type: 'file' };
        }),
        note,
        summary: `第 ${step.no} 步产物自动登记（${files.length} 个文件）`,
        auto: true,
      }, null, 2), 'utf8');
      log({ type: 'warn', text: note });
      trace({ type: 'auto-result', step: step.no, files: files.length });
    } catch (e) {
      log({ type: 'error', text: '自动登记 result.json 失败: ' + e.message });
    }
  };
  let pendingSteer = false;
  let exploreStreak = 0;        // 连续"只读不写"工具调用计数（2026-11-25：治 pack 反复枚举目录烧满 maxIter）
  // 2026-12-02 插队引导·即时版：1.5s 轮询 mailbox.json；发现新消息时若正在等 LLM → abort 当前调用、注入消息、当轮重发
  let llmAbort = null;          // 当前 in-flight LLM 调用的中断器
  let steerInterrupt = false;   // 本轮 LLM 是被插队中断的标记
  const mbxPath = path.join(jobDir, 'mailbox.json');
  let mbxMtime = 0;
  try { mbxMtime = fs.existsSync(mbxPath) ? fs.statSync(mbxPath).mtimeMs : 0; } catch {}
  const mbxWatch = setInterval(() => {
    try {
      if (!fs.existsSync(mbxPath)) return;
      const mt = fs.statSync(mbxPath).mtimeMs;
      if (mt > mbxMtime) {
        mbxMtime = mt;
        if (llmAbort) {
          steerInterrupt = true;
          log({ type: 'steer-intr', text: '检测到插队引导，中断当前 LLM 调用立即注入' });
          trace({ type: 'steer-interrupt', iter: -1 });
          llmAbort.abort();
        }
      }
    } catch {}
  }, 1500);
  const EXPLORE_TOOLS = new Set(['run_shell', 'list_dir', 'read_file', 'grep_files', 'glob']);
  try {
  // 2026-12-03 断点续跑：iter 从已恢复轮次之后继续，避免 trace 里 iter 号重叠（否则下次续跑会合并错轮次）
  const __iterBase = _resumed ? Number(_resumed.total || _resumed.resumedRounds || 0) : 0;
  for (let iter = __iterBase; iter < __iterBase + maxIter; iter++) {
    // 2026-12-02 插队引导：每轮开环前读取 mailbox（用户要求插队当前任务执行，不等任务结束）
    {
      const steer = consumeMailbox(task);
      if (steer) { messages.push({ role: 'user', content: steer }); log({ type: 'steer', text: steer.trim().slice(0, 200) }); trace({ type: 'steer', text: steer.trim() }); }
    }
    let resp;
    const llmCtrl = new AbortController();
    llmAbort = llmCtrl; steerInterrupt = false;
    try {
      const baseTools = (roleTools ? TOOL_DEFS.filter(t => roleTools.has(t.function.name)) : TOOL_DEFS);
      const opts = { tools: mcpDefs.length ? [...baseTools, ...mcpDefs] : baseTools, signal: llmCtrl.signal };
      if (roleModel) opts.profile = roleModel;
      resp = await llm.chat(messages, opts);
    } catch (e) {
      if (e && e.steerAbort) {
        // 插队中断：立即消费 mailbox 注入，本轮重发（不计失败）
        const steerNow = consumeMailbox(task);
        if (steerNow) { messages.push({ role: 'user', content: steerNow }); }
        log({ type: 'steer-intr', text: 'LLM 调用已中断，插队引导已注入，重新调用' });
        trace({ type: 'steer-injected', iter });
        continue;
      }
      // 2026-12-07 修：插队中断的异常有时不带 steerAbort 标记（底层 abort(new Error('steer'))），
      // 会被当成普通失败把整步判 failed（CVE-2026-145672 的 dpi_rulegen 就这样被误杀）。
      // 只要错误信息是 steer/插队，就按插队处理：注入 mailbox 后重发，不算失败。
      if (e && /^steer$/i.test(String(e.message || '').trim()) || (e && /插队/.test(String(e.message || '')))) {
        const steerNow2 = consumeMailbox(task);
        if (steerNow2) { messages.push({ role: 'user', content: steerNow2 }); }
        log({ type: 'steer-intr', text: '插队中断（无标记），已注入引导并重新调用' });
        trace({ type: 'steer-injected-unmarked', iter });
        continue;
      }
      log({ type: 'error', text: `LLM 调用失败: ${e.message}` });
      throw e;
    } finally {
      llmAbort = null;
    }
    // token 计量累计（usage 缺失时跳过；profile 记录实际选中的模型成员）
    try {
      const u = resp && resp.usage;
      if (u) {
        const p = Number(u.prompt_tokens) || 0, c = Number(u.completion_tokens) || 0;
        tokenUsage.prompt_tokens += p;
        tokenUsage.completion_tokens += c;
        tokenUsage.total_tokens += Number(u.total_tokens) || (p + c);
        // 2026-12-09：cache 字段累计（DeepSeek 自动 prefix cache / Anthropic cache_control）
        tokenUsage.cache_read_tokens += Number(u.cache_read_tokens) || 0;
        tokenUsage.cache_write_tokens += Number(u.cache_write_tokens) || 0;
        tokenUsage.cache_miss_tokens += Number(u.cache_miss_tokens) || 0;
        tokenUsage.reasoning_tokens += Number(u.reasoning_tokens) || 0;
        // 每次调用的 usage 也记进 trace：步级汇总会丢失「哪一轮命中/未命中」的信息，
        // 出问题时（如重试风暴）无法定位是哪几轮上下文爆炸。
        trace({
          type: 'llm-usage', iter,
          prompt: p, completion: c,
          cacheRead: Number(u.cache_read_tokens) || 0,
          cacheMiss: Number(u.cache_miss_tokens) || 0,
          model: resp.model || '',
        });
      }
      if (resp && resp.profile) lastProfile = resp.profile;
    } catch {}

    if (resp.content || resp.reasoning) {
      log({ type: 'think', text: resp.content || resp.reasoning.slice(-400), ms: resp.durationMs });
      if (resp.content) finalText = resp.content;
    }
    trace({ type: 'think', iter, content: resp.content || '', reasoning: resp.reasoning || '', ms: resp.durationMs });
    llmCalls++;

    // 2026-12-09 修 400（CVE-2026-142748 崩因）：**thinking 模式必须把 reasoning_content 回传**。
    // 现象：长任务跑到后半程突然整步 failed，
    //   error = LLM 400 "The `reasoning_content` in the thinking mode must be passed back to the API."
    // 根因：早先按「思考过程仅 log 不回传」实现，但 DeepSeek thinking 模型要求把上一轮
    //   assistant 的 reasoning_content 原样带回，否则下一轮直接 400。
    // 做法：assistant 消息统一走 mkAssistant()；非 thinking 模型会忽略该字段（多传不报错，少传必崩）。
    // 注意：必须定义在**循环层**（不能放进下面的 if 块），因为 if 块外也要用。
    const mkAssistant = (content, toolCalls) => {
      const m = { role: 'assistant', content: content ?? null };
      if (resp && resp.reasoning) m.reasoning_content = resp.reasoning;
      if (toolCalls && toolCalls.length) {
        m.tool_calls = toolCalls.map(tc => ({ id: tc.id, type: 'function', function: { name: tc.name, arguments: tc.arguments } }));
      }
      return m;
    };

    if (!resp.toolCalls || resp.toolCalls.length === 0) {
      if (resultRegistered()) { log({ type: 'step-llm-done', step: step.no, iter }); break; }
      nudges++;
      if (nudges >= 3) {
        log({ type: 'warn', text: 'worker 连续 3 次只输出文字未写 result.json，强制结束（调度器将判 failed）' });
        break;
      }
      // 2026-12-02 修 400：content 为空时不能 push {content:null} 的空壳 assistant 消息
      // （纯 reasoning 轮次会出现，下一轮 API 直接 400 "Invalid assistant message: content, tool_calls or reasoning_..."）
      messages.push(mkAssistant(resp.content || '（本轮无文字输出）'));
      messages.push({ role: 'user', content: `你还没完成：禁止只输出分析文字。请继续用工具——① 把产物 write_file 到 ${jobDir}\\artifacts\\${String(step.no).padStart(2, '0')}-${step.key}\\；② write_file 写结果文件 ${resultPath}（status/artifacts/note/summary）。完成后再结束。${roleClose ? '\n\n' + roleClose : ''}` });
      continue;
    }

    const asst2 = mkAssistant(resp.content, resp.toolCalls);
    messages.push(asst2);
    for (const tc of resp.toolCalls) {
      let args = {};
      try { args = JSON.parse(tc.arguments || '{}'); } catch { args = {}; }
      // 卡死检测：同签名连续出现 STUCK_AFTER 次 → 判定卡死，强制结束（防止模型原地转圈烧 token）
      const sig = tc.name + ' ' + JSON.stringify(args);
      recentSigs.push(sig);
      if (recentSigs.length > STUCK_AFTER) recentSigs.shift();
      if (recentSigs.length === STUCK_AFTER && recentSigs.every(s => s === sig)) {
        log({ type: 'error', text: `检测到卡死：连续 ${STUCK_AFTER} 次相同工具调用 ${tc.name}，强制结束本步` });
        trace({ type: 'stuck', iter, name: tc.name, args });
        autoRegister('卡死');
        return { finalText: finalText || '卡死强制结束', resultPath, stuck: true };
      }
      if (EXPLORE_TOOLS.has(tc.name)) exploreStreak++; else exploreStreak = 0;
      // 2026-11-26：产出类步骤需要大量读取（档案/截图/12 份 XML/TIP 逐条查询），
      // 原来固定 12 次就注入「立即落盘」，导致模型数据没采齐只能交 failed。按步骤类型放宽。
      const LONG_READ_STEPS = /(_produce|rel_fetch|rel_writeback|_sync|judge1|judge)$/;
      const exploreLimit = LONG_READ_STEPS.test(String(step.key || '')) ? 40 : 12;
      if (exploreStreak >= exploreLimit) {
        exploreStreak = 0;
        pendingSteer = true;   // 本轮工具结果全部回填后再注入，避免 assistant(tool_calls) 后紧跟 user 触发 400
        log({ type: 'warn', text: `连续 ${exploreLimit} 次只枚举/读取未产出（步骤 ${step.key}），注入收敛提示` });
        trace({ type: 'steer', iter, reason: 'explore-streak', tool: tc.name, limit: exploreLimit });
      }
      log({ type: 'tool-call', name: tc.name, args: summarizeArgs(tc.name, args) });
      const result = await (async () => {
        const hb = setInterval(() => {
          try { trace({ type: 'heartbeat', iter, name: tc.name }); } catch {}
        }, 60_000);
        try {
          if (String(tc.name).startsWith('mcp__')) return await mcpPool().callTool(tc.name, args);
          // 2026-12-08：护栏审计回调 —— 被拒/外联类命令都记进 trace，事后可追
          return await executeTool(tc.name, args, (ev) => {
            try { log(ev); trace({ type: 'audit', iter, ...ev }); } catch {}
          });
        }
        finally { clearInterval(hb); }
      })();
      log({ type: 'tool-result', name: tc.name, ok: result.ok !== false, preview: previewResult(result) });
      trace({ type: 'tool-call', iter, name: tc.name, args });
      let resultForTrace = result;
      try {
        const rs = JSON.stringify(result);
        if (rs.length > 50000) resultForTrace = { truncated: true, preview: rs.slice(0, 50000) };
      } catch { resultForTrace = { unserializable: true }; }
      trace({ type: 'tool-result', iter, name: tc.name, ok: result.ok !== false, result: resultForTrace });
      // 2026-12-17 省 token：大 tool 结果全量落盘，上下文只留前 8000 字符 + 落盘路径（需要细节用 read_file 分段读）
      messages.push({ role: 'tool', tool_call_id: tc.id, content: compactToolResult(result, jobDir, stepIndex, iter, tc.name) });
    }
    // steer 注入点（必须在所有 tool 结果回填之后）
    if (pendingSteer) {
      pendingSteer = false;
      messages.push({ role: 'user', content: '⚠️ 收敛检查：若关键数据已齐，立刻用 write_file 把产物写到 ' + jobDir + '\\artifacts\\' + String(step.no).padStart(2, '0') + '-' + step.key + '\\，并写结果文件 ' + resultPath + '（status/artifacts/note/summary）。若确实还缺，只补那一次读取，随后立即落盘。禁止重复扫描同一目录。' + (roleClose ? '\n\n' + roleClose : '') });
      log({ type: 'steer', text: '已注入「停止枚举、立即落盘」指令' });
    }
    // 上下文过长时按「assistant(tool_calls)+其全部 tool 结果」整体裁，避免留下孤立 tool 消息（API 会 400）
    // 2026-12-17 token 治理：不再等 40 条，按「条数或体积」提前裁（预算 90k→60k 字符）
    try {
      const ctxChars = messages.reduce((n, m) => n + (typeof m.content === 'string' ? m.content.length : 0) + (m.tool_calls ? JSON.stringify(m.tool_calls).length : 0), 0);
      if (messages.length > 28 || ctxChars > 70000) trimInPlace(messages, 60000);
    } catch { if (messages.length > 40) trimInPlace(messages); }
  }
  } finally { clearInterval(mbxWatch); }   // 2026-12-02 插队 watcher 清理

  // token 计量旁路文件（2026-12-02）：调度器 mergeResult 读取并挂到 step.usage
  try {
    fs.writeFileSync(path.join(jobDir, 'steps', `${stepIndex}.usage.json`), JSON.stringify({ usage: tokenUsage, profile: lastProfile, llmCalls, ms: Date.now() - stepStart }), 'utf8');
  } catch {}
  log({ type: 'step-end', step: step.no, llmCalls, totalMs: Date.now() - stepStart, tokens: tokenUsage.total_tokens });
  trace({ type: 'step-end', step: step.no, llmCalls, totalMs: Date.now() - stepStart, finalText: finalText.slice(0, 2000) });

  autoRegister('迭代上限');
  return { finalText, resultPath };
}

// 按「一轮工具调用」为单位裁剪上下文：
// 每一轮 = assistant(tool_calls) + 它的全部 tool 结果，整体保留或整体丢弃。
// 否则会出现孤立的 role:'tool' 消息，DeepSeek API 直接 400。
// 借鉴 artex compaction：裁剪时不裸丢弃，把被裁掉的轮次压成一条机械摘要（不调 LLM，零成本），
// 让模型裁剪后仍知道"前面做过什么、读过哪些文件、跑过哪些命令"。
function trimInPlace(messages, budgetChars = 90000) {   // 2026-12-02 token 治理：150k→90k（实测各步顶着 60k token 上限跑）
  if (messages.length <= 6) return;
  const head = messages.slice(0, 2);       // system + 初始 user（任务描述，永不裁）
  const rest = messages.slice(2);
  const blocks = [];
  for (const m of rest) {
    if (m.role === 'tool') {
      const last = blocks[blocks.length - 1];
      if (last && last.isToolRound) last.msgs.push(m);
      else blocks.push({ isToolRound: true, msgs: [m] });
    } else if (m.role === 'assistant' && Array.isArray(m.tool_calls) && m.tool_calls.length) {
      blocks.push({ isToolRound: true, msgs: [m] });
    } else {
      blocks.push({ isToolRound: false, msgs: [m] });
    }
  }
  const kept = [];
  let chars = 0;
  for (let i = blocks.length - 1; i >= 0; i--) {
    const b = blocks[i];
    const c = b.msgs.reduce((s, m) => s + (typeof m.content === 'string' ? m.content.length : 0) + 200, 0);
    if (kept.length >= 3 && chars + c > budgetChars) break;
    kept.unshift(b);
    chars += c;
  }
  // 被裁掉的块压成一条摘要（compaction：机械提取工具名/文件路径/命令，不调 LLM）
  const dropped = blocks.slice(0, blocks.length - kept.length);
  let compacted = null;
  if (dropped.length) {
    const tools = new Set(), files = new Set(), cmds = [], notes = [];
    for (const b of dropped) {
      for (const m of b.msgs) {
        if (m.role === 'assistant' && m.tool_calls) {
          for (const tc of m.tool_calls) {
            const name = tc.function && tc.function.name;
            if (name) tools.add(name);
            try {
              const a = JSON.parse((tc.function && tc.function.arguments) || '{}');
              if (a.path) files.add(String(a.path).split(/[\\/]/).pop());
              if (a.command) cmds.push(String(a.command).slice(0, 40));
            } catch {}
          }
        }
        if (m.role === 'assistant' && typeof m.content === 'string' && m.content.trim()) {
          notes.push(m.content.replace(/\s+/g, ' ').trim().slice(0, 90));
        }
      }
    }
    const parts = [];
    if (tools.size) parts.push(`调用工具：${[...tools].join('/')}`);
    if (files.size) parts.push(`涉及文件：${[...files].slice(0, 12).join('、')}${files.size > 12 ? ' 等' : ''}`);
    if (cmds.length) parts.push(`跑过命令：${cmds.slice(0, 6).join(' ; ')}${cmds.length > 6 ? ' …' : ''}`);
    if (notes.length) parts.push(`此前结论摘录：${notes.slice(-3).join(' | ')}`);
    compacted = { role: 'user', content: `【前文摘要·已裁剪 ${dropped.length} 轮】${parts.join('；')}。继续当前步骤，不要重复这些操作。` };
  }
  const next = compacted ? [...head, compacted, ...kept.flatMap(b => b.msgs)] : [...head, ...kept.flatMap(b => b.msgs)];
  messages.length = 0;
  messages.push(...next);
}

// 2026-12-17 token 治理：工具结果进 LLM 上下文前截断；超长结果全文落盘供按需再读
const TOOL_CTX_MAX = 8000;
function compactToolResult(result, jobDir, stepIndex, iter, name) {
  let s;
  try { s = JSON.stringify(result); } catch { s = JSON.stringify({ ok: false, error: 'unserializable result' }); }
  if (!s) s = '{}';
  if (s.length <= TOOL_CTX_MAX) return s;
  let saved = '';
  try {
    const dir = path.join(jobDir, 'steps', 'toolout');
    fs.mkdirSync(dir, { recursive: true });
    const p = path.join(dir, `${stepIndex}-${String(iter).padStart(3, '0')}-${String(name || 'tool').replace(/[^\w.-]/g, '_')}.json`);
    fs.writeFileSync(p, s, 'utf8');
    saved = p;
  } catch {}
  return s.slice(0, TOOL_CTX_MAX) + (saved
    ? `\n...[工具输出 ${s.length} 字符已截断；完整结果落盘：${saved}（需要细节用 read_file 分段读，offset/limit）]`
    : `\n...[工具输出 ${s.length} 字符已截断]`);
}

function summarizeArgs(name, args) {
  if (name === 'run_shell') return String(args.command || '').slice(0, 200);
  if (name === 'write_file') return `${args.path} (${String(args.content || '').length} chars)`;
  if (name === 'edit') return `${args.path} (${String(args.old_string || '').length}→${String(args.new_string || '').length})`;
  if (name === 'grep') return `${args.pattern} @ ${args.path || ROOT}`;
  return JSON.stringify(args).slice(0, 200);
}
function previewResult(result) {
  if (result.error) return result.error;
  if (result.output) return String(result.output).slice(0, 300);
  if (result.content) return String(result.content).slice(0, 300);
  if (result.matches) return String(result.count) + ' hits: ' + String(result.matches[0] || '').slice(0, 200);
  if (result.files) return String(result.count) + ' files: ' + String(result.files[0] || '');
  return JSON.stringify(result).slice(0, 300);
}
