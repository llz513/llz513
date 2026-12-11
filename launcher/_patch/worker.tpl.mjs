// worker：执行单个任务步骤的 agent 循环（ReAct + tool calling）v3
// 独立于 DSH，直接调 DeepSeek API；事件实时回调给调度器（SSE 推送源）
// v3 变化：① skill 动态解析（支持通配/模糊）② 上游产物带正文摘要 ③ 结果写独立 result.json，不再整篇覆盖 status.json
import fs from 'node:fs';
import path from 'node:path';
import { executeTool, TOOL_DEFS } from './tools.mjs';

const AI_ROOT = 'E:\\AI';

// ---- skill 解析 ----
// 1) .agents\skills\<name>\SKILL.md  2) E:\AI-应急响应\<name>\SKILL.md
// 3) name 含 * → 通配匹配目录名    4) 旧的显式路径表兜底
const SKILL_ROOTS = [
  'C:\\Users\\xiaowang\\.agents\\skills',
  'E:\\AI',
];
const SKILL_ALIASES = {
  'cloud-security-vuln-judge-skill': 'C:\\Users\\xiaowang\\.agents\\skills\\cloud-security-vuln-judge-skill\\SKILL.md',
  'cloudeyes-detection': 'C:\\Users\\xiaowang\\.agents\\skills\\cloudeyes-detection\\SKILL.md',
  'ds-dpi-rule-create': 'C:\\Users\\xiaowang\\.agents\\skills\\ds-dpi-rule-create\\SKILL.md',
  'vulscan-script': 'E:\\AI-应急响应\\vulscan-script\\SKILL.md',
  'vul-verify': 'E:\\AI-应急响应\\vul-verify\\SKILL.md',
  'aistip': 'E:\\AI-应急响应\\aistip\\SKILL.md',
  'emergency-vulnerability-article': 'E:\\AI-应急响应\\应急漏洞文章编写skill\\emergency-vulnerability-article\\SKILL.md',
  '漏洞研判同步表格': 'C:\\Users\\xiaowang\\.agents\\skills\\漏洞研判同步表格\\SKILL.md',
  'daily-vuln-brief': 'C:\\Users\\xiaowang\\.agents\\skills\\daily-vuln-brief\\SKILL.md',
  'dpi-dsm-cve-deploy': 'E:\\AI-应急响应\\dpi-dsm-cve-deploy\\SKILL.md',
  'lark-sheets': 'C:\\Users\\xiaowang\\.agents\\skills\\lark-sheets\\SKILL.md',
  'lark-doc': 'C:\\Users\\xiaowang\\.agents\\skills\\lark-doc\\SKILL.md',
  'lark-drive': 'C:\\Users\\xiaowang\\.agents\\skills\\lark-drive\\SKILL.md',
  'lark-base': 'C:\\Users\\xiaowang\\.agents\\skills\\lark-base\\SKILL.md',
  'lark-im': 'C:\\Users\\xiaowang\\.agents\\skills\\lark-im\\SKILL.md',
  'lark-cli': 'C:\\Users\\xiaowang\\.agents\\skills\\lark-shared\\SKILL.md',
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

//__STEP_GUIDES__

function upstreamDigest(task, log) {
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
          meta += '｜摘要：' + txt.slice(0, 1200).replace(/\s+/g, ' ').trim() + (txt.length > 1200 ? '…' : '');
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

function buildSystemPrompt(task, step, skill) {
  const guide = STEP_GUIDES[step.key] ? '\n' + STEP_GUIDES[step.key] : '';
  const noArtifact = step.output === 'none';
  return `你是「AI 驱动漏洞应急响应系统」执行引擎的 worker，独立执行一个工作步骤并交付结果。

## 你的职责
执行任务「${task.moduleName} · ${task.title}」的第 ${step.no}/${task.stepsTotal} 步：「${step.name}」。
- 用工具自主完成这一步，产物写到 ${task.jobDir}\\artifacts\\ 下（先建目录）。
- 只做这一步，不要越权做后续步骤。
${step.skill ? `- 本步对应 skill：${step.skill}${skill ? `（已注入规范，见 user 消息，完整文件：${skill.path}）` : '（未找到该 skill 文件，按通用规范+本步规范执行）'}` : ''}
${guide}
## 工具（8 个，优先用对的那个）
- read_file(path, offset, limit)：读文本，大文件分页。**先读再判断，不要凭印象猜文件内容**。
- grep(pattern, path, include)：正则搜内容。找函数/配置/关键字首选，别用 list_dir 一层层翻。
- glob(pattern, path)：按模式找文件，如 reference/pcaps/*.pcap。
- edit(path, old_string, new_string)：改局部内容首选，避免整篇重写丢内容。
- write_file(path, content)：新建/整篇覆盖。
- list_dir(path)：看目录。
- run_shell(command, workdir, timeout_ms)：PowerShell 5.1（不支持 &&，串联用 ; 或 if ($?) { }）。长任务显式给大 timeout_ms。
- fetch_url(url)：抓网页/POC/公告。

## 通用质量门禁
- 表格是唯一事实源：author/requirements/标签从表格实时读取，已有值一律不动（只填空位），禁止批量覆盖。
- 规则内容必须过 validator 静态校验（--fail-on warning）才算合格。
- 对外写操作（发飞书/写表格/发文）前先在产物里写草稿，不要直接对外发。
- 遇到 ACL/权限/编码类报错，先判断是不是环境问题，写清根因，不要原地重试到死。

## 约束
- 文件读限 E:\\AI 与 C:\\Users\\xiaowang\\.agents\\skills；写限 E:\\AI。
- 长耗时命令给足超时；失败要分析原因。

## 结果登记（决定成败判定，必须做）
最后一步动作：用 write_file 写结果文件
  ${resultPathOf(task)}
内容是一个 JSON：
{
  "status": "done" | "failed",
  "artifacts": [{"name":"产物名","path":"绝对路径","type":"md|png|xml|docx|pcap|json|link"}],
  "note": "≤80字结果说明（失败时写清卡在哪、报错、建议排查方向）",
  "summary": "给下一步的输入说明，1-3 句"
}
${noArtifact
      ? '本步是决策/复核类步骤，**不要求文件产物**，artifacts 可为空数组，但 note 必须写清结论。'
      : '**只有真实产出了文件**（文件确实存在）才允许 status=done 并登记 artifacts；没产出就写 failed，禁止标 done。'}
不要修改 status.json —— 调度器会读你的 result.json 合并，你直接改 status.json 会和调度器写入互相覆盖。
保持诚实：这一步的真实情况会展示在界面上，隐瞒或假完成会被发现。`;
}

function buildUserPrompt(task, step, skill) {
  const upstream = upstreamDigest(task);
  return `## 任务
模块：${task.moduleName}（链路 ${task.chainName}）
标题：${task.title}
参数：${JSON.stringify(task.params)}

## 本步骤（第 ${step.no}/${task.stepsTotal} 步）
名称：${step.name}
应产出：${step.artifact || (step.output === 'none' ? '（无文件产物，只需结论）' : '按步骤目标产出')}

## 上游产物（路径 + 摘要，需要细节再自己 read_file）
${upstream}

${skill ? `## skill 规范（${skill.name}${skill.truncated ? '·已截断' : ''}）\n\`\`\`\n${skill.content}\n\`\`\`` : ''}

开始执行。先一句话说清你打算怎么做，然后用工具一步步完成，最后写 result.json。`;
}

export async function runWorker({ llm, task, stepIndex, log, maxIter = 80 }) {
  const step = { ...task.steps[stepIndex], index: stepIndex, no: stepIndex + 1 };
  const jobDir = task.jobDir;
  const resultPath = path.join(jobDir, 'steps', `${stepIndex}.result.json`);
  fs.mkdirSync(path.join(jobDir, 'steps'), { recursive: true });

  const skill = step.skill ? resolveSkill(step.skill, log) : null;
  const system = buildSystemPrompt({ ...task, jobDir, stepsTotal: task.steps.length, stepIndex }, step, skill);
  const user = buildUserPrompt(task, step, skill);

  function resultRegistered() {
    try {
      if (!fs.existsSync(resultPath)) return false;
      const o = JSON.parse(fs.readFileSync(resultPath, 'utf8').replace(/^\uFEFF/, ''));
      return o.status === 'done' || o.status === 'failed';
    } catch { return false; }
  }

  const messages = [
    { role: 'system', content: system },
    { role: 'user', content: user },
  ];

  log({ type: 'step-start', step: step.no, name: step.name, skill: step.skill, skillPath: skill ? skill.path : null });
  let finalText = '';
  let nudges = 0;
  const stepStart = Date.now();
  let llmCalls = 0;

  for (let iter = 0; iter < maxIter; iter++) {
    let resp;
    try {
      resp = await llm.chat(messages, { tools: TOOL_DEFS });
    } catch (e) {
      log({ type: 'error', text: `LLM 调用失败: ${e.message}` });
      throw e;
    }

    if (resp.content) {
      log({ type: 'think', text: resp.content, ms: resp.durationMs });
      finalText = resp.content;
    }
    llmCalls++;

    if (!resp.toolCalls || resp.toolCalls.length === 0) {
      if (resultRegistered()) { log({ type: 'step-llm-done', step: step.no, iter }); break; }
      nudges++;
      if (nudges >= 3) {
        log({ type: 'warn', text: 'worker 连续 3 次只输出文字未写 result.json，强制结束（调度器将判 failed）' });
        break;
      }
      messages.push({ role: 'assistant', content: resp.content || null });
      messages.push({ role: 'user', content: `你还没完成：禁止只输出分析文字。请继续用工具——① 把产物 write_file 到 ${jobDir}\\artifacts\\；② write_file 写结果文件 ${resultPath}（status/artifacts/note/summary）。完成后再结束。` });
      continue;
    }

    messages.push({ role: 'assistant', content: resp.content || null, tool_calls: resp.toolCalls.map(tc => ({ id: tc.id, type: 'function', function: { name: tc.name, arguments: tc.arguments } })) });
    for (const tc of resp.toolCalls) {
      let args = {};
      try { args = JSON.parse(tc.arguments || '{}'); } catch { args = {}; }
      log({ type: 'tool-call', name: tc.name, args: summarizeArgs(tc.name, args) });
      const result = await executeTool(tc.name, args);
      log({ type: 'tool-result', name: tc.name, ok: result.ok !== false, preview: previewResult(result) });
      // 工具结果进上下文：v3 从 8000 提到 24000，避免长文件/长日志被切掉
      messages.push({ role: 'tool', tool_call_id: tc.id, content: JSON.stringify(result).slice(0, 24000) });
    }
    // 上下文过长时裁掉最早的工具结果（保留 system + 最近 12 条）
    if (messages.length > 40) {
      const head = messages.slice(0, 2);
      const tail = messages.slice(-30);
      messages.length = 0;
      messages.push(...head, ...tail);
    }
  }

  log({ type: 'step-end', step: step.no, llmCalls, totalMs: Date.now() - stepStart });
  return { finalText, resultPath };
}

function summarizeArgs(name, args) {
  if (name === 'run_shell') return String(args.command || '').slice(0, 200);
  if (name === 'write_file') return `${args.path} (${String(args.content || '').length} chars)`;
  if (name === 'edit') return `${args.path} (${String(args.old_string || '').length}→${String(args.new_string || '').length})`;
  if (name === 'grep') return `${args.pattern} @ ${args.path || 'E:\\AI'}`;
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
