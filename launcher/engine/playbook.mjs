/**
 * playbook.mjs —— 程序性记忆（procedural memory）（2026-12-08）
 *
 * 回答一个关键问题：**有没有一种成长路线，换模型也不掉水平？**
 * 有 —— 把"怎么干成一件事"从模型权重里挪到外置的可检索知识里。
 * 模型决定天花板，脚手架（工具 + 流程 + 记忆）决定地板。这里做的是"流程记忆"：
 *
 *   每次任务跑完，把「哪一步花了多久、用了哪些工具、踩了什么坑、最后怎么过的」
 *   蒸馏成一条 playbook，按「产品 / 厂牌 / step」建索引。
 *   下次遇到同类 CVE，派单前把最相关的 1–2 条注入 prompt。
 *
 * 效果与模型无关：deepseek 换成 kimi/Claude 都吃同一份 playbook；
 * 模型越弱，收益越大（把"经验"从推理变成检索）。
 *
 * 用法：
 *   import { distillTask, findPlaybooks, formatHint } from './engine/playbook.mjs'
 *   node scripts/playbook.mjs build            # 全量蒸馏
 *   node scripts/playbook.mjs query CVE-...    # 查某编号可用的 playbook
 */
import fs from 'node:fs';
import path from 'node:path';
import { P } from './paths.mjs';

const PB_ROOT = P('知识库', 'playbooks');
const INDEX = path.join(PB_ROOT, 'index.json');

const readJson = (p) => { try { return JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, '')); } catch { return null; } };
const parseTs = (s) => { const t = Date.parse(s || ''); return Number.isFinite(t) ? t : 0; };

function listDirs(dir) {
  try { return fs.readdirSync(dir, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name); } catch { return []; }
}

/** 读 trace 里出现过的工具名与错误 */
function scanTrace(p) {
  const tools = new Map();
  let errors = 0;
  let raw = '';
  try { raw = fs.readFileSync(p, 'utf8'); } catch { return { tools: [], errors }; }
  for (const line of raw.split('\n')) {
    if (!line.trim()) continue;
    let e; try { e = JSON.parse(line); } catch { continue; }
    if (e.type === 'tool-result' && e.name) {
      const k = String(e.name);
      tools.set(k, (tools.get(k) || 0) + 1);
      if (e.ok === false) errors++;
    }
    if (e.type === 'audit' && (e.type === 'shell-denied' || String(e.rule || ''))) errors++;
  }
  return { tools: [...tools.entries()].sort((a, b) => b[1] - a[1]).map(([n, c]) => ({ name: n, calls: c })), errors };
}

/** 从产物文档里抽「卡点 / 坑」——复用复现文档的自报段落 */
function scanPitfalls(stepDir) {
  const out = [];
  let files = [];
  try { files = fs.readdirSync(stepDir).filter(f => /\.md$/i.test(f)); } catch { return out; }
  for (const f of files) {
    let txt = '';
    try { txt = fs.readFileSync(path.join(stepDir, f), 'utf8'); } catch { continue; }
    for (const line of txt.split('\n')) {
      const s = line.replace(/^[>*\-#\s|]+/, '').replace(/\*\*/g, '').trim();
      if (!s) continue;
      if (/(卡在|坑|踩坑|注意|必须|不要|禁止|失败原因|坑点|前置)/.test(s) && s.length > 12 && s.length < 220) {
        out.push(s);
        if (out.length >= 6) return out;
      }
    }
  }
  return out;
}

/**
 * 蒸馏一个任务
 * @param {string} taskDir 任务绝对目录
 * @param {string} taskId  相对 id（模块/任务名）
 */
export function distillTask(taskDir, taskId) {
  const st = readJson(path.join(taskDir, 'status.json'));
  if (!st) return null;
  const cve = (String(taskId).toUpperCase().match(/(CVE-\d{4}-\d{3,})/) || [])[1];
  if (!cve) return null;
  if (st.status !== 'done' && st.status !== 'failed') return null;   // 只蒸馏跑到终态的

  const steps = [];
  (st.steps || []).forEach((s, idx) => {
    const t0 = parseTs(s.startedAt || s.dispatchedAt), t1 = parseTs(s.completedAt || s.finishedAt);
    const tracePath = path.join(taskDir, 'steps', `${idx}.trace.jsonl`);
    const tr = fs.existsSync(tracePath) ? scanTrace(tracePath) : { tools: [], errors: 0 };
    steps.push({
      key: s.key,
      name: s.name,
      status: s.status,
      skipped: !!s.skipped,
      durMs: (t0 && t1 && t1 > t0) ? t1 - t0 : 0,
      tools: tr.tools.slice(0, 5),
      toolErrors: tr.errors,
      reproState: s.reproState || '',
      note: (s.note || '').slice(0, 200),
    });
  });

  // 产品名 / CWE 从研判结论取（决定「同类」匹配）
  let product = '', cwe = '', vendor = '';
  const artRoot = path.join(taskDir, 'artifacts');
  for (const ad of listDirs(artRoot)) {
    if (!/judge/i.test(ad)) continue;
    const v = readJson(path.join(artRoot, ad, 'verdict.json'));
    const vv = v && (v.verdict || v);
    if (vv) { product = String(vv.vendor_product || vv.product || ''); cwe = String(vv.cwe || (vv.cwes || []).join(',') || ''); }
    break;
  }

  // 卡点取复现步的文档
  let pitfalls = [];
  const dpiIdx = (st.steps || []).findIndex(s => s.key === 'dpi_deploy');
  if (dpiIdx >= 0) {
    const dname = st.steps[dpiIdx].dirName || `${String(dpiIdx + 1).padStart(2, '0')}-dpi_deploy`;
    pitfalls = scanPitfalls(path.join(artRoot, dname));
  }

  const totalMs = steps.reduce((n, s) => n + s.durMs, 0);
  const tokens = (st.steps || []).reduce((n, s) => n + ((s.usage && s.usage.total_tokens) || 0), 0);

  return {
    cve,
    taskId,
    taskStatus: st.status,
    module: st.module || '',
    chain: st.chain || '',
    product,
    vendor,
    cwe,
    routeChoices: st.routeChoices || [],
    steps: steps.filter(s => !s.skipped),
    skipped: steps.filter(s => s.skipped).map(s => s.key),
    totalMs,
    tokens,
    pitfalls,
    ruleGap: st.ruleGap ? 1 : 0,
    at: new Date().toISOString(),
  };
}

function loadIndex() {
  const idx = readJson(INDEX) || { updatedAt: '', items: {} };
  if (!idx.items) idx.items = {};
  return idx;
}

/** 批量蒸馏并重建索引 */
export function rebuildIndex(roots = [P('任务')]) {
  fs.mkdirSync(PB_ROOT, { recursive: true });
  const items = {};
  let n = 0;
  for (const root of roots) {
    for (const mod of listDirs(root)) {
      for (const task of listDirs(path.join(root, mod))) {
        const dir = path.join(root, mod, task);
        const pb = distillTask(dir, mod + '/' + task);
        if (!pb) continue;
        // 同 CVE 多条时保留最新的
        const prev = items[pb.cve];
        if (prev && parseTs(prev.at) > parseTs(pb.at)) continue;
        items[pb.cve] = pb;
        n++;
      }
    }
  }
  fs.writeFileSync(INDEX, JSON.stringify({ updatedAt: new Date().toISOString(), count: n, items }, null, 1), 'utf8');
  return { count: n, file: INDEX };
}

/** 按产品/厂牌/CWE 找最相关的历史 playbook */
export function findPlaybooks({ cve, product, vendor, cwe, limit = 2 }) {
  const idx = loadIndex();
  const all = Object.values(idx.items || {});
  if (!all.length) return [];
  const tokensOf = (s) => String(s || '').toLowerCase().split(/[\s/、,，()（）-]+/).filter(t => t.length >= 2);
  const wantP = new Set(tokensOf(product).concat(tokensOf(vendor)));
  const wantC = new Set(tokensOf(cwe));

  const scored = [];
  for (const p of all) {
    if (p.cve === cve) continue;
    let score = 0;
    const haveP = new Set(tokensOf(p.product).concat(tokensOf(p.vendor)));
    for (const t of wantP) if (haveP.has(t)) score += 3;
    const haveC = new Set(tokensOf(p.cwe));
    for (const t of wantC) if (haveC.has(t)) score += 2;
    if (p.module && p.module === 'emergency') score += 1;
    if (score <= 0) continue;
    scored.push({ score, pb: p });
  }
  scored.sort((a, b) => b.score - a.score || parseTs(b.pb.at) - parseTs(a.pb.at));
  return scored.slice(0, limit).map(x => x.pb);
}

/** 生成注入 prompt 的短提示 */
export function formatHint(list) {
  if (!list || !list.length) return '';
  const lines = ['## 历史同类任务经验（程序性记忆，模型无关，可直接照做）'];
  for (const p of list) {
    lines.push(`### ${p.cve}｜${p.product || '未知产品'}${p.cwe ? '｜' + p.cwe : ''}｜${p.taskStatus}`);
    if (p.routeChoices && p.routeChoices.length) lines.push(`- 当时选的链路：${p.routeChoices.join('+')}`);
    const slow = [...(p.steps || [])].sort((a, b) => b.durMs - a.durMs).slice(0, 2);
    if (slow.length) lines.push(`- 最耗时的步骤：${slow.map(s => `${s.key}(${Math.round(s.durMs / 60000)}min)`).join('、')}`);
    const tools = [...new Set((p.steps || []).flatMap(s => (s.tools || []).map(t => t.name)))].slice(0, 8);
    if (tools.length) lines.push(`- 用过的工具：${tools.join('、')}`);
    if (p.pitfalls && p.pitfalls.length) lines.push(`- 踩过的坑：${p.pitfalls.slice(0, 3).join('；')}`);
    if (p.ruleGap) lines.push('- 注意：当时复现未达成、DPI 泳道被跳过（别把它的 pcap 当有效特征）');
  }
  lines.push('> 以上是历史同类任务的做法，不是本次的结论；本次仍以当前情报与实测为准。');
  return lines.join('\n');
}

// —— CLI ——
if (process.argv[1] && process.argv[1].endsWith('playbook.mjs')) {
  const [, , cmd, arg] = process.argv;
  if (cmd === 'build') {
    const r = rebuildIndex();
    console.log(`playbook 索引已重建：${r.count} 条 → ${r.file}`);
  } else if (cmd === 'query') {
    const idx = loadIndex();
    const hit = idx.items[String(arg || '').toUpperCase()];
    if (!hit) { console.log('该编号无 playbook'); process.exit(1); }
    const rel = findPlaybooks({ cve: hit.cve, product: hit.product, vendor: hit.vendor, cwe: hit.cwe });
    console.log(formatHint([hit, ...rel]));
  } else {
    console.log('用法：node scripts/playbook.mjs build | query <CVE>');
  }
}
