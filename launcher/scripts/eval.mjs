/**
 * eval.mjs —— 静态回归评测（2026-12-08）
 *
 * 回答一个问题：**改了 prompt / 换了模型 / 动了契约之后，系统能力是变好还是变差？**
 *
 * 做法：拿 eval/golden.json 里的基准任务（CVE + 期望结论 + 期望步骤），
 * 重跑「能静态判定」的部分，输出差异报告：
 *   1. 研判一致性  —— priority / vp_addable / scan_addable / out_of_scope / has_poc 是否与基准一致
 *   2. 产物契约    —— 用当前 engine/contract.mjs 重新校验每步产物，统计通过率
 *   3. 复现达成性  —— achieved / env-ready / 未知
 *   4. 效率        —— 步骤数、Token、耗时
 *
 * 为什么是静态：不调 LLM、不花钱、秒级出结果。它检测的是「代码/规则改动有没有把老结论弄坏」。
 * 真正的模型能力对比要重跑任务（成本高），那一步用 --task-list 导出待重跑清单，交给调度器。
 *
 * 用法：
 *   node scripts/eval.mjs                  # 跑一遍，出报告
 *   node scripts/eval.mjs --save           # 存为基线 eval/baseline.json
 *   node scripts/eval.mjs --fail-on-regress # 有回归时退出码 1（挂 CI / 启动前检查）
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkContract } from '../engine/contract.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const EVAL = path.join(ROOT, 'eval');
const GOLDEN = path.join(EVAL, 'golden.json');
const BASELINE = path.join(EVAL, 'baseline.json');
const ROOTS = ['E:\\AI-应急响应\\任务', 'E:\\AI\\任务'];

const argv = process.argv.slice(2);
const SAVE = argv.includes('--save');
const FAIL_ON = argv.includes('--fail-on-regress');

const readJson = (p) => { try { return JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, '')); } catch { return null; } };
const parseTs = (s) => { const t = Date.parse(s || ''); return Number.isFinite(t) ? t : 0; };

if (!fs.existsSync(GOLDEN)) {
  console.error('缺 eval/golden.json，先跑：node scripts/build-golden.mjs');
  process.exit(2);
}
const golden = readJson(GOLDEN);

/** 在 81/80 两个根下定位任务目录 */
function findTask(taskId) {
  for (const root of ROOTS) {
    const dir = path.join(root, taskId);
    if (fs.existsSync(path.join(dir, 'status.json'))) return dir;
  }
  return null;
}

const results = [];
for (const item of golden.items) {
  const dir = findTask(item.taskId);
  if (!dir) { results.push({ ...item, missing: true }); continue; }
  const st = readJson(path.join(dir, 'status.json'));
  if (!st) { results.push({ ...item, missing: true }); continue; }

  // ① 研判结论
  let verdict = null;
  const artRoot = path.join(dir, 'artifacts');
  let artDirs = [];
  try { artDirs = fs.readdirSync(artRoot, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name); } catch {}
  for (const ad of artDirs.filter(d => /judge/i.test(d))) {
    verdict = readJson(path.join(artRoot, ad, 'verdict.json')) || verdict;
  }
  const v = verdict ? (verdict.verdict || verdict) : {};
  const got = {
    priority: v.priority || '',
    vp_addable: v.vp_addable === true,
    scan_addable: v.scan_addable === true,
    out_of_scope: v.out_of_scope === true,
    has_poc: v.has_poc === true,
  };

  const diffs = [];
  for (const k of Object.keys(got)) {
    const exp = item.expect[k];
    if (exp === undefined) continue;
    if (JSON.stringify(exp) !== JSON.stringify(got[k])) diffs.push({ field: k, expect: exp, got: got[k] });
  }

  // ② 契约校验（用当前规则重放）
  const contracts = [];
  (st.steps || []).forEach((s, idx) => {
    const sdir = path.join(dir, 'artifacts', s.dirName || `${String(idx + 1).padStart(2, '0')}-${s.key}`);
    if (!fs.existsSync(sdir)) { contracts.push({ key: s.key, status: 'no-dir' }); return; }
    let cc = null;
    try { cc = checkContract(s.key, sdir, s, { routeChoices: st.routeChoices }); } catch (e) { contracts.push({ key: s.key, status: 'error', err: String(e.message).slice(0, 120) }); return; }
    contracts.push({ key: s.key, status: cc.ok ? 'ok' : 'fail', errors: (cc.errors || []).slice(0, 2), repro: cc.repro });
  });
  const withDir = contracts.filter(c => c.status !== 'no-dir');
  const okN = contracts.filter(c => c.status === 'ok').length;

  // ④ 效率
  const t0 = parseTs(st.createdAt), t1 = parseTs(st.finishedAt) || parseTs(st.steps?.[st.steps.length - 1]?.completedAt);
  const durMs = (t0 && t1 && t1 > t0) ? t1 - t0 : 0;
  // token 记在每步 usage 上，任务级要累加
  const tokens = (st.steps || []).reduce((n, s) => n + ((s.usage && s.usage.total_tokens) || 0), 0) || ((st.usage && st.usage.total_tokens) || 0);
  // 复现达成性优先取步骤自报的 reproState（引擎判定结果），其次取契约扫描结论
  const dpiStep = (st.steps || []).find(s => s.key === 'dpi_deploy');
  const repro = (dpiStep && dpiStep.reproState) || (contracts.find(c => c.repro && c.repro !== 'unknown') || {}).repro || '';

  results.push({
    taskId: item.taskId,
    cve: item.cve,
    expect: item.expect,
    got,
    diffs,
    contracts: { total: contracts.length, ok: okN, checked: withDir.length, details: contracts },
    repro,
    steps: (st.steps || []).length,
    tokens,
    durMs,
    taskStatus: st.status,
  });
}

// —— 汇总 ——
const valid = results.filter(r => !r.missing);
const sum = {
  total: results.length,
  missing: results.filter(r => r.missing).length,
  verdictConsistent: valid.filter(r => r.diffs.length === 0).length,
  verdictDiffs: valid.reduce((n, r) => n + r.diffs.length, 0),
  contractOk: valid.reduce((n, r) => n + r.contracts.ok, 0),
  contractChecked: valid.reduce((n, r) => n + r.contracts.checked, 0),
  reproAchieved: valid.filter(r => r.repro === 'achieved').length,
  avgSteps: valid.length ? +(valid.reduce((n, r) => n + r.steps, 0) / valid.length).toFixed(2) : 0,
  avgTokens: valid.length ? Math.round(valid.reduce((n, r) => n + r.tokens, 0) / valid.length) : 0,
  medianDurMs: (() => {
    const xs = valid.map(r => r.durMs).filter(Boolean).sort((a, b) => a - b);
    return xs.length ? xs[Math.floor(xs.length / 2)] : 0;
  })(),
};
sum.contractRate = sum.contractChecked ? +(sum.contractOk / sum.contractChecked * 100).toFixed(1) : 0;

// —— 与基线对比 ——
const base = readJson(BASELINE);
const cmp = [];
if (base && base.sum) {
  const b = base.sum;
  cmp.push(['研判一致率', `${(b.verdictConsistent / b.total * 100).toFixed(1)}%`, `${(sum.verdictConsistent / sum.total * 100).toFixed(1)}%`]);
  cmp.push(['契约通过率', `${b.contractRate}%`, `${sum.contractRate}%`]);
  cmp.push(['平均步骤数', b.avgSteps, sum.avgSteps]);
  cmp.push(['平均 Token', b.avgTokens, sum.avgTokens]);
  cmp.push(['复现达成数', b.reproAchieved, sum.reproAchieved]);
}

const regressions = [];
if (base) {
  if (sum.verdictConsistent < (base.sum.verdictConsistent || 0)) regressions.push(`研判一致数下降 ${base.sum.verdictConsistent} → ${sum.verdictConsistent}`);
  if (sum.contractRate < (base.sum.contractRate || 0) - 0.1) regressions.push(`契约通过率下降 ${base.sum.contractRate}% → ${sum.contractRate}%`);
}

// —— 报告 ——
const stamp = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 16);
const md = [];
md.push(`# 能力回归评测 · ${stamp}\n`);
md.push(`基准：\`eval/golden.json\`（${golden.count} 条，生成于 ${golden.generatedAt.slice(0, 19)}）\n`);
md.push('## 总览\n');
md.push('| 指标 | 值 |');
md.push('|---|---|');
md.push(`| 任务数 / 缺失 | ${sum.total} / ${sum.missing} |`);
md.push(`| 研判结论一致 | ${sum.verdictConsistent} / ${valid.length}（差异 ${sum.verdictDiffs} 处） |`);
md.push(`| 产物契约通过 | ${sum.contractOk} / ${sum.contractChecked}（**${sum.contractRate}%**） |`);
md.push(`| 复现达成 | ${sum.reproAchieved} |`);
md.push(`| 平均步骤 / Token | ${sum.avgSteps} / ${sum.avgTokens} |`);
md.push(`| 中位耗时 | ${(sum.medianDurMs / 3600000).toFixed(1)} h |`);
md.push('');
if (cmp.length) {
  md.push('## 与基线对比\n');
  md.push('| 指标 | 基线 | 当前 |');
  md.push('|---|---|---|');
  for (const [k, a, b] of cmp) md.push(`| ${k} | ${a} | ${b} |`);
  md.push('');
}
if (regressions.length) {
  md.push('## ⚠️ 回归\n');
  for (const r of regressions) md.push(`- ${r}`);
  md.push('');
}
const bad = valid.filter(r => r.diffs.length);
if (bad.length) {
  md.push('## 研判结论有差异\n');
  md.push('| CVE | 字段 | 期望 | 实际 |');
  md.push('|---|---|---|---|');
  for (const r of bad.slice(0, 30)) for (const d of r.diffs) md.push(`| ${r.cve} | ${d.field} | ${JSON.stringify(d.expect)} | ${JSON.stringify(d.got)} |`);
  md.push('');
}
const cf = valid.filter(r => r.contracts.checked && r.contracts.ok < r.contracts.checked);
if (cf.length) {
  md.push('## 契约未全通过\n');
  for (const r of cf.slice(0, 20)) {
    const fails = r.contracts.details.filter(c => c.status === 'fail');
    md.push(`- **${r.cve}**：${r.contracts.ok}/${r.contracts.checked}` + (fails.length ? ` —— ${fails.map(f => f.key + '：' + (f.errors || []).join('；')).join(' ｜ ').slice(0, 200)}` : ''));
  }
  md.push('');
}
const reportMd = md.join('\n');
fs.mkdirSync(EVAL, { recursive: true });
fs.writeFileSync(path.join(EVAL, `report-${stamp}.md`), reportMd, 'utf8');
fs.writeFileSync(path.join(EVAL, 'latest.md'), reportMd, 'utf8');
fs.writeFileSync(path.join(EVAL, 'latest.json'), JSON.stringify({ sum, results, regressions }, null, 1), 'utf8');
if (SAVE) fs.writeFileSync(BASELINE, JSON.stringify({ at: new Date().toISOString(), sum, results }, null, 1), 'utf8');

console.log(reportMd.slice(0, 1600));
if (SAVE) console.log(`\n已存基线：eval/baseline.json`);
if (regressions.length) console.log(`\n⚠️ 回归 ${regressions.length} 项`);
process.exit(FAIL_ON && regressions.length ? 1 : 0);
