/**
 * build-golden.mjs —— 从存量任务里抽评测基准（2026-12-08）
 *
 * 思路：1522 条已研判 + 1400+ 份报告就是现成的标注集。挑「数据完整、覆盖各类型」的一批
 * 当 golden set，之后每次改 prompt / 换模型 / 调契约，都用 eval.mjs 回放比对。
 *
 * 覆盖维度（按类型分层抽样，避免全挑同类）：
 *   - 优先级 P0/P1/P2/P3
 *   - 可增补 vp/scan 四种组合
 *   - 复现达成 / 未复现
 *   - 范围外(out_of_scope)
 *
 * 用法：node scripts/build-golden.mjs [--n 40]
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const OUT_DIR = path.join(ROOT, 'eval');
const ROOTS = ['E:\\AI-应急响应\\任务', 'E:\\AI\\任务'];

const args = process.argv.slice(2);
const N = (() => { const i = args.indexOf('--n'); return i >= 0 ? Number(args[i + 1]) || 40 : 40; })();

function listDirs(dir) {
  try { return fs.readdirSync(dir, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name); } catch { return []; }
}
function readJson(p) {
  try { return JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, '')); } catch { return null; }
}

const pool = [];
for (const root of ROOTS) {
  for (const mod of listDirs(root)) {
    for (const task of listDirs(path.join(root, mod))) {
      const tdir = path.join(root, mod, task);
      const st = readJson(path.join(tdir, 'status.json'));
      if (!st) continue;
      const cve = (task.toUpperCase().match(/^(CVE-\d{4}-\d{3,})/) || [])[0];
      if (!cve) continue;
      if (!Array.isArray(st.steps) || !st.steps.length) continue;

      // 找研判步产物
      const artRoot = path.join(tdir, 'artifacts');
      let verdict = null, intel = null;
      for (const ad of listDirs(artRoot)) {
        if (!/judge/i.test(ad)) continue;
        verdict = verdict || readJson(path.join(artRoot, ad, 'verdict.json'));
        intel = intel || readJson(path.join(artRoot, ad, 'intel.json'));
      }
      const v = verdict ? (verdict.verdict || verdict) : null;

      // 只收「数据相对完整」的：有 verdict 且任务至少跑到一半
      const doneN = st.steps.filter(s => s.status === 'done').length;
      if (!v) continue;
      if (doneN < Math.ceil(st.steps.length / 2)) continue;

      const reproStep = st.steps.find(s => s.key === 'dpi_deploy');
      pool.push({
        taskId: mod + '/' + task,
        cve,
        root,
        priority: v.priority || '',
        vp: v.vp_addable === true,
        scan: v.scan_addable === true,
        outOfScope: v.out_of_scope === true,
        hasPoc: v.has_poc === true,
        repro: reproStep ? (reproStep.reproState || '') : '',
        stepKeys: st.steps.map(s => s.key),
        doneN,
        totalN: st.steps.length,
        taskStatus: st.status,
        usageTotal: (st.usage && st.usage.total_tokens) || 0,
      });
    }
  }
}

console.log(`候选任务 ${pool.length} 个`);

// 分层抽样：先按 (priority, vp, scan, outOfScope, repro) 分组，组内取 doneN 最高的
const buckets = new Map();
for (const p of pool) {
  const key = [p.priority, p.vp ? 'vp1' : 'vp0', p.scan ? 'sc1' : 'sc0', p.outOfScope ? 'oos' : 'in', p.repro || '-'].join('|');
  if (!buckets.has(key)) buckets.set(key, []);
  buckets.get(key).push(p);
}
for (const arr of buckets.values()) arr.sort((a, b) => b.doneN - a.doneN || a.taskId.localeCompare(b.taskId));

const picked = [];
const keys = [...buckets.keys()].sort();
// 轮转抽取，保证覆盖优先于数量
let round = 0;
while (picked.length < N) {
  let added = 0;
  for (const k of keys) {
    const arr = buckets.get(k);
    if (round < arr.length && picked.length < N) { picked.push(arr[round]); added++; }
  }
  if (!added) break;
  round++;
}

fs.mkdirSync(OUT_DIR, { recursive: true });
const out = {
  generatedAt: new Date().toISOString(),
  note: '静态回归基准：比对研判结论一致性 + 产物契约通过率。改 prompt/换模型/改契约后跑 eval.mjs 对比。',
  count: picked.length,
  coverage: {
    byPriority: picked.reduce((m, p) => (m[p.priority || '?'] = (m[p.priority || '?'] || 0) + 1, m), {}),
    outOfScope: picked.filter(p => p.outOfScope).length,
    reproAchieved: picked.filter(p => p.repro === 'achieved').length,
    reproEnvReady: picked.filter(p => p.repro === 'env-ready').length,
  },
  items: picked.map(p => ({
    taskId: p.taskId,
    cve: p.cve,
    expect: {
      priority: p.priority,
      vp_addable: p.vp,
      scan_addable: p.scan,
      out_of_scope: p.outOfScope,
      has_poc: p.hasPoc,
      repro_state: p.repro,
      step_keys: p.stepKeys,
    },
  })),
};
const file = path.join(OUT_DIR, 'golden.json');
fs.writeFileSync(file, JSON.stringify(out, null, 1), 'utf8');
console.log(`已写 ${file}：${picked.length} 条`);
console.log('覆盖：', JSON.stringify(out.coverage));
