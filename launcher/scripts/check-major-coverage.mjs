#!/usr/bin/env node
/**
 * 重大漏洞覆盖校验（建议①落地）
 *
 * 拿《DS规则重点漏洞响应》161 条业务基线，比对我们的三个池子，找出监听盲区：
 *   ① 已研判池  watch/state/results.jsonl
 *   ② 待研判池  watch/state/pending.json
 *   ③ 已建任务  <项目根>\任务\**\status.json
 *
 * 用法：
 *   node scripts/check-major-coverage.mjs            # 只看结论
 *   node scripts/check-major-coverage.mjs --write    # 另存 md 到知识库
 *   node scripts/check-major-coverage.mjs --json     # 机器可读输出
 */
import fs from 'node:fs';
import path from 'node:path';

const WSTATE = 'E:\\AI\\skills\\daily-vuln-brief\\watch\\state';
const JOBS = 'E:\\AI-应急响应\\任务';
const BASELINE = path.join(WSTATE, 'major-vuln-baseline.json');
const OUT_MD = 'E:\\AI-应急响应\\漏洞复现知识库\\重大漏洞覆盖校验.md';
const wantWrite = process.argv.includes('--write');
const wantJson = process.argv.includes('--json');

const readJson = (p) => { try { return JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, '')); } catch { return null; } };
const norm = (s) => String(s || '').trim().toUpperCase();

// ① 基线
const base = readJson(BASELINE);
if (!base || !Array.isArray(base.ids)) { console.error('读不到基线：' + BASELINE); process.exit(1); }
const baseIds = [...new Set(base.ids.map(norm))].filter(Boolean);

// ② 三个池子
const judged = new Map();       // id -> {priority, at}
try {
  for (const ln of fs.readFileSync(path.join(WSTATE, 'results.jsonl'), 'utf8').split('\n')) {
    if (!ln.trim()) continue;
    let o; try { o = JSON.parse(ln); } catch { continue; }
    const r = o.result || {};
    const id = norm(r.cve_id || (o.ids || [])[0]);
    if (id) judged.set(id, { priority: r.priority || '', at: o.create_time || 0 });
  }
} catch {}

const pending = new Set();
try {
  const pj = readJson(path.join(WSTATE, 'pending.json'));
  for (const m of (pj.msgs || [])) (m.ids || []).forEach(x => pending.add(norm(x)));
} catch {}

const tasks = new Map();        // id -> jobId
(function walk(dir, depth) {
  if (depth > 3) return;
  let ents = [];
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { walk(p, depth + 1); continue; }
    if (e.name !== 'status.json') continue;
    const jobDir = path.dirname(p);
    const m = path.basename(jobDir).match(/^((?:CVE|AVE|CNVD|CNNVD)-\d{4}-\d{4,})/i);
    if (m) tasks.set(norm(m[1]), path.relative(JOBS, jobDir));
  }
})(JOBS, 0);

// ③ 统计
const hitJudged = baseIds.filter(x => judged.has(x));
const hitPending = baseIds.filter(x => pending.has(x));
const hitTask = baseIds.filter(x => tasks.has(x));
const hitAny = new Set([...hitJudged, ...hitPending, ...hitTask]);
const gap = baseIds.filter(x => !hitAny.has(x));

const isInternal = (id) => /^AVE-/.test(id);
const gapAve = gap.filter(isInternal);
const gapCve = gap.filter(x => !isInternal(x));

const pct = (n) => ((n / baseIds.length) * 100).toFixed(1) + '%';

const rep = {
  generatedAt: new Date().toISOString(),
  baseline: { file: BASELINE, count: baseIds.length, updated: base.updated || '' },
  coverage: {
    judged: hitJudged.length, pending: hitPending.length, task: hitTask.length,
    any: hitAny.size, gap: gap.length, pct: pct(hitAny.size),
  },
  gap: { total: gap.length, aveInternal: gapAve.length, externalCve: gapCve.length, ids: gap },
  details: {
    judged: hitJudged.map(id => ({ id, priority: (judged.get(id) || {}).priority || '' })),
    task: hitTask.map(id => ({ id, job: tasks.get(id) })),
  },
};

if (wantJson) { console.log(JSON.stringify(rep, null, 2)); process.exit(0); }

console.log('=== 重大漏洞覆盖校验 ===');
console.log('基线：%s 条（%s）', rep.baseline.count, rep.baseline.updated || '未标注更新时间');
console.log('命中：已研判 %d / 待研判 %d / 已建任务 %d  → 去重后 %d 条（%s）',
  rep.coverage.judged, rep.coverage.pending, rep.coverage.task, rep.coverage.any, rep.coverage.pct);
console.log('缺口：%d 条（AVE 内部编号 %d 条 · 外部 CVE %d 条）',
  rep.gap.total, rep.gap.aveInternal, rep.gap.externalCve);
console.log('');
console.log('已命中明细：');
rep.details.judged.forEach(x => console.log('  %s  %s', x.id, x.priority || '(未定级)'));
rep.details.task.forEach(x => console.log('  %s  → %s', x.id, x.job));
console.log('');
console.log('缺口前 20：', gap.slice(0, 20).join(', '));

if (wantWrite) {
  const md = [
    '# 重大漏洞覆盖校验（自动生成）',
    '',
    `> 生成时间：${rep.generatedAt}`,
    `> 基线：${rep.baseline.count} 条（\`${rep.baseline.file}\`，更新 ${rep.baseline.updated || '未标注'}）`,
    '',
    '## 总览',
    '',
    '| 项 | 条数 |',
    '|---|---|',
    `| 基线总数 | ${rep.baseline.count} |`,
    `| 已研判命中 | ${rep.coverage.judged} |`,
    `| 待研判池命中 | ${rep.coverage.pending} |`,
    `| 已建任务命中 | ${rep.coverage.task} |`,
    `| **去重后覆盖** | **${rep.coverage.any}（${rep.coverage.pct}）** |`,
    `| **缺口** | **${rep.gap.total}**（AVE 内部 ${rep.gap.aveInternal} · 外部 CVE ${rep.gap.externalCve}） |`,
    '',
    '## 缺口清单',
    '',
    '> AVE 开头的是内部情报编号，外部监听源不会推送 —— 这部分需要走内部情报渠道补；',
    '> CVE 开头的说明是外部源漏抓，需要补进监听白名单。',
    '',
    gap.map(x => '- `' + x + '`' + (isInternal(x) ? '（内部编号）' : '')).join('\n'),
    '',
  ].join('\n');
  fs.writeFileSync(OUT_MD, md, 'utf8');
  console.log('\n已写报告：' + OUT_MD);
}
