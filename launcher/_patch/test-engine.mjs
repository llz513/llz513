// 引擎自测：bridge 派单 / 结果合并 / 假产物拦截 / output:none 放行
import fs from 'node:fs';
import path from 'node:path';
import { createScheduler } from '../engine/scheduler.mjs';
import { resolveSkill, skillCatalog } from '../engine/worker.mjs';

const ROOT = 'E:\\AI-应急响应\\launcher\\_test';
const JOBS = path.join(ROOT, 'jobs');
fs.rmSync(ROOT, { recursive: true, force: true });
fs.mkdirSync(JOBS, { recursive: true });
fs.writeFileSync(path.join(ROOT, 'bridge.json'), JSON.stringify({ enabled: true, timeoutMs: 600000 }), 'utf8');
fs.writeFileSync(path.join(ROOT, 'bypass.json'), JSON.stringify({ until: new Date(Date.now() + 3600e3).toISOString() }), 'utf8');

const results = [];
const check = (name, cond, extra = '') => { results.push({ name, ok: !!cond, extra }); console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`); };

function makeJob(id, steps) {
  const job = {
    id, module: 'test', moduleName: '自测模块', chain: 'T', chainName: '测试链路',
    title: '自测任务 ' + id, params: { id: 'CVE-2026-0001' },
    steps: steps.map(s => ({ artifacts: [], status: 'todo', ...s })),
    status: 'running', createdAt: new Date().toISOString(),
  };
  const dir = path.join(JOBS, id);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'status.json'), JSON.stringify(job, null, 2), 'utf8');
  return { job, dir };
}

function readJob(id) { return JSON.parse(fs.readFileSync(path.join(JOBS, id, 'status.json'), 'utf8')); }
const sleep = ms => new Promise(r => setTimeout(r, ms));

// ---------- 1. skill 动态解析 ----------
const s1 = resolveSkill('ds-vpatch-release-notes');
check('skill 精确命中 ds-vpatch-release-notes', s1 && /ds-vpatch-release-notes/i.test(s1.path), s1 ? s1.path : 'null');
const s2 = resolveSkill('ds-*-release');
check('skill 通配命中 ds-*-release', s2 && /SKILL\.md$/i.test(s2.path), s2 ? path.basename(path.dirname(s2.path)) : 'null');
const s3 = resolveSkill('lark-cli');
check('skill 别名兼容 lark-cli', s3 && /SKILL\.md$/i.test(s3.path), s3 ? path.basename(path.dirname(s3.path)) : 'null');
const s4 = resolveSkill('不存在的-skill-xyz');
check('未知 skill 返回 null 且不抛错', s4 === null);
check('skill 目录清单非空', skillCatalog().includes('SKILL.md'), String(skillCatalog().split('\n').length) + ' 条');

// ---------- 2. bridge 派单 ----------
const { job: J1, dir: D1 } = makeJob('t1-bridge', [
  { key: 'rootcause', name: '根因分析', skill: 'ds-dpi-rule-create', gate: false, artifact: '分析文档' },
  { key: 'review', name: '人工复核', skill: null, gate: false, artifact: '复核确认', output: 'none' },
]);
const sch = createScheduler({ jobsDir: JOBS, apiKey: 'dummy', model: 'deepseek-chat', bypassFile: path.join(ROOT, 'bypass.json'), launcherRoot: ROOT, maxConcurrent: 3 });
sch.tick();
await sleep(150);
let t = readJob('t1-bridge');
check('step0 进入 dispatched', t.steps[0].status === 'dispatched', t.steps[0].status);
check('接单文件已生成', fs.existsSync(path.join(D1, 'dispatch', '0.json')));
let disp = null;
try { disp = JSON.parse(fs.readFileSync(path.join(D1, 'dispatch', '0.json'), 'utf8')); } catch {}
check('接单文件含完整 prompt', disp && disp.promptSystem && disp.promptSystem.length > 500, disp ? disp.promptSystem.length + ' 字符' : 'none');
check('接单文件含 skill 路径', disp && disp.skillPath && fs.existsSync(disp.skillPath), disp ? String(disp.skillPath) : 'none');
check('pending 列表可见', sch.listPending().some(p => p.jobId === 't1-bridge' && p.stepIndex === 0));

// ---------- 3. 结果合并（dsh 侧写 result.json）----------
const artDir = path.join(D1, 'artifacts');
fs.mkdirSync(artDir, { recursive: true });
const art = path.join(artDir, 'rootcause.md');
fs.writeFileSync(art, '# 根因分析\n测试内容', 'utf8');
fs.mkdirSync(path.join(D1, 'steps'), { recursive: true });
fs.writeFileSync(path.join(D1, 'steps', '0.result.json'), JSON.stringify({
  status: 'done', artifacts: [{ name: '根因分析', path: art, type: 'md' }], note: '测试产物', summary: '下一步用这个',
}), 'utf8');
sch.tick();
await sleep(100);
t = readJob('t1-bridge');
check('step0 合并为 done', t.steps[0].status === 'done', t.steps[0].status);
check('step0 产物已登记', (t.steps[0].artifacts || []).length === 1);
check('接单文件在合并后清理', !fs.existsSync(path.join(D1, 'dispatch', '0.json')));
check('step1 已派发（链式推进）', t.steps[1].status === 'dispatched', t.steps[1].status);

// ---------- 4. output:none 无产物也应 done ----------
fs.writeFileSync(path.join(D1, 'steps', '1.result.json'), JSON.stringify({
  status: 'done', artifacts: [], note: '已复核：结论通过',
}), 'utf8');
sch.tick();
await sleep(100);
t = readJob('t1-bridge');
check('output:none 步骤无产物也判 done', t.steps[1].status === 'done', t.steps[1].status);
check('任务整体 done', t.status === 'done', t.status);

// ---------- 4b. approval 步（gate=true 且有产物）：AI 跑完停 pending-approval ----------
// 临时清掉 bypass（approval 语义依赖 gate 生效）
const bypassBak = fs.readFileSync(path.join(ROOT, 'bypass.json'), 'utf8');
fs.writeFileSync(path.join(ROOT, 'bypass.json'), JSON.stringify({ until: '1970-01-01T00:00:00Z' }), 'utf8');
const { job: JA, dir: DA } = makeJob('ta-approval', [
  { key: 'judge', name: '研判', skill: 'cloud-security-vuln-judge-skill', gate: true, artifact: '研判报告 md' },
  { key: 'next', name: '下一步', skill: null, gate: false, artifact: '随便', output: 'none' },
]);
sch.tick();
await sleep(150);
let ta = readJob('ta-approval');
check('approval 步跳过 gate 直接派 AI', ta.steps[0].status === 'dispatched', ta.steps[0].status);
// 模拟 subagent 写 result
const artA = path.join(DA, 'artifacts', 'judge.md');
fs.mkdirSync(path.dirname(artA), { recursive: true });
fs.writeFileSync(artA, '# 研判报告\n结论：可增补', 'utf8');
fs.mkdirSync(path.join(DA, 'steps'), { recursive: true });
fs.writeFileSync(path.join(DA, 'steps', '0.result.json'), JSON.stringify({
  status: 'done', artifacts: [{ name: '研判', path: artA, type: 'md' }], note: '研判完成', summary: '可增补',
}), 'utf8');
sch.tick();
await sleep(100);
ta = readJob('ta-approval');
check('approval 完成后标 pending-approval（不是 done）', ta.steps[0].status === 'pending-approval', ta.steps[0].status);
check('approval 步有产物登记', (ta.steps[0].artifacts || []).length === 1);
check('下一步不自动推进', ta.steps[1].status === 'todo', ta.steps[1].status);
check('任务状态为 waiting', ta.status === 'waiting', ta.status);

// ---------- 4c. approval 放行后推进 ----------
// 模拟 /api/confirm 的核心行为：pending-approval → done + 下一步 todo
ta.steps[0].status = 'done';
ta.steps[0].approvedAt = new Date().toISOString();
ta.steps[1].status = 'todo';
ta.status = 'running';
fs.writeFileSync(path.join(DA, 'status.json'), JSON.stringify(ta, null, 2), 'utf8');
sch.tick();
await sleep(100);
ta = readJob('ta-approval');
check('放行后下一步被推进（decision 步进 waiting）', ta.steps[1].status === 'waiting', ta.steps[1].status);

// 恢复 bypass（供后续测试）
fs.writeFileSync(path.join(ROOT, 'bypass.json'), bypassBak, 'utf8');

// ---------- 5. 假产物拦截 ----------
const { job: J2, dir: D2 } = makeJob('t2-fake', [
  { key: 'rootcause', name: '根因分析', skill: null, gate: false, artifact: '分析文档' },
]);
sch.tick();
await sleep(120);
fs.mkdirSync(path.join(D2, 'steps'), { recursive: true });
fs.writeFileSync(path.join(D2, 'steps', '0.result.json'), JSON.stringify({
  status: 'done', artifacts: [{ name: '假的', path: 'E:\\AI-应急响应\\launcher\\_test\\nope.md', type: 'md' }], note: '标 done 但文件不存在',
}), 'utf8');
sch.tick();
await sleep(100);
const t2 = readJob('t2-fake');
check('假产物被判 failed', t2.steps[0].status === 'failed', t2.steps[0].status);
check('失败原因写清', /假完成|不存在/.test(t2.steps[0].note || ''), String(t2.steps[0].note).slice(0, 60));

// ---------- 6. bridge 关闭 → local 模式派发 ----------
fs.writeFileSync(path.join(ROOT, 'bridge.json'), JSON.stringify({ enabled: false, timeoutMs: 600000 }), 'utf8');
const { job: J3, dir: D3 } = makeJob('t3-local', [
  { key: 'rootcause', name: '根因分析', skill: null, gate: false, artifact: '分析文档' },
]);
sch.tick();
await sleep(400);
const t3 = readJob('t3-local');
check('local 模式下步骤变 running（走内置 worker）', ['running', 'failed'].includes(t3.steps[0].status), t3.steps[0].status);
check('local 模式不写接单文件', !fs.existsSync(path.join(D3, 'dispatch', '0.json')));

// ---------- 7. 超时回落 ----------
fs.writeFileSync(path.join(ROOT, 'bridge.json'), JSON.stringify({ enabled: true, timeoutMs: 50 }), 'utf8');
const { job: J4, dir: D4 } = makeJob('t4-timeout', [
  { key: 'rootcause', name: '根因分析', skill: null, gate: false, artifact: '分析文档' },
]);
sch.tick();
await sleep(200);
let t4 = readJob('t4-timeout');
check('接单后 20min 内保持 dispatched', t4.steps[0].status === 'dispatched', t4.steps[0].status);
await sleep(120);
sch.tick();
t4 = readJob('t4-timeout');
check('超时后回落（不再卡 dispatched）', t4.steps[0].status !== 'dispatched', t4.steps[0].status);

// ---------- 汇总 ----------
const fail = results.filter(r => !r.ok);
console.log(`\n===== ${results.length - fail.length}/${results.length} 通过 =====`);
if (fail.length) { console.log('失败项：'); fail.forEach(f => console.log('  - ' + f.name + (f.extra ? ' | ' + f.extra : ''))); process.exit(1); }
