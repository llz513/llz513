// engine/worker-child.mjs — 单步 worker 的子进程入口（2026-12-08）
//
// 由 engine/wproc.mjs 以 `node worker-child.mjs <taskId> <stepIndex>` 拉起，detached 运行，
// 所以父进程（server）重启不会中断本步。收口方式：
//   · 成功/失败 → worker 自己写 steps/<i>.result.json（原有机制，父进程 merge）
//   · 退出状态 → 写 steps/<i>.exit.json
//   · 过程事件 → stdout 直写 steps/<i>.events.jsonl（父进程 tail 转 SSE）
import fs from 'node:fs';
import path from 'node:path';

import { buildDefaultLLM } from './llm-factory.mjs';
import { runWorker } from './worker.mjs';

const [taskId, idxArg] = process.argv.slice(2);
const idx = Number(idxArg);
const jobsDir = process.env.LAUNCHER_JOBS || path.join(process.cwd(), '..', '任务');
const apiKey = process.env.DEEPSEEK_API_KEY || process.env.API_KEY || '';

function writeExit(obj) {
  try {
    const p = path.join(jobsDir, taskId, 'steps', `${idx}.exit.json`);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p + '.tmp', JSON.stringify(obj, null, 1), 'utf8');
    fs.renameSync(p + '.tmp', p);
  } catch { /* ignore */ }
}

function readTask() {
  try {
    const p = path.join(jobsDir, taskId, 'status.json');
    return JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, ''));
  } catch {
    return null;
  }
}

/** 与 scheduler 里的 upstreamArtifacts 保持一致 */
function upstreamArtifacts(task, stepIndex) {
  const arts = [];
  for (const a of (task.preArtifacts || [])) arts.push(a);
  for (let i = 0; i < stepIndex; i++) for (const a of (task.steps[i].artifacts || [])) arts.push(a);
  return arts;
}

// 事件直接写 stdout（wproc 已把它重定向到 steps/<i>.events.jsonl）
function log(ev) {
  try {
    process.stdout.write(JSON.stringify({ ts: new Date().toISOString(), ...ev }) + '\n');
  } catch { /* ignore */ }
}

async function main() {
  if (!taskId || !Number.isFinite(idx)) {
    writeExit({ ok: false, error: 'bad argv' });
    process.exit(2);
  }
  const task = readTask();
  if (!task) {
    writeExit({ ok: false, error: 'task not found' });
    process.exit(3);
  }
  const jobDir = path.join(jobsDir, taskId);
  const full = {
    ...task,
    jobsDir,
    jobDir,
    stepIndex: idx,
    statusPath: path.join(jobDir, 'status.json'),
    upstreamArtifacts: upstreamArtifacts(task, idx),
  };

  let llm;
  try {
    llm = buildDefaultLLM({ dir: process.env.LAUNCHER_ROOT || process.cwd(), apiKey, quiet: true });
  } catch (e) {
    writeExit({ ok: false, error: 'llm init: ' + String(e.message || e) });
    process.exit(4);
  }

  const t0 = Date.now();
  try {
    const result = await runWorker({ llm, task: full, stepIndex: idx, log });
    writeExit({
      ok: true,
      llmCalls: result && result.llmCalls,
      totalMs: result && result.totalMs,
      wallMs: Date.now() - t0,
      finalText: String((result && result.finalText) || '').slice(0, 2000),
    });
    process.exit(0);
  } catch (e) {
    writeExit({ ok: false, error: String(e && e.message || e).slice(0, 800), wallMs: Date.now() - t0 });
    process.exit(1);
  }
}

main().catch((e) => {
  writeExit({ ok: false, error: 'uncaught: ' + String(e && e.message || e).slice(0, 500) });
  process.exit(1);
});
