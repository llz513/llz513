// engine/wproc.mjs — 把 worker 放到**独立子进程**执行（2026-12-08）
//
// 解决的问题：
//   原来是 `await runWorker(...)` 内联在 scheduler 的 async IIFE 里，server 一重启
//   （改代码/崩溃/watchdog 拉起）在跑的步骤就整体丢失 —— CVE-2026-141353 因此
//   中断过一次，只能整步重跑，前面 4 小时的探测白烧。
//
// 现在的模型：
//   父进程 → spawn(detached) → worker-child.mjs
//   子进程自己跑完并写 steps/<i>.result.json，父进程只负责：
//     ① 记 pid 到 _workers/<task>/<i>.pid.json
//     ② tail steps/<i>.events.jsonl 转发 SSE 事件
//     ③ 子进程退出后 mergeResult
//     ④ 父进程重启时能按 pid 存活情况**重新接上**在跑的步骤
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// 注意：不能用 new URL().pathname —— 中文目录会被百分号编码，
// spawn 时找不到脚本。必须走 fileURLToPath。
const CHILD = path.join(path.dirname(fileURLToPath(import.meta.url)), 'worker-child.mjs');

function dirOf(jobDir) {
  return path.join(jobDir, '_workers');
}
function metaPath(jobDir, idx) {
  return path.join(dirOf(jobDir), `${idx}.proc.json`);
}
function eventsPath(jobDir, idx) {
  return path.join(jobDir, 'steps', `${idx}.events.jsonl`);
}
function exitPath(jobDir, idx) {
  return path.join(jobDir, 'steps', `${idx}.exit.json`);
}

/** 进程是否还活着（EPERM 也算活着：不是本用户的进程但存在） */
export function pidAlive(pid) {
  const n = Number(pid);
  if (!Number.isFinite(n) || n <= 0) return false;
  try {
    process.kill(n, 0);
    return true;
  } catch (e) {
    return e && e.code === 'EPERM';
  }
}

export function readProc(jobDir, idx) {
  try {
    return JSON.parse(fs.readFileSync(metaPath(jobDir, idx), 'utf8'));
  } catch {
    return null;
  }
}

function writeProc(jobDir, idx, obj) {
  try {
    fs.mkdirSync(dirOf(jobDir), { recursive: true });
    const p = metaPath(jobDir, idx);
    fs.writeFileSync(p + '.tmp', JSON.stringify(obj, null, 1), 'utf8');
    fs.renameSync(p + '.tmp', p);
  } catch { /* ignore */ }
}

export function readExit(jobDir, idx) {
  try {
    return JSON.parse(fs.readFileSync(exitPath(jobDir, idx), 'utf8'));
  } catch {
    return null;
  }
}

export function clearProc(jobDir, idx) {
  for (const p of [metaPath(jobDir, idx), exitPath(jobDir, idx), eventsPath(jobDir, idx)]) {
    try { fs.rmSync(p, { force: true }); } catch { /* ignore */ }
  }
}

/** 把事件文件里 fromOffset 之后的行读出来（父进程 tail 用） */
export function readEventsFrom(jobDir, idx, fromOffset = 0) {
  const p = eventsPath(jobDir, idx);
  let buf;
  try {
    const fd = fs.openSync(p, 'r');
    const size = fs.fstatSync(fd).size;
    const start = Math.min(fromOffset, size);
    const len = size - start;
    buf = Buffer.alloc(len);
    if (len > 0) fs.readSync(fd, buf, 0, len, start);
    fs.closeSync(fd);
    return { text: buf.toString('utf8'), offset: size };
  } catch {
    return { text: '', offset: fromOffset };
  }
}

/**
 * 启动子进程跑某一步。
 * @returns {{ pid:number, done:Promise<{code:number|null, signal:string|null}> }}
 */
export function spawnWorker({ jobDir, idx, taskId, log, jobsDir, launcherRoot }) {
  fs.mkdirSync(path.dirname(eventsPath(jobDir, idx)), { recursive: true });
  // 每轮重跑重置事件/退出文件（result.json 由 resetResult 处理，这里不动）
  try { fs.rmSync(eventsPath(jobDir, idx), { force: true }); } catch {}
  try { fs.rmSync(exitPath(jobDir, idx), { force: true }); } catch {}

  const out = fs.openSync(eventsPath(jobDir, idx), 'a');
  const child = spawn(process.execPath, [CHILD, String(taskId), String(idx)], {
    cwd: process.cwd(),
    detached: true,              // 关键：父进程退出后子进程继续
    stdio: ['ignore', out, out], // stdout/stderr 都落到 events 文件
    env: {
      ...process.env,
      DSH_WORKER_CHILD: '1',
      // 子进程要自己定位任务目录与配置根，这两个必须显式传
      ...(jobsDir ? { LAUNCHER_JOBS: String(jobsDir) } : {}),
      ...(launcherRoot ? { LAUNCHER_ROOT: String(launcherRoot) } : {}),
    },
  });
  child.unref();

  writeProc(jobDir, idx, {
    pid: child.pid,
    taskId,
    idx,
    startedAt: new Date().toISOString(),
  });
  if (log) log({ type: 'worker-spawned', pid: child.pid, step: idx + 1 });

  const done = new Promise((resolve) => {
    child.on('exit', (code, signal) => {
      // 子进程自己也会写 exit.json（异常时可能没写，这里兜底）
      const cur = readExit(jobDir, idx);
      resolve({ code, signal, exitInfo: cur });
    });
    child.on('error', (e) => resolve({ code: -1, signal: 'spawn-error', error: String(e.message || e) }));
  });
  return { pid: child.pid, child, done };
}

/**
 * 父进程重启后"重新接上"一个还在跑的子进程。
 * 返回 done Promise（进程已死则立刻 resolve）。
 */
export function reattach({ jobDir, idx, log }) {
  const meta = readProc(jobDir, idx);
  if (!meta || !pidAlive(meta.pid)) return null;
  if (log) log({ type: 'worker-reattached', pid: meta.pid, step: idx + 1 });
  const done = new Promise((resolve) => {
    const iv = setInterval(() => {
      if (!pidAlive(meta.pid)) {
        clearInterval(iv);
        resolve({ code: null, signal: 'reattach-exited', exitInfo: readExit(jobDir, idx) });
      }
    }, 3000);
    if (iv.unref) iv.unref();
  });
  return { pid: meta.pid, done };
}
