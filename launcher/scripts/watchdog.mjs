/**
 * watchdog.mjs —— 双实例后端看门狗（2026-12-08）
 *
 * 背景：18081 曾因 ReferenceError 直接退出，界面只显示「操作失败」，
 * 没人发现后端已经死了半小时。这个脚本按端口探活，挂了就地拉起，并记录原因。
 *
 * 用法：
 *   node scripts/watchdog.mjs            # 探一次，挂了就拉（给计划任务用）
 *   node scripts/watchdog.mjs --verbose  # 正常也打印
 *
 * 防抖：同一端口 90 秒内最多重启一次，避免崩溃循环把机器拖垮。
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const LOG = path.join(ROOT, '_watchdog.log');
const STATE = path.join(ROOT, '_watchdog.state.json');
const VERBOSE = process.argv.includes('--verbose');
const COOLDOWN_MS = 90 * 1000;

// 只守护 81（应急+研判）。80 是历史实例，不自动拉起 —— 它跑旧代码，贸然重启可能打断在跑的任务。
const TARGETS = [
  { port: 18081, cwd: ROOT, log: path.join(ROOT, '_server.out.log'), err: path.join(ROOT, '_server.err.log') },
];

function say(msg) {
  const line = `[${new Date().toISOString().replace('T', ' ').slice(0, 19)}] ${msg}`;
  console.log(line);
  try {
    fs.appendFileSync(LOG, line + '\n', 'utf8');
    const st = fs.statSync(LOG);
    if (st.size > 200 * 1024) {   // 超过 200KB 只留尾部
      const tail = fs.readFileSync(LOG, 'utf8').split('\n').slice(-500).join('\n');
      fs.writeFileSync(LOG, tail + '\n', 'utf8');
    }
  } catch {}
}

function readState() {
  try { return JSON.parse(fs.readFileSync(STATE, 'utf8')); } catch { return {}; }
}
function writeState(o) {
  try { fs.writeFileSync(STATE, JSON.stringify(o, null, 1), 'utf8'); } catch {}
}

async function probe(port) {
  try {
    const ctrl = AbortSignal.timeout(5000);
    const r = await fetch(`http://127.0.0.1:${port}/`, { signal: ctrl });
    return r.ok || r.status < 500;
  } catch {
    return false;
  }
}

function startServer(t) {
  const out = fs.openSync(t.log, 'a');
  const err = fs.openSync(t.err, 'a');
  const child = spawn(process.execPath, ['server.mjs'], {
    cwd: t.cwd,
    detached: true,
    stdio: ['ignore', out, err],
    windowsHide: true,
  });
  child.unref();
  return child.pid;
}

const state = readState();
const now = Date.now();
let actioned = 0;

for (const t of TARGETS) {
  const alive = await probe(t.port);
  if (alive) {
    if (VERBOSE) say(`${t.port} 正常`);
    state[t.port] = { ...(state[t.port] || {}), lastOk: now };
    continue;
  }

  // 挂之前最后一条错误（便于事后定位）
  let tail = '';
  try {
    const e = fs.readFileSync(t.err, 'utf8').trim().split('\n').filter(Boolean).slice(-3).join(' | ');
    tail = e.slice(0, 400);
  } catch {}

  const last = state[t.port] || {};
  // 防抖：上一次拉起「确实救活了」才受冷却约束（避免重启风暴）；
  // 若上次拉起后仍然不通，说明没救回来，这一轮必须再试，否则服务会一直躺平。
  const cooled = last.lastRestart && now - last.lastRestart < COOLDOWN_MS;
  if (cooled && last.lastRestartOk !== false) {
    say(`${t.port} 探测失败，但 ${Math.round((now - last.lastRestart) / 1000)}s 前刚重启且已恢复，跳过（防抖）`);
    continue;
  }
  if (!last.lastRestartOk && (last.failStreak || 0) >= 3) {
    say(`${t.port} 连续 ${last.failStreak} 次拉起均失败，暂停自动拉起，需人工介入（看 _server.err.log）`);
    continue;
  }

  const pid = startServer(t);
  state[t.port] = { ...last, lastRestart: now, restarts: (last.restarts || 0) + 1, lastError: tail, lastRestartOk: null };
  say(`${t.port} 无响应 → 已拉起 node server.mjs (pid ${pid})｜上次错误：${tail || '（无）'}`);
  actioned++;

  // 服务启动要跑引擎初始化 + 作用域自检，约 10–20 秒；轮询到起来为止（最多 45 秒）
  let ok = false;
  for (let i = 0; i < 9; i++) {
    await new Promise((r) => setTimeout(r, 5000));
    ok = await probe(t.port);
    if (ok) { say(`${t.port} 拉起后 ${(i + 1) * 5}s 恢复 ✔ (pid ${pid})`); state[t.port].lastRestartOk = true; state[t.port].failStreak = 0; break; }
  }
  if (!ok) {
    say(`${t.port} 拉起后 45s 仍不通 ✘ —— 去 _server.err.log 看崩溃原因`);
    state[t.port].lastRestartOk = false;
    state[t.port].failStreak = (last.failStreak || 0) + 1;
  }
}

writeState(state);
if (!actioned && VERBOSE) say('全部正常，无需处理');
process.exit(0);
