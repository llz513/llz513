// reloader.mjs — 供 /api/system/reload 调用：等旧进程退出、端口释放后再启动新 server
// 纯 Node 实现（避开 PowerShell 执行策略/BOM/语法问题）
// 用法：node reloader.mjs <oldPid>
import { spawn } from 'node:child_process';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dir = path.dirname(fileURLToPath(import.meta.url));
const OLD_PID = Number(process.argv[2] || 0);
const PORT = 18080;

const sleep = ms => new Promise(r => setTimeout(r, ms));

function alive(pid) {
  if (!pid) return false;
  try { process.kill(pid, 0); return true; } catch { return false; }
}

function portOpen() {
  return new Promise(resolve => {
    const s = net.connect(PORT, '127.0.0.1');
    s.once('connect', () => { s.destroy(); resolve(true); });
    s.once('error', () => resolve(false));
    setTimeout(() => { s.destroy(); resolve(false); }, 800);
  });
}

async function main() {
  // 1) 等旧进程退出
  for (let i = 0; i < 60 && alive(OLD_PID); i++) await sleep(300);
  // 2) 等端口释放
  for (let i = 0; i < 60 && (await portOpen()); i++) await sleep(300);
  // 3) 启动新进程
  const child = spawn(process.execPath, [path.join(__dir, 'server.mjs')], {
    detached: true, stdio: 'ignore', cwd: __dir, windowsHide: true,
  });
  child.unref();
  // 4) 确认起来了
  for (let i = 0; i < 40; i++) {
    await sleep(300);
    if (await portOpen()) { process.exit(0); }
  }
  process.exit(1);
}

main();
