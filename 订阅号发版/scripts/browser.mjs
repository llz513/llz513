// 受控 Chrome 实例管理：
//   - ensureChrome(): 若 9222 调试端口没开，则用受控 profile 启动一个 Chrome 窗口（不打扰日常浏览器）
//   - attach(): 通过 CDP 连接受控 Chrome 并新建标签页；用完 closeTab()，不关闭浏览器
// 环境变量:
//   CDP_PORT  调试端口（默认 9222）
//   CHROME_EXE  Chrome 路径（默认自动探测）
import path from 'node:path';
import fs from 'node:fs';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const CDP_PORT = Number(process.env.CDP_PORT || 9222);
export const CDP_URL = `http://127.0.0.1:${CDP_PORT}`;
const PROFILE_DIR = path.join(ROOT, 'profile-chrome');

const CHROME_CANDIDATES = [
  process.env.CHROME_EXE,
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
].filter(Boolean);

export function findChrome() {
  for (const p of CHROME_CANDIDATES) { try { if (fs.existsSync(p)) return p; } catch {} }
  return null;
}

export async function cdpAlive() {
  try {
    const r = await fetch(`${CDP_URL}/json/version`, { signal: AbortSignal.timeout(2500) });
    return r.ok;
  } catch { return false; }
}

export async function ensureChrome() {
  if (await cdpAlive()) return { started: false };
  const exe = findChrome();
  if (!exe) throw new Error('未找到 Chrome/Edge 可执行文件，请设 CHROME_EXE');
  fs.mkdirSync(PROFILE_DIR, { recursive: true });
  const child = spawn(exe, [
    `--remote-debugging-port=${CDP_PORT}`,
    `--user-data-dir=${PROFILE_DIR}`,
    '--no-first-run', '--no-default-browser-check',
    '--disable-blink-features=AutomationControlled',
    'about:blank',
  ], { detached: true, stdio: 'ignore' });
  child.unref();
  for (let i = 0; i < 30; i++) {
    await new Promise(r => setTimeout(r, 1000));
    if (await cdpAlive()) return { started: true };
  }
  throw new Error('受控 Chrome 启动后调试端口未就绪');
}

export async function attach() {
  await ensureChrome();
  const browser = await chromium.connectOverCDP(CDP_URL);
  const ctx = browser.contexts()[0];
  const page = await ctx.newPage();
  return { browser, ctx, page };
}

export async function detach({ browser, page }) {
  try { await page?.close(); } catch {}
  try { browser?.disconnect(); } catch {}
}
