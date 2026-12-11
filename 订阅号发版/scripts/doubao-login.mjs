// 豆包登录：弹出浏览器窗口扫码（实践证明最快最准），登录态持久化到 profile-doubao/
// 用法: node scripts/doubao-login.mjs [--timeout 600]
// 退出码: 0 已登录 / 3 超时未完成
// 窗口置顶：Playwright 窗口受 Windows 前台锁限制，启动后主动改标题 + P/Invoke 强置顶 + 任务栏闪烁
import path from 'node:path';
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const get = (n, d) => { const i = process.argv.indexOf('--' + n); return i >= 0 ? process.argv[i + 1] : d; };
const timeoutSec = Number(get('timeout', 600));
const CHAT_URL = 'https://www.doubao.com/chat/38436193175592962';
const WINDOW_TAG = '【请扫码登录】豆包 - 发版流水线';

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile-doubao'), {
  headless: false,
  viewport: null,                                  // 跟随真实窗口
  args: ['--disable-blink-features=AutomationControlled', '--start-maximized'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(CHAT_URL, { waitUntil: 'domcontentloaded' }).catch(() => {});
await page.bringToFront().catch(() => {});

// 改窗口标题并强置顶 + 任务栏闪烁（三步都做，确保用户能看到）
async function raiseWindow() {
  try {
    await page.evaluate(tag => { document.title = tag; }, WINDOW_TAG);
    await page.waitForTimeout(800);
    const raw = execFileSync('powershell.exe', [
      '-NoLogo', '-NoProfile', '-ExecutionPolicy', 'Bypass',
      '-File', path.join(ROOT, 'scripts', 'bring-window.ps1'), '-TitleLike', WINDOW_TAG,
    ], { encoding: 'utf8', timeout: 15000 });
    console.log('  [置顶] ' + String(raw).trim());
  } catch (e) {
    console.log('  [置顶] 失败（窗口仍已打开，可在任务栏找「豆包」窗口）');
  }
}
await raiseWindow();

console.log('请在弹出的豆包窗口里点「登录」并扫码（最长等待 ' + timeoutSec + 's）。窗口已在任务栏闪烁；已登录会自动跳过。');
let ok = false;
const deadline = Date.now() + timeoutSec * 1000;
let lastRaise = Date.now();
try {
  while (Date.now() < deadline) {
    await page.waitForTimeout(2000);
    if (Date.now() - lastRaise > 30000) {   // 每 30 秒再顶一次，防止用户切走后忘记
      await raiseWindow();
      lastRaise = Date.now();
    }
    const hasEditor = await page.locator('textarea, [contenteditable="true"]').count().catch(() => 0);
    // 只在「登录」按钮消失后才算登录成功：未登录态页面也有输入框，光看输入框会误判（2026-11-18 踩坑）
    const hasLoginBtn = await page.locator('button:has-text("登录"), [class*="login-btn" i]').count().catch(() => 0);
    if (hasEditor > 0 && hasLoginBtn === 0 && !page.url().includes('login')) { ok = true; break; }
  }
} catch {}
console.log(ok ? '[成功] 已登录豆包' : '[超时] 未检测到登录完成');
if (ok) {
  // 登录成功后导出 cookies：之后生图用 storageState 注入、不再占用 profile 目录（避免多端冲突被踢）
  fs.mkdirSync(path.join(ROOT, 'auth'), { recursive: true });
  await ctx.storageState({ path: path.join(ROOT, 'auth', 'doubao.json') });
  console.log('[成功] 登录态已保存 auth/doubao.json');
}
await page.screenshot({ path: path.join(ROOT, 'output', 'doubao-login.png') }).catch(() => {});
await ctx.close();
process.exit(ok ? 0 : 3);
