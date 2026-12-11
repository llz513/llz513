// 快速检查豆包登录态（无头，只读）
// 优先用 auth/doubao.json 的 cookies 检查（与生图一致），否则用 persistent profile
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const AUTH = path.join(ROOT, 'auth', 'doubao.json');

let browser = null;
let ctx = null;
try {
  if (fs.existsSync(AUTH)) {
    browser = await chromium.launch({ headless: true });
    ctx = await browser.newContext({ storageState: AUTH, viewport: { width: 1440, height: 900 } });
  } else {
    ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile-doubao'), {
      headless: true, viewport: { width: 1440, height: 900 },
      args: ['--disable-blink-features=AutomationControlled'],
    });
  }
  const page = ctx.pages()[0] || await ctx.newPage();
  await page.goto('https://www.doubao.com/chat', { waitUntil: 'domcontentloaded' });
  await page.waitForTimeout(8000);
  const hasEditor = await page.locator('textarea, [contenteditable="true"]').count().catch(() => 0);
  const hasLogin = await page.locator('button:has-text("登录"), [class*="login-btn" i]').count().catch(() => 0);
  console.log(JSON.stringify({ url: page.url(), hasEditor, hasLogin, via: fs.existsSync(AUTH) ? 'storageState' : 'profile' }));
} finally {
  if (browser) await browser.close().catch(() => {});
  else if (ctx) await ctx.close().catch(() => {});
}
