// 临时探针：抓豆包聊天页上当前挡住的对话框内容与按钮文案
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CHAT_URL = 'https://www.doubao.com/chat/38436193175592962';
const outDir = path.join(ROOT, 'output');
fs.mkdirSync(outDir, { recursive: true });

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile-doubao'), {
  headless: true,
  viewport: { width: 1440, height: 900 },
  args: ['--disable-blink-features=AutomationControlled'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(CHAT_URL, { waitUntil: 'domcontentloaded' });
await page.waitForTimeout(5000);

const info = await page.evaluate(() => {
  const dialogs = [...document.querySelectorAll('[role="dialog"]')]
    .filter(d => d.offsetParent !== null || d.getClientRects().length > 0);
  return dialogs.map(d => ({
    id: d.id || null,
    text: (d.innerText || '').replace(/\s+/g, ' ').slice(0, 600),
    buttons: [...d.querySelectorAll('button')].map(b => ({
      text: (b.innerText || '').replace(/\s+/g, ' ').slice(0, 40),
      aria: b.getAttribute('aria-label'),
    })),
  }));
});
console.log(JSON.stringify({ url: page.url(), dialogs: info }, null, 2));
await page.screenshot({ path: path.join(outDir, '_dialog.png'), fullPage: false });
console.log('[shot] output/_dialog.png');
await ctx.close();
