// 页面结构探测：打开订阅号 article-card 页面，输出可交互元素，用于校准发布脚本选择器
// 用法: node scripts/explore.mjs
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'config.json'), 'utf8'));

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: false,
  viewport: { width: 1440, height: 900 },
  args: ['--disable-blink-features=AutomationControlled'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(config.feishuSubscriptionUrl, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(3000);

console.log('URL:', page.url());
console.log('TITLE:', await page.title());

const dump = await page.evaluate(() => {
  const pick = (el) => ({
    tag: el.tagName.toLowerCase(),
    text: (el.innerText || el.value || el.placeholder || '').trim().slice(0, 60),
    cls: (el.className || '').toString().slice(0, 80),
    role: el.getAttribute('role'),
    testid: el.getAttribute('data-testid') || el.getAttribute('data-test-id'),
  });
  const els = [...document.querySelectorAll('button, [role="button"], input, textarea, [contenteditable="true"], a')];
  return els.slice(0, 120).map(pick);
});
console.log(JSON.stringify(dump, null, 2));
fs.writeFileSync(path.join(ROOT, 'output', 'explore.json'), JSON.stringify(dump, null, 2));
await page.screenshot({ path: path.join(ROOT, 'output', 'explore.png'), fullPage: false });
console.log('已保存 output/explore.json 和 output/explore.png');
console.log('浏览器保持打开 120 秒，你可以手动点到"新建文章"页面，我再抓一次编辑器结构...');
await page.waitForTimeout(120000);
await ctx.close();
