// 探测「图文」编辑器：点击后监听新标签页/弹窗，dump 所有页面的可交互元素
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'config.json'), 'utf8'));

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: false,
  viewport: null,
  args: ['--disable-blink-features=AutomationControlled', '--start-maximized'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(config.feishuSubscriptionUrl, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(3000);

// 点击图文卡片（点卡片容器而非标题文本）
const popupPromise = ctx.waitForEvent('page', { timeout: 10000 }).catch(() => null);
await page.locator('div.title--KedYz', { hasText: '图文' }).first().click().catch(async () => {
  await page.locator('text=图文').first().click();
});
const popup = await popupPromise;

let editor = page;
if (popup) {
  console.log('[新标签页] 编辑器在新页面打开');
  editor = popup;
  await editor.waitForLoadState('domcontentloaded').catch(() => {});
}
await editor.waitForTimeout(5000);
await editor.bringToFront().catch(() => {});
console.log('编辑器 URL:', editor.url());
console.log('编辑器 TITLE:', await editor.title());

const dump = await editor.evaluate(() => {
  const pick = (el) => ({
    tag: el.tagName.toLowerCase(),
    text: (el.innerText || el.value || el.placeholder || el.getAttribute('aria-label') || '').trim().slice(0, 50),
    cls: (el.className || '').toString().slice(0, 120),
    role: el.getAttribute('role'),
    type: el.getAttribute('type'),
    accept: el.getAttribute('accept'),
    ce: el.getAttribute('contenteditable'),
  });
  return [...document.querySelectorAll('button, [role="button"], input, textarea, [contenteditable], [class*="upload" i], [class*="cover" i], [class*="editor" i]')]
    .slice(0, 200).map(pick);
});
fs.writeFileSync(path.join(ROOT, 'output', 'editor-explore.json'), JSON.stringify({ url: editor.url(), items: dump }, null, 2));
console.log(JSON.stringify(dump, null, 2));
await editor.screenshot({ path: path.join(ROOT, 'output', 'editor-explore.png') });
console.log('已保存 editor-explore.json / editor-explore.png');
await ctx.close();
