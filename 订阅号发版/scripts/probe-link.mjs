// 探测「云文档或链接」类型编辑器结构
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

const popupPromise = ctx.waitForEvent('page', { timeout: 10000 }).catch(() => null);
await page.locator('div.title--KedYz', { hasText: '云文档或链接' }).first().click();
const popup = await popupPromise;
const editor = popup || page;
await editor.waitForTimeout(5000);
console.log('URL:', editor.url());
console.log('TITLE:', await editor.title());

const dump = await editor.evaluate(() => {
  const pick = (el) => ({
    tag: el.tagName.toLowerCase(),
    text: (el.innerText || el.value || el.placeholder || '').trim().slice(0, 60),
    cls: (el.className || '').toString().slice(0, 120),
    type: el.getAttribute('type'),
    accept: el.getAttribute('accept'),
  });
  return [...document.querySelectorAll('input, textarea, button, [role="checkbox"], [class*="cover" i], [class*="link" i]')]
    .slice(0, 80).map(pick);
});
console.log(JSON.stringify(dump, null, 2));
fs.writeFileSync(path.join(ROOT, 'output', 'link-editor.json'), JSON.stringify({ url: editor.url(), items: dump }, null, 2));
await editor.screenshot({ path: path.join(ROOT, 'output', 'link-editor.png') });
await ctx.close();
