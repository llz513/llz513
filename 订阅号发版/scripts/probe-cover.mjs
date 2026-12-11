// 探测封面上传交互：点击封面 + 区域，观察弹窗/文件输入框
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CREATE_URL = 'https://oa.feishu.cn/subscriptions/account-admin/7589088719878654916/create-article?role=2&type=1';

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: false,
  viewport: null,
  args: ['--disable-blink-features=AutomationControlled', '--start-maximized'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(CREATE_URL, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(4000);

// 滚动到封面区域并点击
await page.locator('div.coverArea--moltc').first().scrollIntoViewIfNeeded().catch(() => {});
await page.locator('div.coverArea--moltc').first().click();
await page.waitForTimeout(2500);

const dump = await page.evaluate(() => {
  const pick = (el) => ({
    tag: el.tagName.toLowerCase(),
    text: (el.innerText || el.placeholder || el.getAttribute('aria-label') || '').trim().slice(0, 60),
    cls: (el.className || '').toString().slice(0, 120),
    type: el.getAttribute('type'),
    accept: el.getAttribute('accept'),
    visible: !!(el.offsetWidth || el.offsetHeight),
  });
  return [...document.querySelectorAll('input, button, [role="dialog"] [class*="tab"], [class*="modal" i] *, [class*="dialog" i] button, [class*="upload" i]')]
    .slice(0, 100).map(pick);
});
console.log(JSON.stringify(dump, null, 2));
fs.writeFileSync(path.join(ROOT, 'output', 'cover-explore.json'), JSON.stringify(dump, null, 2));
await page.screenshot({ path: path.join(ROOT, 'output', 'cover-explore.png') });
console.log('浏览器保持 90 秒，可手动观察封面弹窗');
await page.waitForTimeout(90000);
await ctx.close();
