// 探测封面 + 区域的子元素与点击后的 DOM 变化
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

// 1. dump 封面区域内部结构
const coverHtml = await page.evaluate(() => {
  const el = document.querySelector('.coverArea--moltc') || document.querySelector('[class*="cover"]');
  return el ? el.outerHTML.slice(0, 3000) : 'NOT FOUND';
});
console.log('[封面区域 HTML]\n', coverHtml);

// 2. 统计点击前后元素数，观察变化
const before = await page.evaluate(() => document.querySelectorAll('*').length);
let chooserFired = false;
page.on('filechooser', () => { chooserFired = true; });

// 点击 + 盒子的中心点
const box = page.locator('.coverArea--moltc').first();
await box.scrollIntoViewIfNeeded().catch(() => {});
const bb = await box.boundingBox();
console.log('[bbox]', JSON.stringify(bb));
if (bb) {
  await page.mouse.click(bb.x + bb.width / 2, bb.y + bb.height / 2);
}
await page.waitForTimeout(3000);
const after = await page.evaluate(() => document.querySelectorAll('*').length);
console.log(`[DOM变化] ${before} -> ${after}，filechooser=${chooserFired}`);

// 3. 若有新增，dump body 直接子级（portal 弹窗常挂在这）
if (after > before + 5) {
  const portals = await page.evaluate(() =>
    [...document.body.children].slice(-8).map(el => ({
      cls: (el.className || '').toString().slice(0, 100),
      html: el.outerHTML.slice(0, 800),
    }))
  );
  console.log('[body末尾节点]', JSON.stringify(portals, null, 2));
}
await page.screenshot({ path: path.join(ROOT, 'output', 'cover-probe2.png') });
await ctx.close();
