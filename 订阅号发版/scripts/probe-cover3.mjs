// 深度探测封面点击：记录网络请求、DOM 新增、新增 file input
import path from 'node:path';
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

const requests = [];
page.on('request', r => { if (!/\.(js|css|png|jpg|svg|woff)/.test(r.url())) requests.push(`${r.method()} ${r.url().slice(0, 150)}`); });

await page.goto(CREATE_URL, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(4000);

// 方式1: JS el.click()
let info = await page.evaluate(() => {
  const el = document.querySelector('.coverArea--moltc .empty--ohiRH, .coverArea--moltc > div');
  if (!el) return 'NOT FOUND';
  el.click();
  return 'clicked: ' + el.className;
});
console.log('[方式1 el.click]', info);
await page.waitForTimeout(3000);
console.log('[新增 file input]', await page.locator('input[type=file]').count());
console.log('[网络请求]', JSON.stringify(requests, null, 2));
await page.screenshot({ path: path.join(ROOT, 'output', 'cover-probe3.png') });

// 方式2: 若页面出现弹窗/浮层，dump 最顶层元素
const top = await page.evaluate(() => {
  const els = [...document.querySelectorAll('body > div')];
  return els.slice(-5).map(e => ({ cls: (e.className || '').toString().slice(0, 120), html: e.outerHTML.slice(0, 500) }));
});
console.log('[body 顶层节点]', JSON.stringify(top, null, 2));
await ctx.close();
