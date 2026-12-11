// 探测「内容管理」列表结构：抓草稿行、行内链接、可否拿到文章最终链接
// 用法: node scripts/probe-manage.mjs
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'config.json'), 'utf8'));

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: true,
  viewport: { width: 1600, height: 1000 },
  args: ['--disable-blink-features=AutomationControlled'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(config.feishuSubscriptionUrl, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(3000);
console.log('base url:', page.url());

await page.locator('a:has-text("内容管理")').first().click();
await page.waitForTimeout(5000);
console.log('manage url:', page.url());

const dump = await page.evaluate(() => {
  const out = { rows: [], links: [], tabs: [] };
  document.querySelectorAll('a[href]').forEach(a => {
    const t = (a.innerText || '').replace(/\s+/g, ' ').trim();
    if (/文章|草稿|管理|订阅/.test(t)) out.links.push({ t: t.slice(0, 40), href: a.getAttribute('href') });
  });
  document.querySelectorAll('[class*="tab" i], [role="tab"]').forEach(el => {
    const t = (el.innerText || '').replace(/\s+/g, ' ').trim();
    if (t) out.tabs.push(t.slice(0, 30));
  });
  document.querySelectorAll('tr, [class*="row" i]').forEach(el => {
    const t = (el.innerText || '').replace(/\s+/g, ' ').trim();
    if (!t || t.length < 6) return;
    const a = el.querySelector('a[href]');
    out.rows.push({ text: t.slice(0, 120), href: a ? a.getAttribute('href') : null, cls: (el.className || '').toString().slice(0, 60) });
  });
  return out;
});
fs.writeFileSync(path.join(ROOT, 'output', 'manage-probe.json'), JSON.stringify(dump, null, 2), 'utf8');
await page.screenshot({ path: path.join(ROOT, 'output', 'manage-probe.png'), fullPage: false });
console.log('rows:', dump.rows.length, 'links:', dump.links.length);
await ctx.close();
