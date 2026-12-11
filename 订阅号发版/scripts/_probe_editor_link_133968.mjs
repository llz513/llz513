// 只读探针：从订阅号文章编辑页读取「链接」字段（卡片跳转的飞书文档地址），并确认封面已设置。
// 只读不保存。
import path from 'node:path';
import fs from 'node:fs';
import { chromium } from 'playwright';

const ROOT = 'E:\\AI-应急响应\\订阅号发版';
const OUT = 'E:\\AI-应急响应\\任务\\应急漏洞响应开发\\CVE-2026-133968_20261125-121050-lvxx\\artifacts\\17-subscribe';
const EDITOR = 'https://oa.feishu.cn/subscriptions/account-admin/7589088719878654916/create-article?role=2&type=4&folderId=7711628178117217215';

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: true, viewport: { width: 1600, height: 1000 },
  args: ['--disable-blink-features=AutomationControlled'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(EDITOR, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(8000);

const out = {};
out.inputs = await page.evaluate(() => {
  const arr = [];
  document.querySelectorAll('input, textarea').forEach((el) => {
    const v = (el.value || '').trim();
    if (v) arr.push({ tag: el.tagName, ph: el.getAttribute('placeholder') || '', value: v.slice(0, 300) });
  });
  return arr;
}).catch(() => []);
out.imgs = await page.evaluate(() => [...document.querySelectorAll('img')].map(i => (i.src || '').slice(0, 160)).filter(Boolean).slice(0, 12)).catch(() => []);
await page.screenshot({ path: path.join(OUT, 'editor-link-133968.png'), fullPage: true }).catch(() => {});

fs.writeFileSync(path.join(OUT, 'editor-link-probe.json'), JSON.stringify(out, null, 2), 'utf8');
console.log(JSON.stringify(out, null, 2).slice(0, 3000));
await ctx.close();
