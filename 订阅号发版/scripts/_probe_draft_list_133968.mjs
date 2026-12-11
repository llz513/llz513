// 只读探针：导出订阅号后台「未发送」列表的标题/时间/编辑链接，用于确认是否已有本 CVE 草稿。
// 不点击编辑、不新建、不删除、不提交。
import path from 'node:path';
import fs from 'node:fs';
import { chromium } from 'playwright';

const ROOT = 'E:\\AI-应急响应\\订阅号发版';
const OUT = 'E:\\AI-应急响应\\任务\\应急漏洞响应开发\\CVE-2026-133968_20261125-121050-lvxx\\artifacts\\17-subscribe';
const MANAGE = 'https://oa.feishu.cn/subscriptions/admin/account-admin/7589088719878654916/article-manage?role=2&pageSize=10&pageNum=0&tab=1';

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: true, viewport: { width: 1600, height: 1000 },
  args: ['--disable-blink-features=AutomationControlled'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(MANAGE, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(6000);

const rows = await page.evaluate(() => {
  const out = [];
  document.querySelectorAll('tr').forEach((tr) => {
    const t = (tr.innerText || '').replace(/\s+/g, ' ').trim();
    if (!t) return;
    const links = [...tr.querySelectorAll('a[href]')].map(a => a.getAttribute('href'));
    out.push({ text: t.slice(0, 300), links });
  });
  return out;
});

const bodyText = await page.evaluate(() => (document.body.innerText || '').replace(/\s+/g, ' ').slice(0, 3000));
await page.screenshot({ path: path.join(OUT, 'draft-list-probe.png'), fullPage: true }).catch(() => {});

const res = { url: page.url(), rows, bodyText };
fs.writeFileSync(path.join(OUT, 'draft-list-probe.json'), JSON.stringify(res, null, 2), 'utf8');
console.log(JSON.stringify(res, null, 2).slice(0, 4000));
await ctx.close();
