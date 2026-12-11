// 只读探针：打开「已发送」列表中本 CVE 那一行的「发送详情」，抓取文章公开链接。
// 不发送、不修改、不撤回。
import path from 'node:path';
import fs from 'node:fs';
import { chromium } from 'playwright';

const ROOT = 'E:\\AI-应急响应\\订阅号发版';
const OUT = 'E:\\AI-应急响应\\任务\\应急漏洞响应开发\\CVE-2026-133968_20261125-121050-lvxx\\artifacts\\17-subscribe';
const MANAGE = 'https://oa.feishu.cn/subscriptions/admin/account-admin/7589088719878654916/article-manage?role=2&pageSize=10&pageNum=0&tab=2';
const KEY = 'CVE-2026-133968';

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: true, viewport: { width: 1600, height: 1000 },
  args: ['--disable-blink-features=AutomationControlled'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(MANAGE, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(6000);

const row = page.locator(`tr:has-text("${KEY}")`).first();
const rowCount = await row.count();
console.log('row count:', rowCount);

const out = { rowCount };
if (rowCount) {
  out.rowText = (await row.innerText().catch(() => '')).replace(/\s+/g, ' ').slice(0, 400);
  const [popup] = await Promise.all([
    page.waitForEvent('popup', { timeout: 12000 }).catch(() => null),
    row.locator('text=发送详情').first().click().catch(e => console.log('click err', String(e).slice(0, 150))),
  ]);
  await page.waitForTimeout(4000);
  const target = popup || page;
  out.popupUrl = target.url();
  out.dialog = await target.evaluate(() => {
    const dlg = document.querySelector('.ud__dialog, [class*="modal" i], [class*="dialog" i]');
    const scope = dlg || document.body;
    const links = [...scope.querySelectorAll('a[href]')].map(a => ({ t: (a.innerText || '').trim().slice(0, 60), href: a.getAttribute('href') }));
    return { text: (scope.innerText || '').replace(/\s+/g, ' ').slice(0, 1200), links };
  }).catch(e => ({ err: String(e).slice(0, 200) }));
  await target.screenshot({ path: path.join(OUT, 'sent-detail-133968.png'), fullPage: true }).catch(() => {});
}

fs.writeFileSync(path.join(OUT, 'sent-detail-probe.json'), JSON.stringify(out, null, 2), 'utf8');
console.log(JSON.stringify(out, null, 2).slice(0, 4000));
await ctx.close();
