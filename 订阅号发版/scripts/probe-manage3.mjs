// 探测：草稿「编辑」后的 deep link；已发送「发送详情」里的文章链接
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'config.json'), 'utf8'));
const MANAGE = 'https://oa.feishu.cn/subscriptions/admin/account-admin/7589088719878654916/article-manage?role=2&pageSize=10&pageNum=0&tab=1';

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: true, viewport: { width: 1600, height: 1000 },
  args: ['--disable-blink-features=AutomationControlled'],
});
const page = ctx.pages()[0] || await ctx.newPage();
const out = {};

// A. 草稿编辑 deep link
await page.goto(MANAGE, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(5000);
const row = page.locator('tr:has-text("DS漏洞扫描规则库更新通告")').first();
console.log('draft row count:', await row.count());
const [popup] = await Promise.all([
  page.waitForEvent('popup', { timeout: 10000 }).catch(() => null),
  row.locator('text=编辑').first().click().catch(e => console.log('click-edit err', String(e).slice(0, 120))),
]);
await page.waitForTimeout(4000);
out.draftTabUrl = popup ? popup.url() : page.url();
out.popupOpened = !!popup;

// B. 已发送 发送详情
const p2 = await ctx.newPage();
await p2.goto(MANAGE.replace('tab=1', 'tab=2'), { waitUntil: 'networkidle' }).catch(() => {});
await p2.waitForTimeout(5000);
const sentRow = p2.locator('tr:has-text("DS虚拟补丁规则库发布通告")').first();
out.sentCount = await sentRow.count();
if (out.sentCount) {
  await sentRow.locator('text=发送详情').first().click().catch(() => {});
  await p2.waitForTimeout(3500);
  out.detailDialog = await p2.evaluate(() => {
    const dlg = document.querySelector('.ud__dialog, [class*="modal" i]');
    if (!dlg) return null;
    const links = [...dlg.querySelectorAll('a[href]')].map(a => ({ t: (a.innerText || '').trim().slice(0, 30), href: a.getAttribute('href') }));
    return { text: (dlg.innerText || '').replace(/\s+/g, ' ').slice(0, 500), links };
  });
  await p2.screenshot({ path: path.join(ROOT, 'output', 'sent-detail.png') });
}
fs.writeFileSync(path.join(ROOT, 'output', 'link-probe3.json'), JSON.stringify(out, null, 2), 'utf8');
console.log(JSON.stringify(out, null, 2).slice(0, 1500));
await ctx.close();
