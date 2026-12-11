// 探测：已发送列表是否有文章链接；编辑器「预览」是否给出可分享链接
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'config.json'), 'utf8'));
const CREATE_URL = 'https://oa.feishu.cn/subscriptions/account-admin/7589088719878654916/create-article?role=2&type=4';

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: true, viewport: { width: 1600, height: 1000 },
  args: ['--disable-blink-features=AutomationControlled'],
});
const page = ctx.pages()[0] || await ctx.newPage();
const out = {};

// A. 已发送列表
await page.goto(config.feishuSubscriptionUrl, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(2500);
await page.locator('a:has-text("内容管理")').first().click();
await page.waitForTimeout(4000);
await page.locator('text=已发送').first().click().catch(() => {});
await page.waitForTimeout(4000);
out.sentRows = await page.evaluate(() => {
  const rows = [];
  document.querySelectorAll('tr').forEach(tr => {
    const t = (tr.innerText || '').replace(/\s+/g, ' ').trim();
    if (!t || /^内容 创建者/.test(t)) return;
    const as = [...tr.querySelectorAll('a[href]')].map(a => ({ t: (a.innerText || '').trim().slice(0, 20), href: a.getAttribute('href') }));
    rows.push({ text: t.slice(0, 100), hrefs: as });
  });
  return rows.slice(0, 3);
});
out.sentUrl = page.url();

// B. 打开编辑器点「预览」
const p2 = await ctx.newPage();
await p2.goto(CREATE_URL, { waitUntil: 'networkidle' }).catch(() => {});
await p2.waitForTimeout(4000);
out.editorUrl = p2.url();
out.buttons = await p2.evaluate(() => [...document.querySelectorAll('button')].map(b => (b.innerText || '').replace(/\s+/g, ' ').trim()).filter(t => t && t.length < 12));
try {
  const [pop] = await Promise.all([
    p2.waitForEvent('popup', { timeout: 8000 }).catch(() => null),
    p2.locator('button:has-text("预览")').first().click(),
  ]);
  await p2.waitForTimeout(2500);
  out.popupUrl = pop ? pop.url() : null;
  out.urlsAfterPreview = pop ? [pop.url()] : [p2.url()];
  if (pop) { await pop.waitForTimeout(2000); await pop.screenshot({ path: path.join(ROOT, 'output', 'preview-probe.png') }); }
} catch (e) { out.previewError = String(e).slice(0, 200); }
out.afterPreviewUrl = p2.url();
await p2.screenshot({ path: path.join(ROOT, 'output', 'preview-editor.png') });
fs.writeFileSync(path.join(ROOT, 'output', 'link-probe2.json'), JSON.stringify(out, null, 2), 'utf8');
console.log(JSON.stringify(out, null, 2).slice(0, 2000));
await ctx.close();
