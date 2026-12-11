// 删除「未发送」列表中匹配关键词（可取多关键词 AND）的草稿，强制点击并核对弹窗
// 用法: node scripts/delete-draft2.mjs --match "第42期" --match2 "15:48"
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const get = (n) => { const i = process.argv.indexOf('--' + n); return i >= 0 ? process.argv[i + 1] : undefined; };
const m1 = get('match'); const m2 = get('match2');
if (!m1) { console.error('需要 --match'); process.exit(1); }
const MANAGE = 'https://oa.feishu.cn/subscriptions/admin/account-admin/7589088719878654916/article-manage?role=2&pageSize=10&pageNum=0&tab=1';

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: !process.argv.includes('--show'),
  viewport: { width: 1680, height: 1050 },
  args: ['--disable-blink-features=AutomationControlled'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(MANAGE, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(5000);
const report = { target: [m1, m2].filter(Boolean), before: await page.locator('tr').count(), steps: [] };

for (let round = 1; round <= 6; round++) {
  const sel = m2 ? `tr:has-text("${m1}"):has-text("${m2}")` : `tr:has-text("${m1}")`;
  const rows = page.locator(sel);
  const n = await rows.count();
  report.steps.push({ round, rows: n });
  if (n === 0) break;
  const del = rows.first().locator('text=删除').last();
  await del.click({ force: true }).catch(e => report.steps.push({ clickErr: String(e).slice(0, 80) }));
  await page.waitForTimeout(2500);
  const dlg = page.locator('.ud__dialog, .ud__portal, [class*="dialog" i]').last();
  const btns = await dlg.locator('button').allInnerTexts().catch(() => []);
  const txt = ((await dlg.innerText().catch(() => '')) || '').replace(/\s+/g, ' ').slice(0, 160);
  report.steps.push({ dialog: txt, buttons: btns });
  const label = btns.find(b => /确定删除|确认删除|删除/.test(b)) || btns.find(b => /确定|确认/.test(b));
  if (label) {
    await dlg.locator('button', { hasText: label }).last().click({ force: true }).catch(() => {});
    await page.waitForTimeout(3000);
  } else {
    await page.keyboard.press('Escape').catch(() => {});
    break;
  }
}
report.after = await page.locator('tr').count();
await page.screenshot({ path: path.join(ROOT, 'output', 'delete-draft2.png') });
fs.writeFileSync(path.join(ROOT, 'output', 'delete-draft2.json'), JSON.stringify(report, null, 2), 'utf8');
console.log(JSON.stringify(report, null, 2).slice(0, 1200));
await ctx.close();
