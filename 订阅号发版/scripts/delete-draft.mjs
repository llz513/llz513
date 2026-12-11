// 删除指定关键词的草稿：先 dump 弹窗按钮，再点确认，最后校验列表
// 用法: node scripts/delete-draft.mjs --match "第42期"
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const mi = process.argv.indexOf('--match');
const MATCH = mi >= 0 ? process.argv[mi + 1] : null;
if (!MATCH) { console.error('缺少 --match'); process.exit(1); }
const MANAGE = 'https://oa.feishu.cn/subscriptions/admin/account-admin/7589088719878654916/article-manage?role=2&pageSize=10&pageNum=0&tab=1';

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: !process.argv.includes('--show'),
  viewport: { width: 1680, height: 1050 },
  args: ['--disable-blink-features=AutomationControlled'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(MANAGE, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(5000);

const report = { match: MATCH, steps: [] };
for (let round = 1; round <= 5; round++) {
  const rows = page.locator(`tr:visible:has-text("${MATCH}")`);
  const n = await rows.count();
  report.steps.push({ round, rows: n });
  if (n === 0) break;
  const row = rows.first();
  await row.hover();
  await page.waitForTimeout(700);
  await row.locator('text=删除').first().click();
  await page.waitForTimeout(2500);
  const dialog = page.locator('.ud__dialog, [class*="dialog" i]').last();
  const dlgText = (await dialog.innerText().catch(() => '')) || '';
  const btns = await dialog.locator('button').allInnerTexts().catch(() => []);
  report.steps.push({ dialog: dlgText.replace(/\s+/g, ' ').slice(0, 200), buttons: btns });
  const target = btns.find(b => /删除/.test(b)) || btns.at(-1);
  if (target) {
    await dialog.locator('button', { hasText: target }).last().click();
    await page.waitForTimeout(3500);
  }
}
const left = await page.locator(`tr:has-text("${MATCH}")`).count();
report.remaining = left;
await page.screenshot({ path: path.join(ROOT, 'output', 'delete-draft.png') });
fs.writeFileSync(path.join(ROOT, 'output', 'delete-draft.json'), JSON.stringify(report, null, 2), 'utf8');
console.log(JSON.stringify(report, null, 2));
await ctx.close();
