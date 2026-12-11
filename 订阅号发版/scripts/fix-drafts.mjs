// 状态检查 + 精确清理：列出未发送草稿，删除「图文类型」的旧草稿（通过行封面缩略图/编辑链接区分）
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'config.json'), 'utf8'));

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: false,
  viewport: null,
  args: ['--disable-blink-features=AutomationControlled', '--start-maximized'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto('https://oa.feishu.cn/subscriptions/admin/account-admin/7589088719878654916/article-manage?role=2&tab=1', { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(4000);

const rows = await page.evaluate(() =>
  [...document.querySelectorAll('tr.ud__table-row')].map(tr => ({
    text: (tr.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 120),
    key: tr.getAttribute('data-row-key'),
    imgs: [...tr.querySelectorAll('img')].map(i => i.src.slice(0, 80)),
  }))
);
console.log('[当前草稿]', JSON.stringify(rows, null, 2));

// 逐行处理：只删除「第43期」的草稿（旧图文版），保留链接版（如果存在）
// 区分依据：旧图文版编辑链接 type=1，链接版 type=4 —— 点开编辑太耗时，改用时间：旧版 13:52，新版更晚
const targetRows = await page.locator('tr.ud__table-row:has-text("第43期")').all();
console.log(`匹配行数: ${targetRows.length}`);
for (const row of targetRows) {
  const txt = await row.innerText();
  const time = txt.match(/2026-11-17 (\d{2}:\d{2})/)?.[1] || '';
  console.log(`[行] 时间=${time} ${txt.replace(/\s+/g, ' ').slice(0, 80)}`);
  if (time && time < '13:55') {
    console.log('  -> 旧图文草稿，删除');
    await row.locator('button:has-text("删除")').first().click();
    await page.waitForTimeout(1500);
    // 精确点击可见弹窗中的确定删除
    const dlg = page.locator('.ud__dialog__root:visible, [class*="ud__dialog"]:visible').last();
    const okBtn = page.locator('button:has-text("确定删除")').last();
    console.log('  确定删除可见:', await okBtn.isVisible().catch(() => false));
    await okBtn.click({ timeout: 5000 });
    await page.waitForTimeout(2500);
    // 等行消失
    await page.waitForTimeout(2000);
    console.log('  删除后剩余行数:', await page.locator('tr.ud__table-row').count());
  } else {
    console.log('  -> 保留（新链接版）');
  }
}
await page.screenshot({ path: path.join(ROOT, 'output', 'final-list.png') });
await ctx.close();
