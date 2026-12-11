// 清理内容管理中含指定关键词的草稿（默认「【测试】」，可用 --match 指定）
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const config = JSON.parse((await import('node:fs')).readFileSync(path.join(ROOT, 'config.json'), 'utf8'));
const mi = process.argv.indexOf('--match');
const MATCH = mi >= 0 ? process.argv[mi + 1] : '【测试】';

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: !process.argv.includes('--show'),
  viewport: { width: 1680, height: 1050 },
  args: ['--disable-blink-features=AutomationControlled', '--start-maximized'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(config.feishuSubscriptionUrl, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(3000);

// 进入内容管理
await page.locator('a:has-text("内容管理")').first().click();
await page.waitForTimeout(4000);
console.log('URL:', page.url());

// 先 dump 列表结构
const rows = await page.evaluate(() => {
  const els = [...document.querySelectorAll('tr, [class*="row" i], [class*="item" i], [class*="list" i] li')];
  return els.map(el => ({
    cls: (el.className || '').toString().slice(0, 80),
    text: (el.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 100),
  })).filter(r => r.text).slice(0, 40);
});
console.log(JSON.stringify(rows, null, 2));

// 循环删除含【测试】的条目
let deleted = 0;
for (let round = 0; round < 10; round++) {
  // 先清掉残留弹窗
  const mask = page.locator('.ud__dialog__wrap').first();
  if (await mask.isVisible().catch(() => false)) {
    const ok = page.locator('.ud__dialog button:has-text("确定"), .ud__dialog button:has-text("删除")').last();
    if (await ok.isVisible().catch(() => false)) await ok.click().catch(() => {});
    await page.waitForTimeout(1500);
    if (await mask.isVisible().catch(() => false)) await page.keyboard.press('Escape');
    await page.waitForTimeout(1000);
  }
  const row = page.locator(`tr:has-text("${MATCH}")`).first();
  if (await row.count() === 0) break;
  const before = await page.locator(`tr:has-text("${MATCH}")`).count();
  await row.hover();
  await page.waitForTimeout(800);
  const delBtn = row.locator('button:has-text("删除")').first();
  if (await delBtn.count() === 0) { console.log('未找到删除按钮，停止'); break; }
  await delBtn.click();
  await page.waitForTimeout(1500);
  // 确认弹窗（等它关闭再继续）
  const confirm = page.locator('.ud__dialog button:has-text("确定删除"), .ud__dialog button:has-text("确定")').last();
  if (!(await confirm.isVisible().catch(() => false))) { console.log('未出现确认弹窗，停止'); break; }
  await confirm.click();
  await page.waitForSelector('.ud__dialog__wrap', { state: 'hidden', timeout: 8000 }).catch(() => {});
  await page.waitForTimeout(1500);
  // 核对这一条确实消失，没消失就停，避免空转
  if (await page.locator(`tr:has-text("${MATCH}")`).count() === before) { console.log('删除未生效，停止'); break; }
  deleted++;
  console.log(`[删除] 第 ${deleted} 条`);
}
await page.screenshot({ path: path.join(ROOT, 'output', 'cleanup-result.png') });
console.log(`完成，共删除 ${deleted} 条测试草稿`);
await ctx.close();
