// 替换既有草稿的封面（不新建草稿）：打开 editorUrl → 点封面「编辑」→ 上传新图 → 确定 → 保存草稿
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cover = path.resolve(ROOT, process.argv[2] || 'output/candidate_fix2_clean.png');
const last = JSON.parse(fs.readFileSync(path.join(ROOT, 'output', 'last-publish.json'), 'utf8'));
const shotDir = path.join(ROOT, 'output');

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: true, viewport: { width: 1680, height: 1050 },
  args: ['--disable-blink-features=AutomationControlled'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(last.editorUrl, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(5000);

const bgBefore = await page.locator('.showCover--bL3qL').first().evaluate(el => getComputedStyle(el).backgroundImage).catch(() => null);
console.log('[打开草稿] 原封面 bg:', String(bgBefore).slice(0, 120));

await page.locator('.showCover--bL3qL').first().click({ force: true });
await page.waitForTimeout(2500);
await page.screenshot({ path: path.join(shotDir, 'agent-cover-dialog.png') }).catch(() => {});

// 已存在封面时点开直接进「2 裁剪封面」，先回「1 选择封面」才有上传入口
const backBtn = page.locator('.ud__dialog button:has-text("上一步"), .ud__portal button:has-text("上一步")').first();
if (await backBtn.isVisible().catch(() => false)) {
  await backBtn.click();
  console.log('[返回] 已回到「选择封面」');
  await page.waitForTimeout(2000);
  await page.screenshot({ path: path.join(shotDir, 'agent-cover-step1.png') }).catch(() => {});
}

let input = page.locator('.ud__dialog input[type=file], .ud__portal input[type=file]').last();
if (await input.count() === 0) {
  const [chooser] = await Promise.all([
    page.waitForEvent('filechooser', { timeout: 8000 }),
    page.locator('text=点击上传').first().click(),
  ]);
  await chooser.setFiles(cover);
} else {
  await input.setInputFiles(cover);
}
console.log('[上传] 新封面已提交:', cover);
await page.waitForTimeout(4500);

const nextBtn = page.locator('.ud__dialog button:has-text("下一步"), .ud__portal button:has-text("下一步")').first();
if (await nextBtn.isVisible().catch(() => false)) { await nextBtn.click(); console.log('[裁剪] 已点下一步'); await page.waitForTimeout(2500); }
for (const label of ['确定', '完成', '保存']) {
  const btn = page.locator(`.ud__dialog button:has-text("${label}"), .ud__portal button:has-text("${label}")`).last();
  if (await btn.isVisible().catch(() => false)) { await btn.click(); console.log('[确认] 已点', label); await page.waitForTimeout(2500); break; }
}
await page.screenshot({ path: path.join(shotDir, 'agent-cover-after-upload.png') }).catch(() => {});

await page.locator('button:has-text("保存")').first().click();
await page.waitForTimeout(2500);
const bgAfter = await page.locator('.showCover--bL3qL').first().evaluate(el => getComputedStyle(el).backgroundImage).catch(() => null);
const shot = path.join(shotDir, `publish-result-${new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)}.png`);
await page.screenshot({ path: shot, fullPage: true });
fs.copyFileSync(shot, path.join(shotDir, 'publish-result.png'));
const result = { ...last, at: new Date().toISOString(), state: '草稿', screenshot: path.relative(ROOT, shot).replaceAll('\\', '/'), coverChanged: bgBefore !== bgAfter };
fs.writeFileSync(path.join(shotDir, 'last-publish.json'), JSON.stringify(result, null, 2), 'utf8');
console.log('[结果] 封面已替换:', bgBefore !== bgAfter, '截图:', result.screenshot);
await ctx.close();
