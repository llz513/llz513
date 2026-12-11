// 飞书订阅号登录：首次运行弹出浏览器，扫码后登录态持久化到 profile/
// 用法: node scripts/login.mjs
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'config.json'), 'utf8'));
const profile = path.join(ROOT, 'profile');

const ctx = await chromium.launchPersistentContext(profile, {
  headless: false,
  viewport: { width: 1440, height: 900 },
  args: ['--disable-blink-features=AutomationControlled'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(config.feishuSubscriptionUrl, { waitUntil: 'domcontentloaded' });

console.log('请在浏览器中完成扫码登录（如已登录会自动跳过）。');
console.log('登录成功并进入订阅号后台后，回到这里按 Enter 结束并保存登录态...');

// 轮询检测是否已进入后台（URL 保留在 oa.feishu.cn/subscriptions 且无登录框）
let loggedIn = false;
for (let i = 0; i < 180; i++) {
  await page.waitForTimeout(2000);
  const url = page.url();
  if (url.includes('/subscriptions/admin') && !url.includes('login')) {
    const hasLogin = await page.locator('text=扫码登录').count().catch(() => 0);
    if (!hasLogin) { loggedIn = true; break; }
  }
}
console.log(loggedIn ? `[成功] 已进入: ${page.url()}` : '[超时] 未检测到登录完成，下次运行 login.mjs 重试');
await ctx.close();
