// 用受控 Chrome 检查豆包/飞书订阅号登录态（不打扰日常浏览器）
import { attach, detach } from './browser.mjs';

const { browser, page } = await attach();
const out = {};
await page.goto('https://www.doubao.com/chat/38436193175592962', { waitUntil: 'domcontentloaded' }).catch(() => {});
await page.waitForTimeout(8000);
out.doubao = {
  url: page.url(),
  hasEditor: await page.locator('textarea, [contenteditable="true"]').count().catch(() => 0),
  hasLogin: await page.locator('text=登录').count().catch(() => 0),
};
await page.goto('https://oa.feishu.cn/subscriptions/admin/account-admin/7589088719878654916/article-card?role=2', { waitUntil: 'domcontentloaded' }).catch(() => {});
await page.waitForTimeout(8000);
out.feishu = {
  url: page.url(),
  loginRedirect: page.url().includes('login') || page.url().includes('passport'),
  hasContent: await page.locator('text=新建内容').count().catch(() => 0),
};
console.log(JSON.stringify(out, null, 2));
await detach({ browser, page });
