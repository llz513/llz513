// 只读探针：用 folderId 拼出本 CVE 订阅号文章的编辑页/内容管理链接，并打开编辑页确认标题与正文归属。
// 只打开不保存、不发送。
import path from 'node:path';
import fs from 'node:fs';
import { chromium } from 'playwright';

const ROOT = 'E:\\AI-应急响应\\订阅号发版';
const OUT = 'E:\\AI-应急响应\\任务\\应急漏洞响应开发\\CVE-2026-133968_20261125-121050-lvxx\\artifacts\\17-subscribe';
const ACCT = '7589088719878654916';
const FOLDER = '7711628178117217215';
const EDITOR = `https://oa.feishu.cn/subscriptions/account-admin/${ACCT}/create-article?role=2&type=4&folderId=${FOLDER}`;
const MANAGE = `https://oa.feishu.cn/subscriptions/admin/account-admin/${ACCT}/article-manage?role=2&pageSize=10&pageNum=0&tab=2`;

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: true, viewport: { width: 1600, height: 1000 },
  args: ['--disable-blink-features=AutomationControlled'],
});
const page = ctx.pages()[0] || await ctx.newPage();
const out = { editorUrl: EDITOR, manageUrl: MANAGE };

await page.goto(EDITOR, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(7000);
out.editorFinalUrl = page.url();
out.editorText = await page.evaluate(() => (document.body.innerText || '').replace(/\s+/g, ' ').slice(0, 1500)).catch(() => '');
await page.screenshot({ path: path.join(OUT, 'editor-133968.png'), fullPage: true }).catch(() => {});

fs.writeFileSync(path.join(OUT, 'editor-probe.json'), JSON.stringify(out, null, 2), 'utf8');
console.log(JSON.stringify(out, null, 2).slice(0, 3000));
await ctx.close();
