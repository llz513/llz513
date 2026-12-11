// 飞书订阅号发文：支持两种类型
//   --type art  图文（标题+作者+摘要+封面+正文）
//   --type link 云文档或链接（标题+摘要+链接+封面）——主通告走这个
// 用法:
//   node scripts/publish.mjs --type link --title "标题" --url "https://...docx" --cover cover.png [--abstract 摘要] [--approve]
//   node scripts/publish.mjs --type art --title "标题" --cover cover.png --body body.html [--author 作者] [--approve]
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function arg(name) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : undefined;
}
const type = arg('type') || 'link';
const title = arg('title');
const url = arg('url');
const author = arg('author') || '网络安全研究院';
const abstract = arg('abstract');
const cover = arg('cover') ? path.resolve(ROOT, arg('cover')) : undefined;
const bodyFile = arg('body') ? path.resolve(ROOT, arg('body')) : undefined;
const doApprove = process.argv.includes('--approve');
if (!title) { console.error('缺少 --title'); process.exit(1); }
if (type === 'link' && !url) { console.error('link 类型缺少 --url'); process.exit(1); }

const CREATE_URL = `https://oa.feishu.cn/subscriptions/account-admin/7589088719878654916/create-article?role=2&type=${type === 'art' ? 1 : 4}`;

const ctx = await chromium.launchPersistentContext(path.join(ROOT, 'profile'), {
  headless: !process.argv.includes('--show'), // 默认无头：不弹浏览器，只留结果截图与链接
  viewport: { width: 1680, height: 1050 },
  args: ['--disable-blink-features=AutomationControlled', '--start-maximized'],
});
const page = ctx.pages()[0] || await ctx.newPage();
await page.goto(CREATE_URL, { waitUntil: 'networkidle' }).catch(() => {});
await page.waitForTimeout(4000);
if (page.url().includes('login')) {
  console.error('登录态失效，请先运行 node scripts/login.mjs');
  await ctx.close();
  process.exit(1);
}
console.log(`[进入编辑器] type=${type}`, page.url());

// 1. 标题（+ 作者）
await page.locator('input.title--foSa1').fill(title);
console.log('[1/5] 标题已填写');
if (type === 'art') {
  await page.locator('input.author--YsMEx').fill(author);
}

// 2. 摘要（art 与 link 的摘要选择器不同，自动兼容）
if (abstract) {
  const absBox = page.locator('textarea.abstract--Xe3I4, textarea.summary--J4dpy').first();
  if (await absBox.count()) { await absBox.fill(abstract); console.log('[2/5] 摘要已填写'); }
}

// 3. 正文 或 链接
if (type === 'art') {
  if (bodyFile && fs.existsSync(bodyFile)) {
    const html = fs.readFileSync(bodyFile, 'utf8');
    const ok = await page.evaluate((htmlStr) => {
      try {
        const insts = window.UE?.instants;
        if (insts && Object.keys(insts).length) { insts[Object.keys(insts)[0]].setContent(htmlStr); return 'ue-api'; }
      } catch {}
      const iframe = document.querySelector('.edui-editor-iframeholder iframe');
      if (iframe?.contentDocument?.body) { iframe.contentDocument.body.innerHTML = htmlStr; return 'iframe-dom'; }
      return null;
    }, html);
    console.log('[3/5] 正文已填入 (' + (ok || '失败') + ')');
  }
} else {
  await page.locator('input.url--zincI').fill(url);
  console.log('[3/5] 链接已填写');
}

// 4. 封面（两步弹窗）
if (cover && fs.existsSync(cover)) {
  const addBox = page.locator('.coverArea--moltc [class*="empty--"], .coverArea--moltc [class*="new--"], .coverArea--moltc > div').first();
  await addBox.scrollIntoViewIfNeeded().catch(() => {});
  await addBox.click();
  await page.waitForTimeout(2500);
  const dlgInput = page.locator('.ud__dialog input[type=file], .ud__portal input[type=file]').last();
  if (await dlgInput.count() > 0) {
    await dlgInput.setInputFiles(cover);
  } else {
    const [chooser] = await Promise.all([
      page.waitForEvent('filechooser', { timeout: 8000 }),
      page.locator('text=点击上传').first().click(),
    ]);
    await chooser.setFiles(cover);
  }
  await page.waitForTimeout(4000);
  const nextBtn = page.locator('.ud__dialog button:has-text("下一步"), .ud__portal button:has-text("下一步")').first();
  if (await nextBtn.isVisible().catch(() => false)) { await nextBtn.click(); await page.waitForTimeout(2500); }
  for (const label of ['确定', '完成', '保存']) {
    const btn = page.locator(`.ud__dialog button:has-text("${label}"), .ud__portal button:has-text("${label}")`).last();
    if (await btn.isVisible().catch(() => false)) { await btn.click(); await page.waitForTimeout(2000); break; }
  }
  console.log('[4/5] 封面已上传');
} else {
  console.log('[4/5] 跳过封面');
}

// 5. 保存草稿 / 提交审批
if (doApprove) {
  await page.locator('button:has-text("提交审批")').first().click();
  await page.waitForTimeout(2000);
  const yes = page.locator('button:has-text("确定"), button:has-text("提交")').last();
  if (await yes.isVisible().catch(() => false)) await yes.click();
  console.log('[5/5] 已提交审批');
} else {
  await page.locator('button:has-text("保存")').first().click();
  await page.waitForTimeout(2000);
  console.log('[5/5] 已保存草稿');
}
await page.waitForTimeout(2000);
const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
const shot = path.join(ROOT, 'output', `publish-result-${stamp}.png`);
await page.screenshot({ path: shot, fullPage: true });
fs.copyFileSync(shot, path.join(ROOT, 'output', 'publish-result.png'));

// 结果汇总：截图 + 最终链接（订阅号无单篇 public 链接，给出内容管理页 + 编辑页地址）
const manageUrl = 'https://oa.feishu.cn/subscriptions/admin/account-admin/7589088719878654916/article-manage?role=2&pageSize=10&pageNum=0&tab=1';
const result = {
  at: new Date().toISOString(),
  type,
  title,
  url: url || null,
  state: doApprove ? '已提交审批' : '草稿',
  editorUrl: page.url(),
  manageUrl,
  screenshot: path.relative(ROOT, shot).replaceAll('\\', '/'),
};
fs.writeFileSync(path.join(ROOT, 'output', 'last-publish.json'), JSON.stringify(result, null, 2), 'utf8');
console.log('[截图] ' + result.screenshot);
console.log('[链接] 内容管理 ' + manageUrl);
console.log('[链接] 编辑页 ' + result.editorUrl);
await ctx.close();
