// 飞书订阅号发文：支持两种类型
//   --type art  图文（标题+作者+摘要+封面+正文）
//   --type link 云文档或链接（标题+摘要+链接+封面）——主通告走这个
// 用法:
//   node scripts/publish.mjs --type link --title "标题" --url "https://...docx" --cover cover.png [--abstract 摘要] [--approve]
//   node scripts/publish.mjs --type art --title "标题" --cover cover.png --body body.html [--author 作者] [--approve]
//
// 2026-12-16 加固（CVE-2026-127507 发版踩到，全部实测过）：
//   1) oa.feishu.cn 首次 goto 经常 chrome-error（SPA 首次握手失败），重进即好 → 加载重试 5 次 + 等标题框
//   2) 门户里会残留隐藏的 .ud__dialog 节点，旧写法 .first()/.last() 选到隐藏按钮 →「下一步/确定」点了没反应
//      → 封面弹窗不关 →「保存」被遮罩拦截(TimeoutError)。一律加 :visible
//   3) 点完「确定」后绝不能用 Escape 关弹窗（会取消裁剪，草稿保存时封面丢失，后台「未发送(0)」查无此稿）
//      → 改为轮询等弹窗自己关，并校验页面占位文案「请添加封面」消失才算封面挂上；没挂上就整段重试
//   4) 保存后打印 toast 文案，便于判断是「保存成功」还是校验报错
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

const bodyText = async () => (await page.evaluate(() => document.body.innerText || '')).replace(/\s+/g, ' ');

// ---------- 0. 打开编辑器（chrome-error / 白屏 双重重试） ----------
let loaded = false;
for (let i = 0; i < 5 && !loaded; i++) {
  await page.goto(CREATE_URL, { waitUntil: 'domcontentloaded' }).catch(() => {});
  await page.waitForTimeout(6000);
  if (page.url().includes('login')) {
    console.error('登录态失效，请先运行 node scripts/login.mjs');
    await ctx.close();
    process.exit(1);
  }
  if (page.url().includes('chrome-error')) { console.error(`  [加载失败] chrome-error，第 ${i + 1} 次重试`); continue; }
  try { await page.waitForSelector('input.title--foSa1', { timeout: 30000 }); loaded = true; }
  catch { console.error(`  [编辑器未渲染] 第 ${i + 1} 次重试`); }
}
if (!loaded) { console.error('编辑器 5 次仍无法渲染出标题框，放弃'); await ctx.close(); process.exit(1); }
console.log(`[进入编辑器] type=${type}`, page.url());

// ---------- 1. 标题（+ 作者） ----------
await page.locator('input.title--foSa1').fill(title);
console.log('[1/5] 标题已填写');
if (type === 'art') {
  await page.locator('input.author--YsMEx').fill(author);
}

// ---------- 2. 摘要（art 与 link 的摘要选择器不同，自动兼容） ----------
if (abstract) {
  const absBox = page.locator('textarea.abstract--Xe3I4, textarea.summary--J4dpy').first();
  if (await absBox.count()) { await absBox.fill(abstract); console.log('[2/5] 摘要已填写'); }
}

// ---------- 3. 正文 或 链接 ----------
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

// ---------- 4. 封面（两步弹窗：选择封面 → 裁剪封面） ----------
let coverOk = false;
if (cover && fs.existsSync(cover)) {
  for (let attempt = 1; attempt <= 3 && !coverOk; attempt++) {
    // 4.1 打开封面弹窗（弹窗没开就再点）
    let dlgOpened = false;
    for (let i = 0; i < 3 && !dlgOpened; i++) {
      const addBox = page.locator('.coverArea--moltc [class*="empty--"], .coverArea--moltc [class*="new--"], .coverArea--moltc > div').first();
      await addBox.scrollIntoViewIfNeeded().catch(() => {});
      await addBox.click().catch(e => console.error('  [封面入口点击失败] ' + String(e).slice(0, 100)));
      await page.waitForTimeout(2500);
      dlgOpened = (await page.locator('.ud__dialog__wrap').count()) > 0;
    }
    if (!dlgOpened) { console.error(`  [封面弹窗未打开] 第 ${attempt} 次`); continue; }

    // 4.2 上传图片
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
    await page.waitForTimeout(6000);

    // 4.3 下一步（裁剪封面）—— 必须点 :visible 的那个（门户里有隐藏残留节点）
    const nextBtn = page.locator('.ud__dialog button:has-text("下一步"):visible, .ud__portal button:has-text("下一步"):visible').first();
    if (await nextBtn.isVisible().catch(() => false)) { await nextBtn.click(); await page.waitForTimeout(4000); }
    else console.error('  [未见「下一步」可见按钮]');

    // 4.4 确定 —— 点完轮询等弹窗自己关（禁止 Escape，那会取消裁剪导致封面丢失）
    const okBtn = page.locator('.ud__dialog button:has-text("确定"):visible, .ud__portal button:has-text("确定"):visible').last();
    if (await okBtn.isVisible().catch(() => false)) await okBtn.click();
    else console.error('  [未见「确定」可见按钮]');
    for (let i = 0; i < 12; i++) {
      await page.waitForTimeout(2000);
      if (!(await page.locator('.ud__dialog__wrap:visible').count())) break;
    }
    if (await page.locator('.ud__dialog__wrap:visible').count()) {
      // 弹窗还开着说明这次没确认成功，点「上一步」重来一次，别硬关
      console.error(`  [封面弹窗未关闭] 第 ${attempt} 次，重试封面流程`);
      continue;
    }
    await page.waitForTimeout(2000);
    // 4.5 校验：占位文案「请添加封面」消失 = 封面真的挂上了
    coverOk = !(await bodyText()).includes('请添加封面');
    if (!coverOk) console.error(`  [封面未生效] 第 ${attempt} 次后仍显示「请添加封面」`);
  }
  console.log('[4/5] 封面已上传' + (coverOk ? '' : ' —— 失败（占位仍在）'));
  if (!coverOk) { console.error('封面 3 次都没挂上，终止（草稿保存会缺封面）'); await ctx.close(); process.exit(1); }
} else {
  console.log('[4/5] 跳过封面');
}

// ---------- 5. 保存草稿 / 提交审批 ----------
if (doApprove) {
  await page.locator('button:has-text("提交审批"):visible').first().click();
  await page.waitForTimeout(2000);
  const yes = page.locator('button:has-text("确定"):visible, button:has-text("提交"):visible').last();
  if (await yes.isVisible().catch(() => false)) await yes.click();
  console.log('[5/5] 已提交审批');
} else {
  await page.locator('button:has-text("保存"):visible').first().click();
  await page.waitForTimeout(3000);
  const toast = await page.evaluate(() => [...document.querySelectorAll('[class*="toast" i], [class*="message" i], [class*="notice" i]')].map(e => (e.innerText || '').replace(/\s+/g, ' ').slice(0, 60)).filter(Boolean).slice(0, 3));
  console.log('[5/5] 已保存草稿' + (toast.length ? ' · 提示：' + toast.join(' / ') : ''));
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
