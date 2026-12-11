// 豆包网页版封面生成：在指定对话发送提示词（可选附件模板图）→ 等待生图 → 抓原图下载
// 用法: node scripts/generate-cover-web.mjs --prompt "提示词" [--attach 模板图.png] [--out output/cover.png] [--timeout 180]
// 登录兜底（YG 要求）：生图阶段发现未登录/会话被踢 → 自动弹出可见窗口扫码 → 扫完自动重开继续
import path from 'node:path';
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
// 每次生图用全新会话：同一对话里连续生图会被历史上下文污染（上次实测返回了上一期的标题）
const CHAT_URL = 'https://www.doubao.com/chat';
const PROFILE = path.join(ROOT, 'profile-doubao');
const NODE = process.execPath;

function arg(name, def) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
}
const prompt = arg('prompt');
if (!prompt) { console.error('缺少 --prompt'); process.exit(1); }
const attach = arg('attach') ? path.resolve(ROOT, arg('attach')) : null; // 周报模板图等附件
const stamp = new Date().toISOString().slice(0, 10).replaceAll('-', '');
const out = path.resolve(ROOT, arg('out', path.join('output', `cover_${stamp}.png`)));
const timeoutSec = Number(arg('timeout', 180));

let ctx = null;
let page = null;
let browser = null;   // storageState 模式下持有，closeCtx 时关它

// 统一关闭：storageState 模式关 browser，persistent 模式关 context
async function closeCtx() {
  try { if (browser) { await browser.close(); } else if (ctx) { await ctx.close(); } } catch {}
  browser = null; ctx = null; page = null;
}

// 打开豆包会话页：优先用 auth/doubao.json 的 cookies（不占 profile 目录，避免多端冲突被踢）
async function boot() {
  const authFile = path.join(ROOT, 'auth', 'doubao.json');
  if (fs.existsSync(authFile)) {
    browser = await chromium.launch({ headless: !process.argv.includes('--show') });
    ctx = await browser.newContext({
      storageState: authFile,
      viewport: { width: 1440, height: 900 },
    });
    page = await ctx.newPage();
  } else {
    ctx = await chromium.launchPersistentContext(PROFILE, {
      headless: !process.argv.includes('--show'),
      viewport: { width: 1440, height: 900 },
      args: ['--disable-blink-features=AutomationControlled'],
    });
    page = ctx.pages()[0] || await ctx.newPage();
  }
  await page.goto(CHAT_URL, { waitUntil: 'domcontentloaded' });
  await page.waitForTimeout(4000);
  await dismissDialogs(page);
}

// 豆包偶发推广弹窗（「下载电脑版」等 Radix dialog）会拦截输入框点击 —— 先关掉再操作
async function dismissDialogs(p) {
  for (let i = 0; i < 3; i++) {
    const visible = await p.locator('[role="dialog"]')
      .evaluateAll(els => els.filter(e => e.getClientRects().length > 0).length).catch(() => 0);
    if (!visible) return;
    const closeBtn = p.locator('[role="dialog"] button[aria-label="关闭"]').first();
    if (await closeBtn.count() && await closeBtn.isVisible().catch(() => false)) {
      await closeBtn.click({ force: true }).catch(() => {});
    } else {
      const other = p.locator('[role="dialog"] button', { hasText: /下次提醒我|我知道了|稍后|关闭/ }).first();
      if (await other.count() && await other.isVisible().catch(() => false)) {
        await other.click({ force: true }).catch(() => {});
      } else {
        await p.keyboard.press('Escape').catch(() => {});
      }
    }
    await p.waitForTimeout(900);
  }
}

// 只读检测登录态（必须在 ctx 关闭后跑，避免同 profile 锁）
function checkLogin() {
  try {
    const raw = execFileSync(NODE, [path.join(ROOT, 'scripts', 'check-doubao-login.mjs')], { encoding: 'utf8', timeout: 60000 });
    return JSON.parse(String(raw).trim());
  } catch {
    return null;
  }
}

// 弹可见窗口扫码登录，成功后返回 true
function interactiveLogin() {
  console.log('[登录] 豆包未登录或会话已失效 —— 弹出登录窗口，请扫码（扫完自动继续，最长等 10 分钟）...');
  try {
    execFileSync(NODE, [path.join(ROOT, 'scripts', 'doubao-login.mjs'), '--timeout', '600'], { stdio: 'inherit', cwd: ROOT, timeout: 660000 });
    return true;
  } catch {
    return false;
  }
}

// 等编辑器出现；等不到时判定登录态，未登录就弹窗扫码后重开重试（最多重登一次）
async function waitEditor(maxRounds = 2) {
  for (let round = 1; round <= maxRounds; round++) {
    const editor = page.locator('textarea, [contenteditable="true"]').last();
    try {
      await editor.waitFor({ state: 'attached', timeout: 60000 });
      return editor;
    } catch {
      await page.screenshot({ path: path.join(ROOT, 'output', 'doubao-editor-missing.png') }).catch(() => {});
      if (round >= maxRounds) break;
      await closeCtx();
      const st = checkLogin();
      console.log(`  [登录诊断] hasEditor=${st?.hasEditor ?? '?'} hasLogin=${st?.hasLogin ?? '?'}`);
      const needLogin = !st || st.hasLogin > 0 || st.hasEditor === 0;
      if (!needLogin) {
        console.error('[失败] 登录态正常但未找到输入框（疑似页面改版），截图 output/doubao-editor-missing.png');
        process.exit(1);
      }
      const ok = interactiveLogin();
      if (!ok) {
        console.error('[失败] 扫码登录未完成（超时），本期封面未生成');
        process.exit(3);
      }
      await boot();
      await dismissDialogs(page);
      console.log('[登录] 已完成，重新加载会话页并重试...');
    }
  }
  console.error('[失败] 登录后仍找不到输入框（疑似页面改版）');
  process.exit(1);
}

await boot();
let editor = await waitEditor();

// 附件上传（周报模板：先发图再发提示词）
if (attach && fs.existsSync(attach)) {
  let fileInput = page.locator('input[type="file"][accept*="image"]').first();
  if (await fileInput.count() === 0) {
    // 点 + 按钮展开附件菜单
    await page.locator('button:has(svg), [class*="plus" i], [class*="add" i], [class*="attach" i]').first().click().catch(() => {});
    await page.waitForTimeout(1200);
    fileInput = page.locator('input[type="file"]').first();
  }
  if (await fileInput.count() > 0) {
    await fileInput.setInputFiles(attach);
    console.log('[附件] 模板图已上传，等待解析...');
    await page.waitForTimeout(6000);
  } else {
    console.warn('[附件] 未找到上传入口，退化为纯文本提示词');
  }
}

// 抓图前先把聊天记录滚一遍，让懒加载的历史图全部渲染进 DOM，形成完整基线。
// 否则历史旧图会在发送提示词之后才进入 DOM，被当成「本次新图」——会抓到上一期的封面、白跑生成。
async function snapshotImageSrcs(p) {
  await p.evaluate(async () => {
    const sleep = ms => new Promise(r => setTimeout(r, ms));
    const scrollers = [...document.querySelectorAll('div, main, section')]
      .filter(e => e.scrollHeight > e.clientHeight + 300)
      .sort((a, b) => b.scrollHeight - a.scrollHeight)
      .slice(0, 2);
    for (const el of scrollers) {
      const back = el.scrollTop;
      el.scrollTop = 0; await sleep(600);
      el.scrollTop = el.scrollHeight; await sleep(900);
      el.scrollTop = back; await sleep(300);
    }
  }).catch(() => {});
  await p.waitForTimeout(1200);
  return new Set(await p.locator('img').evaluateAll(els => els.map(e => e.src)));
}

// 基线在附件上传后记录（含滚动加载出的历史图），避免附件预览或历史旧图被误判为生成结果
const beforeSrcs = await snapshotImageSrcs(page);
console.log(`[基线] 页面已有 ${beforeSrcs.size} 张图片（含历史消息与附件预览）`);

// 输入并发送提示词
await dismissDialogs(page); // 输入前再确认一次，防止弹窗延迟出现
await editor.click();
await page.keyboard.type(prompt, { delay: 5 });
await page.waitForTimeout(500);
await page.keyboard.press('Enter');
console.log('[发送] 提示词已发送，等待生图...');

// 轮询等待新图片出现（仅 http(s) CDN 图，排除 blob: 附件预览）
// 发送消息后豆包会 SPA 跳转到新会话 URL，期间 execution context 被销毁——容错：重建基线后继续等
let imgUrl = null;
const deadline = Date.now() + timeoutSec * 1000;
let baseline = beforeSrcs;
while (Date.now() < deadline) {
  await page.waitForTimeout(3000);
  let candidates;
  try {
    candidates = await page.locator('img').evaluateAll(els =>
      els.filter(e => /^https?:/.test(e.src) && /imagex|bytecdn|byteimg/i.test(e.src) && e.naturalWidth >= 400)
         .map(e => ({ src: e.src, w: e.naturalWidth, h: e.naturalHeight }))
    );
  } catch {
    // 页面正在跳转：等加载完成后先用旧基线再找一次，找不到才重建基线
    await page.waitForLoadState('load').catch(() => {});
    await page.waitForTimeout(6000);
    try {
      const after = await page.locator('img').evaluateAll(els =>
        els.filter(e => /^https?:/.test(e.src) && /imagex|bytecdn|byteimg/i.test(e.src) && e.naturalWidth >= 400)
           .map(e => ({ src: e.src, w: e.naturalWidth, h: e.naturalHeight }))
      );
      const fresh = after.filter(c => !baseline.has(c.src));
      if (fresh.length > 0) {
        imgUrl = fresh.at(-1).src;
        console.log(`[捕获] 跳转后新图片 ${fresh.at(-1).w}x${fresh.at(-1).h}: ${imgUrl.slice(0, 120)}...`);
        break;
      }
      baseline = await snapshotImageSrcs(page);
      console.log(`[导航] 页面跳转，重建基线 ${baseline.size} 张图片`);
    } catch {}
    continue;
  }
  const fresh = candidates.filter(c => !baseline.has(c.src));
  if (fresh.length > 0) {
    imgUrl = fresh.at(-1).src;
    console.log(`[捕获] 新图片 ${fresh.at(-1).w}x${fresh.at(-1).h}: ${imgUrl.slice(0, 120)}...`);
    break;
  }
}
if (!imgUrl) {
  console.error('[超时] 未捕获到生成图片');
  await page.screenshot({ path: path.join(ROOT, 'output', 'doubao-timeout.png') });
  await closeCtx();
  process.exit(1);
}

// 尝试放大到原图（去掉 URL 中的尺寸/裁剪参数，常见 imagex 后缀规则）
const rawUrl = imgUrl.replace(/~.*$/, '').replace(/[?&](imageView|x-).*$/i, '');
let buf = null;
for (const u of [rawUrl, imgUrl]) {
  const resp = await ctx.request.get(u).catch(() => null);
  if (resp && resp.ok()) {
    const b = Buffer.from(await resp.body());
    if (b.length > 10_000) { buf = b; break; }
  }
}
if (!buf) {
  // 兜底：对页面中的图片元素截图（xpath 避免特殊字符问题）
  const el = page.locator(`xpath=//img[@src="${imgUrl.replaceAll('"', '&quot;')}"]`).first();
  buf = await el.screenshot();
}
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, buf);
console.log(`[完成] 封面已保存: ${out}`);
await closeCtx();
