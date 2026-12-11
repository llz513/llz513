// 火山方舟 Ark / Seedream 生图通道（Alternate engine，替代豆包网页版）
// 优势：无需豆包登录态、不抓聊天图、无水印角标、单张约 12~20s、可并发、CI 友好
// 用法:
//   node scripts/generate-cover-ark.mjs --track weekly --title "网络安全研究院规则组 漏洞专项周报 · 第 18 期" --out output/c1.jpeg
//   node scripts/generate-cover-ark.mjs --prompt "完整提示词" --size 1280x720 --out output/c2.jpeg
//   node scripts/generate-cover-ark.mjs --track weekly --title "…第18期" --attach assets/weekly-template.png --out output/c3.jpeg
//   node scripts/generate-cover-ark.mjs --track release --title "…" --size 1472x627 --out output/c4.jpeg   # 公众号 2.35:1
//
// 红线（延续 SKILL.md）：Seedream 5.0 中文准确率已很高，但仍会**自行往画面里加标签/英文**，
// 所以出图后必须过 scripts/verify-cover-text.py 逐字校验，标题外多余可读文字要人眼看图，不许直接发。
//
// 参数优先级：命令行 > config.json 的 ark 段 > 内置默认
// 环境变量：ARK_API_KEY（优先于 config.ark.apiKey）
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
const arg = (n, d) => { const i = argv.indexOf('--' + n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };

const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'config.json'), 'utf8'));
const ark = config.ark || {};
const apiKey = process.env.ARK_API_KEY || ark.apiKey || config.arkApiKey || '';
if (!apiKey || apiKey.includes('在此填入')) {
  console.error('[失败] 缺少 Ark API Key：填 config.json 的 ark.apiKey，或设置环境变量 ARK_API_KEY');
  process.exit(1);
}

const model = arg('model', ark.model || 'doubao-seedream-5-0-flash-260915');
const baseUrl = arg('url', ark.baseUrl || 'https://ark.cn-beijing.volces.com/api/v3/images/generations');
const MIN_AREA = Number(ark.minArea || 921600); // Ark: image area must be at least 921600 px（即 1280x720）

// ---- 提示词：--prompt 直给，或按轨道模板套 {title} ----
let prompt = arg('prompt');
const track = arg('track');
const title = arg('title', '');
if (!prompt) {
  const tid = track || 'release';
  const tcfg = config.tracks?.[tid];
  if (!tcfg) { console.error(`[失败] 未知轨道 ${tid}，可选: ${Object.keys(config.tracks || {}).join('/')}`); process.exit(1); }
  if (!title) { console.error('[失败] 缺少 --title "本期标题"（或改用 --prompt 直给提示词）'); process.exit(1); }
  const lastChar = [...title.trim()].pop() || '';
  prompt = String(tcfg.promptTemplate).replaceAll('{title}', title).replaceAll('{lastChar}', lastChar);
}

// ---- 尺寸：面积不足 921600 会被 Ark 直接 400，这里自动等比放大 ----
function normalizeSize(raw) {
  const m = /^(\d{3,4})x(\d{3,4})$/i.exec(String(raw || '').trim());
  if (!m) return { size: '1280x720', note: `尺寸「${raw}」不合法，回落 1280x720` };
  let w = Number(m[1]), h = Number(m[2]);
  if (w * h >= MIN_AREA) return { size: `${w}x${h}` };
  const k = Math.sqrt(MIN_AREA / (w * h));
  w = Math.ceil((w * k) / 16) * 16;
  h = Math.ceil((h * k) / 16) * 16;
  while (w * h < MIN_AREA) { w += 16; h += 16; }
  return { size: `${w}x${h}`, note: `面积不足 ${MIN_AREA}px，等比放大为 ${w}x${h}（比例≈${(w / h).toFixed(3)}）` };
}
const sz = normalizeSize(arg('size', ark.size || '1280x720'));
if (sz.note) console.warn(`[尺寸] ${sz.note}`);

// ---- 参考图（图生图，weekly 轨道用模板图保持版式）----
function toDataUrl(file) {
  const abs = path.resolve(ROOT, file);
  if (!fs.existsSync(abs)) throw new Error(`附件不存在：${abs}`);
  const ext = path.extname(abs).toLowerCase();
  const mime = ext === '.png' ? 'image/png' : (ext === '.jpg' || ext === '.jpeg') ? 'image/jpeg' : ext === '.webp' ? 'image/webp' : null;
  if (!mime) throw new Error(`不支持的参考图类型 ${ext}`);
  return `data:${mime};base64,${fs.readFileSync(abs).toString('base64')}`;
}

const body = {
  model,
  prompt,
  response_format: 'url',
  size: sz.size,
  stream: false,
  watermark: false, // 关掉角标水印，省掉 dewatermark.py 这一步
};
const attach = arg('attach');
if (attach) {
  try { body.image = toDataUrl(attach); }
  catch (e) { console.error('[失败] ' + (e.message || e)); process.exit(1); }
}

const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
const out = path.resolve(ROOT, arg('out', path.join('output', `ark_cover_${stamp}.jpeg`)));

console.log(`[生成] engine=ark model=${model} size=${body.size}${body.image ? ' +参考图' : ''}`);
console.log(`[提示词] ${prompt}`);

// ---- 请求（429/5xx/网络抖动重试 3 次）----
async function callOnce() {
  const resp = await fetch(baseUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}` },
    body: JSON.stringify(body),
  });
  const text = await resp.text();
  let data = null;
  try { data = JSON.parse(text); } catch { /* 非 JSON 响应 */ }
  return { ok: resp.ok, status: resp.status, data, text };
}

let result = null;
for (let attempt = 1; attempt <= 3; attempt++) {
  try {
    const r = await callOnce();
    if (r.ok && r.data?.data?.[0]?.url) { result = r; break; }
    const retryable = r.status === 429 || r.status >= 500;
    console.warn(`  [${attempt}/3] HTTP ${r.status}${retryable ? '（可重试）' : '（参数类错误，不重试）'}`);
    if (!retryable) { console.error('[失败]', r.text.slice(0, 800)); process.exit(1); }
    result = r;
  } catch (e) {
    console.warn(`  [${attempt}/3] 网络异常: ${e.message || e}`);
  }
}
if (!result?.ok) {
  console.error('[失败] 连续重试仍未拿到图片 URL:', String(result?.text || '').slice(0, 800));
  process.exit(1);
}

const item = result.data.data[0];
const imgResp = await fetch(item.url);
if (!imgResp.ok) { console.error('[下载失败]', imgResp.status); process.exit(1); }
fs.mkdirSync(path.dirname(out), { recursive: true });
const buf = Buffer.from(await imgResp.arrayBuffer());
fs.writeFileSync(out, buf);

const usage = result.data.usage || {};
console.log(`[完成] ${out}（${(buf.length / 1024).toFixed(0)} KB，API 声明 ${item.size || body.size} / ${item.output_format || '?'}，tokens=${usage.total_tokens ?? '-'}）`);
console.log('ARK_RESULT ' + JSON.stringify({
  out, model, size: item.size || body.size, format: item.output_format || null,
  bytes: buf.length, usage, attach: attach || null, promptLen: prompt.length,
}));
