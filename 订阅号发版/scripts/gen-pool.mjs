// 批量预生成封面存入本地封面池（release / weekly）：发版时 pipeline 按标题命中直接取用，取完即删
// 用法:
//   node scripts/gen-pool.mjs --track release --title "亚信安全规则研发组-DS虚拟补丁规则库发布通告（Y2026 第44期）" [--title "…第45期"] [--count 3] [--show]
//   node scripts/gen-pool.mjs --track weekly --titles "标题A||标题B" --count 2
//   node scripts/gen-pool.mjs --track release --title "…" --count 2 --engine ark   # 走火山方舟 API：不查豆包登录、不去水印
// 每张都要过「逐字校验 + 去重」，通过才入池；标题对不上的直接丢（不做本地替代）
// --engine: web=豆包网页版（默认，读 config.coverEngine）；ark=Seedream API（更稳，可并发跑）
import path from 'node:path';
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { put, listPool, normKey } from './cover-pool.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const NODE = process.execPath;
const PY = 'C:\\Users\\xiaowang\\.dsh\\dsh-runtimes\\dsh-primary-runtime\\dependencies\\python\\python.exe';

const argv = process.argv.slice(2);
const arg = (name, def) => { const i = argv.indexOf('--' + name); return i >= 0 && argv[i + 1] ? argv[i + 1] : def; };
const argAll = name => argv.reduce((acc, v, i) => (v === '--' + name && argv[i + 1] ? [...acc, argv[i + 1]] : acc), []);

const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'config.json'), 'utf8'));
const track = arg('track', 'release');
const trackCfg = config.tracks[track];
if (!trackCfg) { console.error(`未知轨道 ${track}，可选: ${Object.keys(config.tracks).join('/')}`); process.exit(1); }
const count = Number(arg('count', 3));
const show = argv.includes('--show');
const engine = arg('engine', config.coverEngine || 'web');
if (!['web', 'ark'].includes(engine)) { console.error(`未知 --engine ${engine}，可选 web/ark`); process.exit(1); }
const minDist = Number(arg('min-dist', (config.dedupPolicy?.recentThreeMin ?? 4)));
const dirName = config.coverPool?.dir || 'pool';

let titles = argAll('title');
const joined = arg('titles');
if (joined) titles = titles.concat(joined.split('||').map(s => s.trim()).filter(Boolean));
if (!titles.length) { console.error('缺少 --title "本期标题"（可重复或用 --titles "A||B"）'); process.exit(1); }

const historyDir = path.join(ROOT, 'history', track);
const poolDir = path.join(ROOT, dirName, track);
const outDir = path.join(ROOT, 'output');
fs.mkdirSync(outDir, { recursive: true });
fs.mkdirSync(poolDir, { recursive: true });
fs.mkdirSync(historyDir, { recursive: true });

const templateImg = trackCfg.templateImage ? path.join(ROOT, trackCfg.templateImage) : null;
const useTemplate = templateImg && fs.existsSync(templateImg);

function checkLogin() {
  try {
    const raw = execFileSync(NODE, [path.join(ROOT, 'scripts', 'check-doubao-login.mjs')], { encoding: 'utf8', timeout: 90000 });
    return JSON.parse(raw.trim().split('\n').filter(l => l.trim().startsWith('{')).pop());
  } catch { return null; }
}
function compare(file, dir, n) {
  try {
    return parseInt(execFileSync(PY, [path.join(ROOT, 'scripts', 'compare-covers.py'), file, dir, String(n)], { encoding: 'utf8' }).trim(), 10);
  } catch { return 99; }
}

if (engine === 'ark') {
  console.log('[登录预检] engine=ark，跳过豆包登录检查（走火山方舟 API）');
} else if (!argv.includes('--skip-login-check')) {
  const st = checkLogin();
  const ok = st && st.hasEditor > 0 && st.hasLogin === 0;
  console.log(`[登录预检] 豆包${ok ? '已登录' : '未登录'}`);
  if (!ok) {
    console.log('[登录] 弹出豆包窗口，请扫码（扫完自动继续）...');
    try { execFileSync(NODE, [path.join(ROOT, 'scripts', 'doubao-login.mjs'), '--timeout', '600'], { stdio: 'inherit' }); }
    catch { console.error('豆包登录未完成（超时），重跑本命令即可'); process.exit(2); }
  }
}

const stamp = Date.now().toString(36);
const report = [];
for (const title of titles) {
  const lastChar = [...title.trim()].pop() || '';
  const prompt = trackCfg.promptTemplate.replaceAll('{title}', title).replaceAll('{lastChar}', lastChar);
  console.log(`\n=== ${title}（目标 ${count} 张）===`);
  for (let i = 1; i <= count; i++) {
    const ext = engine === 'ark' ? '.jpeg' : '.png';
    const src = path.join(outDir, `pool_tmp_${stamp}_${i}${ext}`);
    const clean = engine === 'ark' ? src : src.replace(/\.png$/, '_clean.png');
    const genArgs = engine === 'ark'
      ? [path.join(ROOT, 'scripts', 'generate-cover-ark.mjs'), '--track', track, '--title', title, '--out', src]
      : [path.join(ROOT, 'scripts', 'generate-cover-web.mjs'), '--prompt', prompt, '--out', src];
    if (engine === 'ark' && arg('size')) genArgs.push('--size', arg('size'));
    if (show && engine !== 'ark') genArgs.push('--show');
    if (useTemplate) genArgs.push('--attach', templateImg);
    try {
      execFileSync(NODE, genArgs, { stdio: 'inherit' });
    } catch {
      console.warn(`  [${i}/${count}] 生图失败/超时，跳过（${engine === 'ark' ? 'API 报错见上方输出' : '登录态或超时问题'}）`);
      report.push({ title, i, ok: false, why: 'gen-failed' });
      continue;
    }
    // ark 通道 watermark=false 出图本身无角标，不需要去水印这一步
    if (engine !== 'ark') execFileSync(PY, [path.join(ROOT, 'scripts', 'dewatermark.py'), src, clean], { stdio: 'inherit' });

    const repFile = path.join(outDir, `pool_verify_${i}.json`);
    let code = 0;
    try {
      execFileSync(PY, [path.join(ROOT, 'scripts', 'verify-cover-text.py'), '--image', clean, '--expect', title, '--json', repFile], { stdio: 'ignore' });
    } catch (e) { code = e.status ?? 2; }
    const rep = fs.existsSync(repFile) ? JSON.parse(fs.readFileSync(repFile, 'utf8')) : null;
    if (code === 2 || !rep) {
      console.warn(`  [${i}/${count}] 标题不一致，丢弃（识别：${rep?.got_raw ?? '无报告'}）`);
      report.push({ title, i, ok: false, why: 'title-mismatch' });
      fs.rmSync(src, { force: true }); fs.rmSync(clean, { force: true });
      continue;
    }
    const extras = rep.extra_readable || [];
    const dHist = track === 'weekly' ? 99 : compare(clean, historyDir, 3);
    const dPool = compare(clean, poolDir, 50);
    if (dHist < minDist || dPool < minDist) {
      console.warn(`  [${i}/${count}] 太像已有封面（近3期=${dHist}，池内=${dPool}），丢弃`);
      report.push({ title, i, ok: false, why: 'too-similar', dHist, dPool });
      fs.rmSync(src, { force: true }); fs.rmSync(clean, { force: true });
      continue;
    }
    const file = put(track, title, clean, { extras: extras.length, extraTexts: extras.map(x => x.text), dHist, dPool, source: engine === 'ark' ? 'gen-pool-ark' : 'gen-pool' }, dirName);
    console.log(`  [${i}/${count}] 入池 ${file}（标题一致，标题外文字 ${extras.length} 处，近3期=${dHist}，池内=${dPool}）`);
    report.push({ title, i, ok: true, file, extras: extras.length });
    fs.rmSync(src, { force: true }); fs.rmSync(clean, { force: true });
    fs.rmSync(repFile, { force: true });
  }
}

const pool = listPool(track, dirName);
console.log(`\n[汇总] 本次尝试 ${report.length} 张，入池 ${report.filter(r => r.ok).length} 张；pool/${track} 现有 ${pool.length} 条`);
for (const e of pool) console.log(`  · ${e.at.slice(0, 19)}  ${e.file}  ←  ${e.title.slice(0, 60)}`);
