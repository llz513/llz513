// 一键流水线：主通告（飞书文档）→ 火山方舟生成封面（默认）→ 文字逐字校验 → 飞书订阅号建草稿
// 三条封面轨道：release 规则库发版（新背景+近3期去重）/ weekly 漏洞专项周报（固定模板换字）/ detect 专项漏洞检测（警示风+近3期去重）
// 用法:
//   node pipeline.mjs --doc "https://asiainfo.feishu.cn/docx/xxxx" [--track release|weekly|detect] [--type link|art] [--approve]
//   --weekly 等价于 --track weekly
import path from 'node:path';
import fs from 'node:fs';
import { execFileSync, execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { take } from './scripts/cover-pool.mjs';
import { pickBackground } from './scripts/background-pool.mjs';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const NODE = process.execPath;
const PY = 'C:\\Users\\xiaowang\\.dsh\\dsh-runtimes\\dsh-primary-runtime\\dependencies\\python\\python.exe';

function arg(name) {
  // 同时支持 --name value 与 --name=value 两种写法
  const eq = process.argv.find(a => a.startsWith('--' + name + '='));
  if (eq) return eq.slice(('--' + name + '=').length);
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : undefined;
}
const doc = arg('doc');
const type = arg('type') || 'link';
const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'config.json'), 'utf8'));
const track = process.argv.includes('--weekly') ? 'weekly' : (arg('track') || 'release');
const trackCfg = config.tracks[track];
if (!trackCfg) { console.error(`未知轨道 ${track}，可选: ${Object.keys(config.tracks).join('/')}`); process.exit(1); }
const author = arg('author') || '网络安全研究院';
const doApprove = process.argv.includes('--approve');
if (!doc) { console.error('缺少 --doc <飞书文档链接>'); process.exit(1); }

// ---- 1. 拉取文档标题（art 模式同时转换正文）----
console.log(`[1/4] 拉取飞书文档（${type} 模式）...`);
const raw = execSync(`lark-cli docs +fetch --doc "${doc}"`, { encoding: 'utf8', shell: true, maxBuffer: 64 * 1024 * 1024 });
const json = JSON.parse(raw.slice(raw.indexOf('{')));
let content = json.data.document.content;
const tm = content.match(/<title>([\s\S]*?)<\/title>/);
const title = arg('title') || (tm ? tm[1].trim() : null);
if (!title) { console.error('未能确定标题'); process.exit(1); }
console.log(`[1/4] 标题: ${title}`);

let htmlPath;
if (type === 'art') {
  content = content.replace(/<title>[\s\S]*?<\/title>/, '');
  content = content.replace(/<cite[^>]*user-name="([^"]*)"[^>]*>\s*<\/cite>/g, '$1');
  const imgTokens = [...content.matchAll(/<img[^>]*?src="([^"]+)"[^>]*?\/?>/g)].map(m => m[1]);
  const imgMap = {};
  for (const [i, token] of imgTokens.entries()) {
    const outFile = path.join(ROOT, 'output', `docimg_${i}.png`);
    try {
      execSync(`lark-cli api GET "/open-apis/drive/v1/medias/${token}/download" --output "${outFile}"`, { encoding: 'utf8', shell: true, maxBuffer: 64 * 1024 * 1024 });
      imgMap[token] = `data:image/png;base64,${fs.readFileSync(outFile).toString('base64')}`;
      console.log(`  [图片] ${token} 已内嵌`);
    } catch { console.warn(`  [图片] ${token} 下载失败`); }
  }
  const editorHtml = content.replace(/<img([^>]*?)src="([^"]+)"([^>]*?)\/?>/g, (m, a, src) =>
    imgMap[src] ? `<img src="${imgMap[src]}" style="max-width:100%;">` : `<p>[图片加载失败]</p>`);
  htmlPath = path.join(ROOT, 'output', 'body.html');
  fs.writeFileSync(htmlPath, editorHtml, 'utf8');
  console.log('[1/4] 正文已就绪 -> output/body.html');
}

// ---- 2. 准备封面（三轨道：池存货 / 模板图编辑 / 新背景+去重）----
console.log(`[2/4] 准备封面（${trackCfg.name}）...`);
const lastChar = [...title.trim()].pop() || '';
const prompt = trackCfg.promptTemplate.replaceAll('{title}', title).replaceAll('{lastChar}', lastChar);
console.log(`  [提示词] ${prompt}`);
const historyDir = path.join(ROOT, 'history', track);
fs.mkdirSync(historyDir, { recursive: true });
const templateImg = trackCfg.templateImage ? path.join(ROOT, trackCfg.templateImage) : null;
const useTemplate = templateImg && fs.existsSync(templateImg);

let coverPath = null;
let coverSource = 'generated';
const noVerify = process.argv.includes('--no-verify');
const allowMismatch = process.argv.includes('--allow-text-mismatch');

// 封面池：release/weekly 先看本地有没有这一期的存货，命中就直接取用（取完即删），不再现生成
const poolCfg = config.coverPool || {};
const poolDirName = poolCfg.dir || 'pool';
const poolOn = poolCfg.enabled !== false && (poolCfg.tracks?.[track] ?? false);
if (poolOn && !process.argv.includes('--no-pool')) {
  const hit = take(track, title, poolDirName);
  if (hit) {
    coverPath = hit.path;
    coverSource = 'pool';
    console.log(`[2/4] 命中本地封面池（存货已取走并删除）：${hit.entry.file}，生成于 ${hit.entry.at}`);
  } else {
    console.log('[2/4] 封面池无本期存货，改为现生成');
  }
}
const dedupPolicy = config.dedupPolicy || {};
const minVsRecent1 = dedupPolicy.recentOneMin ?? 8;
const minVsRecent3 = dedupPolicy.recentThreeMin ?? 4;

// ---- 本地叠字模式（--cover-mode=local）：背景池随机取一张无字背景 → 本地叠标题 ----
// 标题由 compose-cover.py 逐字排版，不存在 AI 写错字的风险；背景可无限复用，不占豆包关键路径
const coverMode = arg('cover-mode') || config.coverMode || 'ai';
// 生图引擎：ark=火山方舟 Seedream API（默认，无登录态/无水印/可重试）；web=豆包网页版（已弃用，仅 --engine web 显式启用）
// 2026-11-25 定死：默认走火山方舟 Seedream（ark），豆包网页版仅在显式 --engine web 时使用
const coverEngine = arg('engine') || config.coverEngine || 'ark';
if (!['web', 'ark'].includes(coverEngine)) { console.error(`未知 --engine ${coverEngine}，可选 web/ark`); process.exit(1); }
if (!coverPath && coverMode === 'local') {
  const bpDir = (config.backgroundPool && config.backgroundPool.dir) || 'pool/backgrounds';
  const bg = pickBackground(track, bpDir);
  if (!bg) {
    console.error(`本地叠字模式：背景池为空（${path.join(ROOT, bpDir, track)}）`);
    console.error(`先囤货：node scripts/gen-backgrounds.mjs --track ${track} --count 3`);
    process.exit(1);
  }
  const outCover = path.join(ROOT, 'output', `cover_local_${Date.now()}.png`);
  const composeCfg = config.compose || {};
  const cArgs = [path.join(ROOT, 'scripts', 'compose-cover.py'), '--bg', bg, '--title', title, '--out', outCover];
  if (composeCfg.eyebrow) cArgs.push('--eyebrow', composeCfg.eyebrow);
  let badge = arg('badge') || composeCfg.badge || '';
  if (badge === 'auto' || !badge) {
    const m = title.match(/Y\d{4}\s*第\s*\d+\s*期/);
    badge = m ? m[0] : '';
  }
  if (badge) cArgs.push('--badge', badge);
  if (arg('layout')) cArgs.push('--layout', arg('layout'));
  try {
    execFileSync(PY, cArgs, { stdio: 'inherit' });
  } catch (e) {
    console.error('本地叠字失败：' + (e.message || e));
    process.exit(1);
  }
  coverPath = outCover;
  coverSource = 'local';
  console.log(`[2/4] 本地叠字完成（背景 ${path.basename(bg)}）`);
}

if (!coverPath) {
  // 豆包登录态预检（YG 要求：每次现生成之前先查）；未登录直接弹窗口扫码，扫完流水线自动继续
  // engine=ark 走 API，不依赖豆包登录态，整段跳过
  if (coverEngine === 'ark') {
    console.log('  [登录预检] engine=ark，跳过豆包登录检查（火山方舟 API）');
  } else if (!process.argv.includes('--skip-login-check')) {
    let st = null;
    try {
      const raw2 = execFileSync(NODE, [path.join(ROOT, 'scripts', 'check-doubao-login.mjs')], { encoding: 'utf8' });
      const line = raw2.trim().split('\n').filter(l => l.trim().startsWith('{')).pop();
      st = JSON.parse(line);
    } catch { /* ignore */ }
    const ok = st && st.hasEditor > 0 && st.hasLogin === 0;
    console.log(`  [登录预检] 豆包${ok ? '已登录' : '未登录'}`);
    if (!ok) {
      console.log('  [登录] 弹出豆包窗口，请扫码登录（扫完自动继续）...');
      try {
        execFileSync(NODE, [path.join(ROOT, 'scripts', 'doubao-login.mjs'), '--timeout', '600'], { stdio: 'inherit' });
      } catch {
        console.error('豆包登录未完成（超时），重跑本命令即可');
        process.exit(2);
      }
    }
  }
  const attempts = [];
  for (let attempt = 1; attempt <= 3; attempt++) {
    const candExt = coverEngine === 'ark' ? '.jpeg' : '.png';
    const candSrc = path.join(ROOT, 'output', `candidate_${attempt}${candExt}`);
    const candClean = coverEngine === 'ark' ? candSrc : candSrc.replace('.png', '_clean.png');
    const genArgs = coverEngine === 'ark'
      ? [path.join(ROOT, 'scripts', 'generate-cover-ark.mjs'), '--track', track, '--title', title, '--out', candSrc]
      : [path.join(ROOT, 'scripts', 'generate-cover-web.mjs'), '--prompt', prompt, '--out', candSrc];
    if (coverEngine === 'ark' && arg('size')) genArgs.push('--size', arg('size'));
    if (process.argv.includes('--show') && coverEngine !== 'ark') genArgs.push('--show');
    if (useTemplate) genArgs.push('--attach', templateImg);
    try {
      execFileSync(NODE, genArgs, { stdio: 'inherit' });
    } catch {
      if (coverEngine === 'ark') {
        console.warn('  [Ark] 生图失败（API 报错/重试耗尽），本期封面未生成，检查 config.ark.apiKey 与尺寸参数');
      } else {
        console.warn('  [豆包] 生图失败（登录态失效/超时），本期封面未生成，请修好豆包登录态后重跑');
      }
      break;
    }
    // ark 通道 watermark=false，出图无角标，不需要去水印
    if (coverEngine !== 'ark') execFileSync(PY, [path.join(ROOT, 'scripts', 'dewatermark.py'), candSrc, candClean], { stdio: 'inherit' });

    // 文字严格校验：标题必须与文档标题逐字一致（硬）；标题外不出现多余可读文字（软）
    let titleOk = true;
    let extras = [];
    let verify = null;
    if (!noVerify) {
      const repFile = path.join(ROOT, 'output', `verify_${attempt}.json`);
      let code = 0;
      try {
        execFileSync(PY, [path.join(ROOT, 'scripts', 'verify-cover-text.py'), '--image', candClean, '--expect', title, '--json', repFile], { stdio: 'ignore' });
      } catch (e) { code = e.status ?? 2; }
      if (fs.existsSync(repFile)) verify = JSON.parse(fs.readFileSync(repFile, 'utf8'));
      if (!verify) { titleOk = false; console.log(`  [文字校验] 第 ${attempt} 次：未产出报告`); }
      else if (code === 2) {
        titleOk = false;
        console.log(`  [文字校验] 第 ${attempt} 次：标题不一致，重生成`);
        console.log(`    期望「${verify.expect_norm}」`);
        console.log(`    识别「${verify.got_norm}」`);
        if (verify.missing_chars) console.log(`    缺/错字：${verify.missing_chars}`);
        if (verify.extra_chars) console.log(`    多出字：${verify.extra_chars}`);
      } else {
        extras = verify.extra_readable || [];
        console.log(`  [文字校验] 第 ${attempt} 次：标题一致「${verify.got_raw}」${extras.length ? '；标题外多余文字：' + extras.map(x => x.text).join(' / ') : '，无多余文字'}`);
      }
    }

    // 去重校验：最近 1 期要明显不同；近 3 期只防「同一张」，不再要求每期全新构图
    let dist = 99, dist1 = 99;
    if (trackCfg.dedup && !useTemplate) {
      dist1 = parseInt(execFileSync(PY, [path.join(ROOT, 'scripts', 'compare-covers.py'), candClean, historyDir, '1'], { encoding: 'utf8' }).trim(), 10);
      dist = parseInt(execFileSync(PY, [path.join(ROOT, 'scripts', 'compare-covers.py'), candClean, historyDir, '3'], { encoding: 'utf8' }).trim(), 10);
      const tooClose = dist1 < minVsRecent1 || dist < minVsRecent3;
      console.log(`  [去重] 第 ${attempt} 次，较最近1期=${dist1}，近3期最小=${dist}${tooClose ? '（太像）' : '（通过）'}`);
    }
    attempts.push({ attempt, path: candClean, titleOk, extras: extras.length, dist, dist1, verify });

    const perfect = titleOk && extras.length === 0 && dist >= minVsRecent3 && dist1 >= minVsRecent1;
    if (perfect) { coverPath = candClean; break; }
  }

  // 择优：标题一致 > 无多余文字 > 去重通过 > 差异更大 > 后出的
  attempts.sort((a, b) =>
    (Number(b.titleOk) - Number(a.titleOk)) ||
    (a.extras - b.extras) ||
    (Number(b.dist1 >= minVsRecent1 && b.dist >= minVsRecent3) - Number(a.dist1 >= minVsRecent1 && a.dist >= minVsRecent3)) ||
    (b.dist - a.dist) ||
    (b.attempt - a.attempt));
  const best = attempts[0];
  coverPath = coverPath || (best && best.path);
  if (!coverPath) {
    console.error(`${coverEngine === 'ark' ? 'Ark' : '豆包'} 3 次都未产出封面（生图失败或超时），请重跑`);
    process.exit(1);
  }
  if (!best.titleOk) {
    if (!allowMismatch) {
      console.error(`封面文字与文档标题不一致（3 次尝试全部未通过），候选图已保留：${best.path}`);
      console.error('图面确认无误后可加 --allow-text-mismatch 重跑');
      process.exit(1);
    }
    console.warn('  [文字校验] 按 --allow-text-mismatch 继续，请人工复核封面文字');
  }
  if (best.titleOk && best.extras > 0) {
    console.warn(`  [文字校验] 采用第 ${best.attempt} 次结果，标题一致但仍有 ${best.extras} 处标题外文字，请人工看一眼`);
  }
}
// 归档到对应轨道的历史库（保持原扩展名：ark 通道出的是 jpeg，别硬改名成 png）
const safeTitle = title.replace(/[\\/:*?"<>|]/g, '_').slice(0, 60);
const histExt = path.extname(coverPath) || '.png';
fs.copyFileSync(coverPath, path.join(historyDir, `${safeTitle}${histExt}`));
const srcLabel = coverSource === 'pool' ? '本地池存货' : (coverSource === 'local' ? '本地叠字（AI背景+本地标题）' : '本次现生成');
console.log(`[2/4] 封面已就绪（${srcLabel}）并归档(history/${track}):`, coverPath);

// 调试：只跑到封面就停，不发文（用来验证封面池命中/校验链路）
if (process.argv.includes('--dry-run')) {
  console.log('[dry-run] 停在封面阶段，未发文。封面：' + coverPath);
  process.exit(0);
}

// ---- 3. 发文 ----
console.log('[3/4] 打开飞书订阅号后台发文...');
const pargs = [path.join(ROOT, 'scripts', 'publish.mjs'), '--type', type, '--title', title, '--cover', coverPath];
if (type === 'link') pargs.push('--url', doc);
if (type === 'art') { pargs.push('--author', author, '--body', htmlPath); }
if (doApprove) pargs.push('--approve');
execFileSync(NODE, pargs, { stdio: 'inherit' });

console.log('[4/4] 流水线完成' + (doApprove ? '（已提交审批）' : '（草稿，请到后台确认后提交审批）'));

// ---- 收尾清理：发送完成后清掉 output/ 中间产物 ----
// 保留 last-publish.json + 最近 2 张后台截图 + 最近 1 个运行日志；封面已归档到 history/<track>/
// 调试要看候选图/verify 报告时加 --no-clean，或事后跑 node scripts/cleanup.mjs --dry 先看清单
if (process.argv.includes('--no-clean')) {
  console.log('[清理] 已跳过（--no-clean），中间文件保留在 output/');
} else {
  console.log('[清理] 发送完成，清理 output 中间文件...');
  try {
    execFileSync(NODE, [path.join(ROOT, 'scripts', 'cleanup.mjs')], { stdio: 'inherit' });
  } catch {
    console.warn('[清理] 失败，可手动跑 node scripts/cleanup.mjs');
  }
}
