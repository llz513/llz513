// 批量生成「无字背景」入池：pool/backgrounds/<track>/
// 用法: node scripts/gen-backgrounds.mjs --track release --count 3 [--show] [--engine ark]
// 每张都过 OCR 无字检查，检出文字直接丢弃；能入池的背景可无限复用
// --engine: ark=火山方舟 Seedream API（默认，不查登录态/无水印/更快）；web=豆包网页版（已弃用，仅显式指定时用）
import path from 'node:path';
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const NODE = process.execPath;
const PY = 'C:\\Users\\xiaowang\\.dsh\\dsh-runtimes\\dsh-primary-runtime\\dependencies\\python\\python.exe';

const arg = (n, d) => { const i = process.argv.indexOf('--' + n); return i >= 0 ? process.argv[i + 1] : d; };
const CONFIG = (() => { try { return JSON.parse(fs.readFileSync(path.join(ROOT, 'config.json'), 'utf8')); } catch { return {}; } })();
const track = arg('track', 'release');
const count = Number(arg('count', 3));
const engine = arg('engine', CONFIG.coverEngine || 'ark');
if (!['web', 'ark'].includes(engine)) { console.error(`未知 --engine ${engine}，可选 web/ark`); process.exit(1); }

// 无字背景提示词：按轨道分风格，锁死「纯图形、无任何文字」
const NO_TEXT = '纯图形画面，画面内绝对不出现任何文字、字母、数字、符号、图标、水印、UI 元素、按钮、标签。';
const QUALITY = '电影级光效，高对比度，景深虚化，细节丰富，8K 质感，构图大气，一侧留出干净的暗色区域。';

const STYLES = {
  // 规则库发版：深蓝科技、数据流、盾牌光晕
  release: [
    `16:9 科技感网络安全主题抽象背景。深蓝到深空黑渐变，流动的光纤数据流、六边形蜂巢光网、隐约的盾牌轮廓体积光、粒子尘埃与镜头光晕。${QUALITY}${NO_TEXT}`,
    `16:9 深色服务器机房抽象化背景。成排发光机柜虚化为光带，蓝色 LED 点阵、空气中漂浮的微光粒子、丁达尔光束穿过。${QUALITY}${NO_TEXT}`,
    `16:9 抽象电路与代码流背景。发光走线如神经脉络延伸，虚化的代码纹理（不构成可读字符）、霓虹蓝紫光晕、玻璃质感薄片悬浮。${QUALITY}${NO_TEXT}`,
    `16:9 网络安全防御主题背景。三层同心能量护盾光弧、向外扩散的数据波纹、星空般光点、深邃蓝黑渐变。${QUALITY}${NO_TEXT}`,
  ],
  // 漏洞专项周报：星云、玻璃质感、柔和高级感
  weekly: [
    `16:9 高级感深色商务科技背景。深空紫蓝星云、缓慢流动的光带、磨砂玻璃质感几何薄片、柔和光晕与细微噪点。${QUALITY}${NO_TEXT}`,
    `16:9 极简未来感背景。深墨蓝底、单侧体积光斜射、几何光影分割、细密网格与悬浮微粒、克制的高级灰蓝配色。${QUALITY}${NO_TEXT}`,
    `16:9 抽象数据星球背景。深色空间中的发光球体轮廓、环绕的数据光环、星尘粒子、蓝紫渐变光晕。${QUALITY}${NO_TEXT}`,
  ],
  // 专项漏洞检测：橙红警示、雷达、扫描
  detect: [
    `16:9 网络安全检测告警主题背景。暗底上的橙色雷达同心波纹、扫描光线扫过、靶心定位光标、告警红点闪烁光晕。${QUALITY}${NO_TEXT}`,
    `16:9 漏洞扫描抽象背景。放大镜检视发光代码纹理（不构成可读字符）、橙色高亮区块、扫描网格线与光带、深蓝黑底。${QUALITY}${NO_TEXT}`,
    `16:9 威胁定位主题背景。暗场中的十字准星光斑、环形扫描刻度光圈、橙红警示光晕与粒子流。${QUALITY}${NO_TEXT}`,
  ],
};

const VARIANTS = STYLES[track] || STYLES.release;
if (!STYLES[track]) console.warn(`[警告] 未知轨道 ${track}，使用 release 风格`);

const dir = path.join(ROOT, 'pool', 'backgrounds', track);
fs.mkdirSync(dir, { recursive: true });
const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);

let made = 0;
for (let i = 0; i < count; i++) {
  const variant = VARIANTS[(made + i) % VARIANTS.length];
  const ext = engine === 'ark' ? '.jpeg' : '.png';
  const tmp = path.join(ROOT, 'output', `bg_cand_${stamp}_${i}${ext}`);
  console.log(`\n[${i + 1}/${count}] 生成背景（变体 ${(made + i) % VARIANTS.length + 1}，engine=${engine}）...`);
  try {
    const genArgs = engine === 'ark'
      ? [path.join(ROOT, 'scripts', 'generate-cover-ark.mjs'), '--prompt', variant, '--out', tmp]
      : [path.join(ROOT, 'scripts', 'generate-cover-web.mjs'), '--prompt', variant, '--out', tmp, '--timeout', '240'];
    if (engine === 'ark' && arg('size')) genArgs.push('--size', arg('size'));
    if (process.argv.includes('--show') && engine !== 'ark') genArgs.push('--show');
    execFileSync(NODE, genArgs, { stdio: 'inherit' });
  } catch {
    console.warn('  [跳过] 生图失败/超时');
    continue;
  }
  if (!fs.existsSync(tmp)) { console.warn('  [跳过] 未产出文件'); continue; }

  // OCR 无字检查：有任何可读文字就拒绝入池
  let code = 0;
  const repFile = tmp + '.json';
  try {
    execFileSync(PY, [path.join(ROOT, 'scripts', 'check-no-text.py'), '--image', tmp, '--json', repFile], { stdio: 'inherit' });
  } catch (e) { code = e.status ?? 1; }
  if (code !== 0) {
    console.warn('  [拒绝入池] 背景里检出文字');
    try { fs.unlinkSync(tmp); } catch {}
    try { fs.unlinkSync(repFile); } catch {}
    continue;
  }
  const final = path.join(dir, `bg_${stamp}_${i}${ext}`);
  fs.renameSync(tmp, final);
  try { fs.unlinkSync(repFile); } catch {}
  made++;
  console.log(`  [入池] ${final}`);
}

const total = fs.existsSync(dir) ? fs.readdirSync(dir).filter(f => /\.(png|jpe?g)$/i.test(f)).length : 0;
console.log(`\n完成：本次新增 ${made} 张，池内（${track}）共 ${total} 张 -> ${dir}`);
