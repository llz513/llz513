// 期数顺延批量预生成封面：发版往后延 N 期，周报隔 step 期生成
// 用法:
//   node scripts/gen-upcoming.mjs --track release --product 虚拟补丁 --from 43 --count 5
//     → 生成 第44~48期 的封面入池
//   node scripts/gen-upcoming.mjs --track weekly --from 18 --count 3 --step 2
//     → 生成 第20/22/24期 的封面入池
// 底层调 gen-pool.mjs 的批量逻辑（逐字校验 + 去重，通过才入池）
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const NODE = process.execPath;

const arg = (n, d) => { const i = process.argv.indexOf('--' + n); return i >= 0 ? process.argv[i + 1] : d; };
const track = arg('track', 'release');
const from = Number(arg('from', 0));
const count = Number(arg('count', 5));
const step = Number(arg('step', track === 'weekly' ? 2 : 1));
const product = arg('product', '虚拟补丁');
const year = arg('year', String(new Date().getFullYear()));

if (!from) { console.error('缺少 --from <当前期数>'); process.exit(1); }

// 生成顺延标题序列
function makeTitles() {
  const titles = [];
  for (let i = 1; i <= count; i++) {
    const n = from + i * step;
    if (track === 'release') {
      titles.push(`亚信安全规则研发组-DS${product}规则库发布通告（Y${year} 第${n}期）`);
    } else if (track === 'weekly') {
      titles.push(`网络安全研究院规则组 漏洞专项周报 · 第 ${n} 期`);
    }
  }
  return titles;
}

const titles = makeTitles();
console.log(`[计划] ${track} 期数 ${from}+${step}×${count}，共 ${titles.length} 期：`);
titles.forEach(t => console.log('  - ' + t));

// 组装 gen-pool 参数（--titles "A||B||C"）
const joined = titles.join('||');
const genArgs = [path.join(ROOT, 'scripts', 'gen-pool.mjs'), '--track', track, '--titles', joined];
if (process.argv.includes('--show')) genArgs.push('--show');
if (process.argv.includes('--skip-login-check')) genArgs.push('--skip-login-check');

console.log('\n[执行] 调 gen-pool 批量生成...');
try {
  execFileSync(NODE, genArgs, { stdio: 'inherit' });
  console.log('[完成] 期数顺延预生成结束');
} catch (e) {
  console.error('[失败] 生成中断：' + (e.message || e));
  process.exit(1);
}
