// 构建 worker.mjs：把原 STEP_GUIDES 原样搬进 v3 模板
import fs from 'node:fs';

const SRC = process.argv[2];
const TPL = process.argv[3];
const OUT = process.argv[4];

const src = fs.readFileSync(SRC, 'utf8').replace(/^\uFEFF/, '');
const startMark = 'const STEP_GUIDES = {';
const s = src.indexOf(startMark);
if (s < 0) { console.error('STEP_GUIDES 未找到'); process.exit(1); }
const e = src.indexOf('\n};\n', s);
if (e < 0) { console.error('STEP_GUIDES 结束标记未找到'); process.exit(1); }
const block = src.slice(s, e + 4);   // 含 "};"

const tpl = fs.readFileSync(TPL, 'utf8').replace(/^\uFEFF/, '');
if (!tpl.includes('//__STEP_GUIDES__')) { console.error('模板缺占位符'); process.exit(1); }

const out = tpl.replace('//__STEP_GUIDES__', block);
fs.writeFileSync(OUT, out, 'utf8');
console.log(`OK  注入 STEP_GUIDES ${block.length} 字符 → ${OUT} (${out.length} 字符)`);
const keys = [...block.matchAll(/^\s{2}(\w+):\s*`/gm)].map(m => m[1]);
console.log('guide keys:', keys.join(', '));
