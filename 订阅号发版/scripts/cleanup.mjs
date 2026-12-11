// 订阅号发版收尾清理：发送完成后清掉 output/ 下的中间产物
// 用法: node scripts/cleanup.mjs [--dry] [--keep-result 2] [--keep-log 1]
// 保留:
//   - output/last-publish.json                （最近一次发版结果，交付要查）
//   - output/publish-result*.png              （最近 N 张后台截图，默认 2 张 + publish-result.png 副本）
//   - output/ 下最近 1 个 *.log                （最近一次运行日志，排查用）
// 删除: output/ 根目录下其余全部文件（候选图、去水印图、verify_*.json、探测/调试截图、临时脚本等）
// 不碰: history/（已归档封面）、profile/、profile-doubao/、assets/、scripts/、config.json
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const OUT = path.join(ROOT, 'output');

function arg(name, def) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
}
const dry = process.argv.includes('--dry');
const keepResult = Number(arg('keep-result', 2));
const keepLog = Number(arg('keep-log', 1));

if (!fs.existsSync(OUT)) { console.log('[清理] output/ 不存在，跳过'); process.exit(0); }

const files = fs.readdirSync(OUT, { withFileTypes: true })
  .filter(d => d.isFile())
  .map(d => {
    const full = path.join(OUT, d.name);
    return { name: d.name, full, mtime: fs.statSync(full).mtimeMs, size: fs.statSync(full).size };
  });

const KEEP_FIXED = new Set(['last-publish.json']);
const byTimeDesc = (a, b) => b.mtime - a.mtime;

const shots = files.filter(f => /^publish-result.*\.png$/i.test(f.name)).sort(byTimeDesc);
const keepShots = new Set(shots.slice(0, keepResult).map(f => f.name));
if (files.some(f => f.name === 'publish-result.png')) keepShots.add('publish-result.png');

const logs = files.filter(f => /\.log$/i.test(f.name)).sort(byTimeDesc);
const keepLogs = new Set(logs.slice(0, keepLog).map(f => f.name));

const doomed = files.filter(f => !KEEP_FIXED.has(f.name) && !keepShots.has(f.name) && !keepLogs.has(f.name));
const totalBytes = doomed.reduce((s, f) => s + f.size, 0);

console.log(`[清理] output/ 共 ${files.length} 个文件，待删 ${doomed.length} 个（${(totalBytes / 1024 / 1024).toFixed(1)} MB）`);
for (const f of doomed) {
  if (dry) console.log('  [待删] ' + f.name);
  else { fs.rmSync(f.full, { force: true }); }
}
console.log(`[清理] 保留：${[...KEEP_FIXED, ...keepShots, ...keepLogs].join(', ')}`);
if (!dry) console.log('[清理] 完成');
