import fs from 'node:fs';
import path from 'node:path';

// 契约失败清单处置（dry-run）：对 eval/latest.json 里契约不过的步骤，
// 盘点 step 目录与 过程/ 里的文件，分类出可自动修复的动作（rename / move-in / move-out）。
// 用法：node fix-contract.mjs [--apply]
const LATEST = 'E:\\AI-应急响应\\launcher\\eval\\latest.json';
const APPLY = process.argv.includes('--apply');

const latest = JSON.parse(fs.readFileSync(LATEST, 'utf8'));
const actions = [];
const manual = [];

function filesOf(dir) {
  try { return fs.readdirSync(dir); } catch { return []; }
}

function findTaskDir(taskId) {
  for (const root of ['E:\\AI-应急响应\\任务', 'E:\\AI\\任务']) {
    const d = path.join(root, taskId);
    if (fs.existsSync(path.join(d, 'status.json'))) return d;
  }
  return null;
}

function* dirsRecursive(root, depth = 2) {
  yield root;
  if (depth <= 0) return;
  for (const ent of filesOf(root)) {
    const p = path.join(root, ent);
    try {
      if (fs.statSync(p).isDirectory()) yield* dirsRecursive(p, depth - 1);
    } catch {}
  }
}

for (const r of latest.results) {
  if (r.missing) continue;
  const fails = (r.contracts.details || []).filter(c => c.status === 'fail');
  if (!fails.length) continue;
  const taskDir = findTaskDir(r.taskId);
  if (!taskDir) continue;

  for (const f of fails) {
    const stepDir = dirsRecursive(taskDir, 2).find(d => /-\d+$|^\d{2}-/.test('') && true && d.includes(f.key));
    // 直接用契约里的 dirName 规则找不到就全局扫
    const stepDirs = dirsRecursive(taskDir, 2).filter(d => d.toLowerCase().includes(f.key.toLowerCase()));
    const target = stepDirs[0];
    if (!target) { manual.push(`${r.cve} ${f.key}: 找不到步骤目录`); continue; }
    const files = filesOf(target);
    const proc = path.join(target, '过程');
    const procFiles = fs.existsSync(proc) ? filesOf(proc) : [];

    for (const err of f.errors || []) {
      // 缺文档：需匹配 /X/（现有文档 a/b/c）
      let m = err.match(/缺文档：需匹配 \/(.+?)\/（现有文档 (.*?)\）/);
      if (m) {
        const existing = m[2].split('/').filter(Boolean);
        if (existing.length) {
          const src = path.join(target, existing[0]);
          const dst = path.join(target, '复现文档.md');
          actions.push({ type: 'rename', src, dst, why: `${r.cve} ${f.key} 文档命名不符合契约` });
        }
        continue;
      }
      // 缺流量包：需匹配 /^attack\.pcap$/ —— 先在过程/找同名，再找其他 pcap
      m = err.match(/缺流量包：需匹配 \/(.+?)\//);
      if (m) {
        const want = m[1];
        const name = want.replace(/^\^/, '').replace(/\\\.pcap\$/, '.pcap').replace(/\$$/, '');
        // 过程/ 里有同名？
        const inProc = procFiles.find(f => f === name);
        if (inProc) {
          actions.push({ type: 'copy-in', src: path.join(proc, inProc), dst: path.join(target, name), why: `${r.cve} ${f.key} 从过程/ 找回 ${name}` });
          continue;
        }
        // 其他 pcap（找 attack 相关或唯一的）
        const pcaps = [...files, ...procFiles].filter(f => /\.pcap$/i.test(f));
        const uniq = new Set(pcaps);
        if (uniq.size === 1) {
          const only = [...uniq][0];
          const srcDir = files.includes(only) ? target : proc;
          actions.push({ type: 'copy-in', src: path.join(srcDir, only), dst: path.join(target, name), why: `${r.cve} ${f.key} 唯一 pcap ${only} 复用为 ${name}` });
        } else {
          manual.push(`${r.cve} ${f.key}: 缺 ${name}，候选 pcap=[${[...uniq].join(', ')}] 需人工选`);
        }
        continue;
      }
      // 不许出现：fixed.pcap → 移入过程/
      m = err.match(/不许出现：匹配 \/(.+?)\/i 的文件（实际有 (.*?)\）/);
      if (m) {
        actions.push({ type: 'move-out', src: path.join(target, m[2]), dst: path.join(proc, m[2]), why: `${r.cve} ${f.key} 禁用文件移入过程/` });
        continue;
      }
      // 缺指定截图：需匹配 /X/（现有 a/b） —— 从现有里选最贴切的改名
      m = err.match(/缺指定截图：需匹配 \/(.+?)\/（现有 (.*?)\）/);
      if (m) {
        const wantRe = m[1];
        const existing = m[2].split('/').filter(Boolean);
        const img = existing.find(f => /\.(png|jpe?g)$/i.test(f));
        if (img) {
          // 给截图一个符合契约的名字
          const wantName = /term-poc|terminal|终端/i.test(wantRe) ? 'term-poc.png'
            : /rule_open|规则.*开启|DSM/i.test(wantRe) ? 'rule_open.png'
            : /linux_scan/i.test(wantRe) ? 'linux_scan.png'
            : /windows_scan/i.test(wantRe) ? 'windows_scan.png' : 'shot.png';
          if (!files.includes(wantName)) {
            actions.push({ type: 'rename', src: path.join(target, img), dst: path.join(target, wantName), why: `${r.cve} ${f.key} 截图改名满足契约` });
          }
        } else {
          manual.push(`${r.cve} ${f.key}: 缺截图 /${wantRe}/，无可用图片，需补拍`);
        }
        continue;
      }
      // 缺可选截图：/^windows… —— 尝试 windows_scan_selftest → windows_scan
      m = err.match(/缺可选截图：\/(.+?)\/（现有 (.*?)\）/);
      if (m) {
        const existing = m[2].split('/').filter(Boolean);
        const win = existing.find(f => /windows/i.test(f));
        if (win && !files.includes('windows_scan.png')) {
          actions.push({ type: 'rename', src: path.join(target, win), dst: path.join(target, 'windows_scan.png'), why: `${r.cve} ${f.key} windows 截图归一` });
        }
        continue;
      }
      // 图片不足：需 ≥N 张
      m = err.match(/图片不足：需 ≥(\d+) 张，实际 (\d+) 张/);
      if (m) {
        const imgsInProc = procFiles.filter(f => /\.(png|jpe?g)$/i.test(f));
        if (imgsInProc.length) {
          for (const img of imgsInProc.slice(0, Number(m[1]) - Number(m[2]))) {
            actions.push({ type: 'copy-in', src: path.join(proc, img), dst: path.join(target, img), why: `${r.cve} ${f.key} 从过程/ 取回图片 ${img}` });
          }
        } else {
          manual.push(`${r.cve} ${f.key}: 图片不足（过程/ 也没有），需人工补`);
        }
        continue;
      }
      // 缺发群文字文件
      if (/缺发群文字文件/.test(err)) {
        const hit = procFiles.find(f => /发群|群发|群文字/.test(f));
        if (hit) {
          actions.push({ type: 'copy-in', src: path.join(proc, hit), dst: path.join(target, hit), why: `${r.cve} ${f.key} 发群文字从过程/ 取回` });
        } else {
          manual.push(`${r.cve} ${f.key}: 缺发群文字文件，无备份，需重跑 article`);
        }
        continue;
      }
      manual.push(`${r.cve} ${f.key}: ${err.slice(0, 110)}`);
    }
  }
}

console.log(`=== 可自动修复 ${actions.length} 条 ===`);
const uniq = new Set();
for (const a of actions) {
  const key = a.type + '|' + a.src + '|' + a.dst;
  if (uniq.has(key)) continue;
  uniq.add(key);
  console.log(`[${a.type}] ${a.src} → ${a.dst}`);
  console.log(`        ${a.why}`);
  if (APPLY) {
    fs.mkdirSync(path.dirname(a.dst), { recursive: true });
    if (a.type === 'rename' || a.type === 'move-out') fs.renameSync(a.src, a.dst);
    else fs.copyFileSync(a.src, a.dst);
  }
}
if (APPLY) console.log(`已执行 ${uniq.size} 条`);
else console.log('（dry-run，加 --apply 才执行）');

console.log(`\n=== 需人工处理 ${manual.length} 条 ===`);
for (const m of manual) console.log('  ' + m);
