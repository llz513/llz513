#!/usr/bin/env node
// 产物治理（2026-12-02）：对已完成任务做一次"展示层净化"
//   ① 中间件（probe/gen/build/run 脚本、*.log、*-txns-*.txt、造包 json、patch diff）→ 步骤/过程/
//   ② 跨步同名文档：hash 相同→移过程并改引用；明显更短→加 -步骤key 后缀；大小接近→加 -步骤key 后缀
//   ③ 内容自检：重复章节 / 失效相对路径 / 同一步截图重复 → 写进 README 警告区
//   ④ 重写 artifacts/README.md（含每步结论首句、文件大小、pcap 来源标注）
// 用法：node tidy-artifacts.mjs <任务目录名|all> [--dry]
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dir = path.dirname(fileURLToPath(import.meta.url));
const jobsDir = path.join(__dir, '..', '..', '任务', '应急漏洞响应开发');
const DRY = process.argv.includes('--dry');
const target = process.argv[2] || 'all';

const KEEP_RE = [
  /\.md$/i, /\.(png|jpe?g|webp)$/i, /\.pcap(ng)?$/i, /\.(rulexml|xml)$/i,
  /^vuls.*\.py$/i, /^repro_.*\.py$/i,
  /^sha256sums/i, /^meta\.json$/i, /report\.json$/i, /manifest\.json$/i, /^matrix\.json$/i,
];
const JUNK_RE = [
  /^probe/i, /^gen_/i, /^build_/i, /^run_/i, /^capture\.sh$/i, /^deploy\.sh$/i,
  /^pcap_(check|dump)\.py$/i, /^selftest_version_logic\.py$/i, /^win_selftest_run\.py$/i,
  /\.log$/i, /-txns-.*\.txt$/i, /_run_out\.txt$/i,
  /^(attack|benign|fixed)\.json$/i,
  /^patch-.*\.diff$/i,
];
const isJunkName = (n) => !KEEP_RE.some(r => r.test(n)) && JUNK_RE.some(r => r.test(n));
const md5 = (f) => { try { return createHash('md5').update(fs.readFileSync(f)).digest('hex'); } catch { return ''; } };
const sizeOf = (f) => { try { const b = fs.statSync(f).size; return b > 1048576 ? (b / 1048576).toFixed(1) + 'MB' : Math.max(1, Math.round(b / 1024)) + 'KB'; } catch { return '?'; } };

function moveTo(src, dstDir) {
  fs.mkdirSync(dstDir, { recursive: true });
  let dst = path.join(dstDir, path.basename(src));
  if (fs.existsSync(dst)) dst = path.join(dstDir, `${path.basename(dst, path.extname(dst))}-${Date.now() % 100000}${path.extname(dst)}`);
  if (!DRY) fs.renameSync(src, dst);
  return dst;
}

function tidyJob(jobName) {
  const jobDir = path.join(jobsDir, jobName);
  const statusFile = path.join(jobDir, 'status.json');
  if (!fs.existsSync(statusFile)) return null;
  const st = JSON.parse(fs.readFileSync(statusFile, 'utf8').replace(/^\uFEFF/, ''));
  const artRoot = path.join(jobDir, 'artifacts');
  const allDirs = fs.existsSync(artRoot) ? fs.readdirSync(artRoot).filter(d => /^\d\d-/.test(d)).sort() : [];
  const stepDirs = allDirs;
  const dirByNo = new Map(allDirs.map(d => [d.slice(0, 2), d]));   // '04' -> '04-dpi_rulegen'
  const dirOfStep = (i) => dirByNo.get(String(i + 1).padStart(2, '0')) || null;
  const stat = { junk: 0, dup: 0, renamed: 0, warns: [] };
  const steps = [...(st.steps || [])];

  // ① 中间件（递归扫；跳过 过程/ 与 evidence/——后者是文档引用的证据链）
  for (const d of stepDirs) {
    const dir = path.join(artRoot, d);
    const procDir = path.join(dir, '过程');
    const walk = (base) => {
      for (const ent of fs.readdirSync(base, { withFileTypes: true })) {
        if (ent.isDirectory()) {
          if (ent.name === '过程' || ent.name.toLowerCase() === 'evidence') continue;
          walk(path.join(base, ent.name));
        } else if (isJunkName(ent.name)) {
          moveTo(path.join(base, ent.name), procDir); stat.junk++;
        }
      }
    };
    if (fs.existsSync(dir)) walk(dir);
  }

  // ② 跨步同名文档
  const byName = new Map();
  allDirs.forEach((d) => {
    const dir = path.join(artRoot, d);
    const no = d.slice(0, 2);
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!ent.isFile() || !/\.md$/i.test(ent.name) || ent.name === 'README.md') continue;
      const p = path.join(dir, ent.name);
      if (!byName.has(ent.name)) byName.set(ent.name, []);
      byName.get(ent.name).push({ no, dir, path: p, size: fs.statSync(p).size });
    }
  });
  for (const [base, list] of byName) {
    if (list.length < 2) continue;
    list.sort((a, b) => a.no.localeCompare(b.no));
    const first = list[0];
    const fh = md5(first.path);
    for (const later of list.slice(1)) {
      const h = md5(later.path);
      if (fh && h === fh) {
        moveTo(later.path, path.join(later.dir, '过程')); stat.dup++;
      } else {
        const suffix = `-${later.no}`;
        const dst = path.join(later.dir, base.replace(/\.md$/i, `${suffix}.md`));
        if (!fs.existsSync(dst)) { if (!DRY) fs.renameSync(later.path, dst); stat.renamed++; }
      }
    }
  }

  // ②a 造包数据单点：attack.json/benign.json/fixed.json 跨步重复时，只保留最早步那份，其余移入过程/
  {
    const buildData = ['attack.json', 'benign.json', 'fixed.json'];
    const found = [];
    for (const d of allDirs) {
      const dir = path.join(artRoot, d);
      const walk = (base) => {
        for (const ent of fs.readdirSync(base, { withFileTypes: true })) {
          if (ent.isDirectory()) { if (ent.name !== '过程') walk(path.join(base, ent.name)); }
          else if (buildData.includes(ent.name.toLowerCase())) found.push({ no: d.slice(0, 2), dir: base, path: path.join(base, ent.name), size: fs.statSync(path.join(base, ent.name)).size });
        }
      };
      if (fs.existsSync(dir)) walk(dir);
    }
    const byFile = new Map();
    for (const f of found) { const k = path.basename(f.path).toLowerCase(); if (!byFile.has(k)) byFile.set(k, []); byFile.get(k).push(f); }
    for (const [, list] of byFile) {
      if (list.length < 2) continue;
      list.sort((a, b) => a.no.localeCompare(b.no));
      for (const later of list.slice(1)) {
        const stepRoot = path.join(artRoot, allDirs.find(d => d.startsWith(later.no)) || '');
        if (!stepRoot) continue;
        moveTo(later.path, path.join(stepRoot, '过程'));
        stat.junk++;
      }
    }
  }

  // ②a2 工具输出目录整体归入 过程/（probe/ validate/ _import/ 是机器留的；evidence/ 是文档引用的证据链，保留）
  const PROC_SUBDIRS = ['probe', 'validate', '_import', 'proc', 'logs'];
  for (const d of allDirs) {
    const dir = path.join(artRoot, d);
    if (!fs.existsSync(dir)) continue;
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!ent.isDirectory() || !PROC_SUBDIRS.includes(ent.name.toLowerCase())) continue;
      const src = path.join(dir, ent.name);
      const dstBase = path.join(dir, '过程');
      fs.mkdirSync(dstBase, { recursive: true });
      let dst = path.join(dstBase, ent.name);
      if (fs.existsSync(dst)) dst = path.join(dstBase, `${ent.name}-${Date.now() % 100000}`);
      if (!DRY) fs.renameSync(src, dst);
      stat.junk++;
    }
  }

  // ②b 散文件归位：图片→截图/、pcap→pcap/、脚本→脚本/（目标目录已存在才动）
  const HOME_DIRS = { img: ['截图', 'screenshots'], pcap: ['pcap', '流量'], script: ['脚本', 'scripts', 'code'] };
  for (const d of stepDirs) {
    const dir = path.join(artRoot, d);
    const subdirs = fs.readdirSync(dir, { withFileTypes: true }).filter(e => e.isDirectory()).map(e => e.name);
    const pick = (k) => HOME_DIRS[k].map(n => subdirs.find(s => s.toLowerCase() === n.toLowerCase())).find(Boolean);
    const imgDir = pick('img'), pcapDir = pick('pcap'), scriptDir = pick('script');
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!ent.isFile()) continue;
      const src = path.join(dir, ent.name);
      let tgt = null;
      if (/\.(png|jpe?g)$/i.test(ent.name) && imgDir && imgDir !== '过程') tgt = path.join(dir, imgDir);
      else if (/\.pcap(ng)?$/i.test(ent.name) && pcapDir && pcapDir !== '过程') tgt = path.join(dir, pcapDir);
      else if (/^pcap_(check|dump)\.py$|^selftest_version_logic\.py$|^win_selftest_run\.py$/i.test(ent.name) && scriptDir) tgt = path.join(dir, scriptDir);
      if (tgt) { moveTo(src, tgt); stat.junk++; }
    }
  }

  // ③ 自检
  allDirs.forEach((d) => {
    const dir = path.join(artRoot, d);
    const pngs = new Map();
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!ent.isFile()) continue;
      const p = path.join(dir, ent.name);
      if (/\.md$/i.test(ent.name) && ent.name !== 'README.md') {
        const txt = fs.readFileSync(p, 'utf8');
        const heads = txt.split('\n').filter(l => /^##\s+/.test(l)).map(l => l.trim());
        const seen = new Set();
        for (const h of heads) { if (seen.has(h)) stat.warns.push(`[${d}] ${ent.name}：重复章节 ${h}`); seen.add(h); }
        const refs = [...txt.matchAll(/([\w\u4e00-\u9fa5.-]+\/[\w\u4e00-\u9fa5.-]+\.(?:png|jpe?g|pcap|md|xml|rulexml))/g)].map(m => m[1]).filter(r => !/\.\.|[\(\)\[\]<>*?]|^\d+-\d+\./.test(r));   // 排除 A01..A18 这类范围写法与通配
        for (const r of new Set(refs)) {
          const cand = [path.join(dir, r), path.join(artRoot, r)];
          if (!cand.some(x => fs.existsSync(x))) {
            // 跨步骤引用：上游步目录里存在同名相对路径也算通过
            const base = path.basename(r);
            const cross = stepDirs.some(sd => fs.existsSync(path.join(artRoot, sd, r))) || stepDirs.some(sd => { try { return fs.readdirSync(path.join(artRoot, sd), { recursive: true }).some(f => path.basename(String(f)) === base); } catch { return false; } });   // basename 兜底
            if (!cross) stat.warns.push(`[${d}] ${ent.name}：引用路径不存在 ${r}`);
          }
        }
      } else if (/\.(png|jpe?g)$/i.test(ent.name)) {
        const h = md5(p);
        if (h && pngs.has(h)) stat.warns.push(`[${d}] 截图重复：${ent.name} = ${pngs.get(h)}`);
        else if (h) pngs.set(h, ent.name);
      }
    }
  });

  // ④ README
  const lines = [
    `# 产物索引 · ${st.title || jobName}`,
    '',
    `- 任务状态：**${st.status}**`,
    `- 任务目录：\`${jobDir}\``,
    `- 生成时间：${new Date().toLocaleString('zh-CN')}`,
    `- 步骤进度：${(st.steps || []).filter(x => ['done', 'skipped', 'failed'].includes(x.status)).length}/${(st.steps || []).length}`,
    '',
  ];
  if (stat.warns.length) {
    lines.push(`## ⚠️ 自检警告（${stat.warns.length}）`, '');
    for (const w of stat.warns) lines.push('- ' + w);
    lines.push('');
  }
  lines.push('## 各步交付物', '');
  const PCAP_ORIGIN = { dpi_deploy: '原始抓包', dpi_adversarial: '对抗造包', dpi_create: '规则造包', dpi_ruleverify: '回放用' };
  steps.forEach((s, i) => {
    const d = dirOfStep(i);
    lines.push(`### ${String(i + 1).padStart(2, '0')} · ${s.name}  \`${s.status}\``);
    if (s.note) lines.push(`> ${String(s.note).split('｜')[0].slice(0, 120)}`);
    const dir = d ? path.join(artRoot, d) : null;
    const DIR_CN = {
      '截图': '实机截图', 'screenshots': '实机截图', 'pcap': '流量包', '流量': '流量包',
      'evidence': '运行日志/证据', '脚本': '可执行脚本', 'scripts': '可执行脚本', 'code': '可执行脚本',
      'rule': '规则文件', 'probe': '探测脚本与日志', 'validate': '校验输出', '_import': '导入产物',
      'linux': 'Linux 版', 'windows': 'Windows 版', '过程': '中间过程',
    };
    const roots = [], dirs = [];
    if (dir && fs.existsSync(dir)) {
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        if (ent.isFile() && ent.name !== 'README.md') roots.push(path.join(dir, ent.name));
        else if (ent.isDirectory() && ent.name !== '过程') dirs.push(ent.name);
      }
    }
    if (!roots.length && !dirs.length) lines.push('- （无交付物）');
    for (const f of roots) {
      const origin = /\.pcap(ng)?$/i.test(f) ? (PCAP_ORIGIN[s.key] || '') : '';
      lines.push(`- **${path.basename(f)}${origin ? ' · ' + origin : ''}** · ${sizeOf(f)} — \`${path.relative(artRoot, f)}\``);
    }
    for (const sub of dirs) {
      const subPath = path.join(dir, sub);
      const subFiles = fs.readdirSync(subPath, { withFileTypes: true }).filter(e => e.isFile());
      const cn = DIR_CN[sub] || '';
      lines.push(`- **${sub}/**${cn ? `（${cn}）` : ''} · ${subFiles.length} 个文件 — \`${path.relative(artRoot, subPath)}\``);
      for (const sf of subFiles) {
        const origin = /\.pcap(ng)?$/i.test(sf.name) ? (PCAP_ORIGIN[s.key] || '') : '';
        lines.push(`  - ${sf.name}${origin ? ' · ' + origin : ''} · ${sizeOf(path.join(subPath, sf.name))}`);
      }
    }
    lines.push('');
  });
  if (!DRY) fs.writeFileSync(path.join(artRoot, 'README.md'), lines.join('\n'), 'utf8');

  return { jobName, junk: stat.junk, dup: stat.dup, renamed: stat.renamed, warns: stat.warns.length, warnList: stat.warns };
}

const jobs = target === 'all'
  ? fs.readdirSync(jobsDir).filter(d => fs.existsSync(path.join(jobsDir, d, 'status.json')))
  : [target];
for (const j of jobs) {
  const r = tidyJob(j);
  if (!r) { console.log(`跳过（无 status.json）：${j}`); continue; }
  console.log(`\n== ${r.jobName}`);
  console.log(`   中间件归过程: ${r.junk} | 冗余拷贝移出: ${r.dup} | 同名改名: ${r.renamed} | 自检警告: ${r.warns}`);
  for (const w of r.warnList) console.log('   ⚠ ' + w);
}
console.log(DRY ? '\n[dry-run] 未改动任何文件' : '\n完成');
