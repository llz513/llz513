#!/usr/bin/env node
/**
 * 重算产物自检警告（2026-12-07 维护脚本）
 *
 * 背景：auditArtifacts 只在步骤合并时跑一次，`__auditWarns` 会一直留在 status.json 里。
 * 2026-12-07 修掉了两类伪路径误报（URL 端点 / skill references 被当文件引用），
 * 但老任务身上仍是旧警告 → 情报页「违规数」虚高（45 条），真问题被淹没。
 *
 * 本脚本按修好后的口径重算所有任务的自检警告并回写 __auditWarns。
 * 口径与 engine/scheduler.mjs 的 auditArtifacts 保持一致（改动请两处同步）。
 *
 * 用法：node scripts/reaudit-warns.mjs [--dry]
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const JOBS = 'E:\\AI-应急响应\\任务';
const DRY = process.argv.includes('--dry');

function stepArtifactDir(jobDir, taskId, i, step) {
  // 与 engine/scheduler.mjs 的 stepArtifactDir 完全一致：严格 NN-<key>，不做前缀兜底
  //（2026-12-07：兜底会让不同步序的目录串味，重算出错误的警告，宁可严格）
  return path.join(jobDir, 'artifacts', `${String(i + 1).padStart(2, '0')}-${step.key}`);
}

function auditTask(jobDir, t) {
  const warns = [];
  for (let i = 0; i < (t.steps || []).length; i++) {
    const s = t.steps[i];
    const stepDir = stepArtifactDir(jobDir, t.id, i, s);
    const pngHashes = new Map();
    for (const a of (s.artifacts || [])) {
      try {
        if (!a || !a.path || !fs.existsSync(a.path)) continue;
        const base = path.basename(a.path);
        if (/\.md$/i.test(a.path)) {
          const txt = fs.readFileSync(a.path, 'utf8');
          const heads = txt.split('\n').filter(l => /^##\s+/.test(l)).map(l => l.trim());
          const seenH = new Set();
          for (const h of heads) {
            if (seenH.has(h)) warns.push(`[步骤${i + 1}] ${base}：重复章节 ${h}`);
            seenH.add(h);
          }
          // 与 scheduler.auditArtifacts 同步的口径（2026-12-07 修）
          const refs = [...txt.matchAll(/([\w\u4e00-\u9fa5.-]+\/[\w\u4e00-\u9fa5.-]+\.(?:png|jpe?g|pcap|md|xml|rulexml))/g)]
            .map(m => ({ r: m[1], pre: txt[m.index - 1] || '' }))
            .filter(x => !/\.\.|[\(\)\[\]<>*?]|^\d+-\d+\./.test(x.r))
            .filter(x => x.pre !== '/' && x.pre !== '\\')
            .filter(x => !/^(references|skills|assets|node_modules)\//i.test(x.r))
            .map(x => x.r);
          for (const r of new Set(refs)) {
            const cand = [path.join(stepDir, r), path.join(path.dirname(a.path), r), path.join(jobDir, 'artifacts', r)];
            if (!cand.some(p2 => fs.existsSync(p2))) warns.push(`[步骤${i + 1}] ${base}：引用路径不存在 ${r}`);
          }
        } else if (/\.(png|jpe?g)$/i.test(a.path)) {
          const h = crypto.createHash('md5').update(fs.readFileSync(a.path)).digest('hex');
          if (pngHashes.has(h)) warns.push(`[步骤${i + 1}] 截图重复：${base} 与 ${pngHashes.get(h)} 内容相同`);
          else pngHashes.set(h, base);
        }
      } catch {}
    }
  }
  return warns;
}

let changed = 0, totalWarn = 0, before = 0;
for (const d of fs.readdirSync(JOBS, { withFileTypes: true })) {
  if (!d.isDirectory()) continue;
  const base = path.join(JOBS, d.name);
  const cands = [];
  if (fs.existsSync(path.join(base, 'status.json'))) cands.push(base);
  else {
    for (const s2 of fs.readdirSync(base, { withFileTypes: true })) {
      if (s2.isDirectory() && fs.existsSync(path.join(base, s2.name, 'status.json'))) cands.push(path.join(base, s2.name));
    }
  }
  for (const jobDir of cands) {
    const sf = path.join(jobDir, 'status.json');
    let t; try { t = JSON.parse(fs.readFileSync(sf, 'utf8').replace(/^\uFEFF/, '')); } catch { continue; }
    const old = Array.isArray(t.__auditWarns) ? t.__auditWarns : [];
    before += old.length;
    const warns = auditTask(jobDir, t);
    totalWarn += warns.length;
    const same = old.length === warns.length && old.every((x, k) => x === warns[k]);
    if (!same) {
      changed++;
      console.log(`${path.basename(jobDir)}: ${old.length} → ${warns.length} 条`);
      for (const w of warns.slice(0, 6)) console.log('    ' + w.slice(0, 140));
      if (!DRY) {
        t.__auditWarns = warns;
        const tmp = sf + '.tmp';
        fs.writeFileSync(tmp, JSON.stringify(t, null, 1), 'utf8');
        fs.renameSync(tmp, sf);
      }
    }
  }
}
console.log(`\n任务扫描完成：${changed} 个任务警告有变化｜旧 ${before} 条 → 新 ${totalWarn} 条${DRY ? '（dry-run 未写盘）' : ''}`);
