// engine/kb-scan.mjs — 知识初始扫描：把散落的知识资产登记进 INDEX.jsonl（2026-12-01）
// 原则：不搬文件，只建索引；scan 条目可全量重建，manual/distill 条目保留。
// 用法：node engine/kb-scan.mjs
import fs from 'node:fs';
import path from 'node:path';
import { KB_DIR, INDEX_FILE, stableId } from './kb.mjs';
import { ROOT } from './paths.mjs';

// 2026-12-11：项目根由 paths.mjs 推导，不再写死 E:\AI
const AI = ROOT;

// [文件/目录, 默认type, scope, 标签]
const SOURCES = [
  { p: path.join(AI, '技能全局约束.md'), type: 'rule', scope: 'global', tags: ['铁律', '全局约束'], mode: 'rules' },
  { p: path.join(AI, 'skills', 'cloud-security-vuln-judge-skill', 'KNOWLEDGE.md'), type: 'pattern', scope: 'skill:judge', tags: ['研判', 'KEV', '优先级'] },
  { p: path.join(AI, 'skills', 'cloudeyes-detection', 'KNOWLEDGE.md'), type: 'pattern', scope: 'skill:cloudeyes', tags: ['云眼', '检测', '截图'] },
  { p: path.join(AI, 'skills', 'ds-dpi-rule-create', 'KNOWLEDGE.md'), type: 'pattern', scope: 'skill:dpi', tags: ['DPI', '规则', '判据'] },
  { p: path.join(AI, 'skills', 'ds-vpatch-release-notes', 'KNOWLEDGE.md'), type: 'pattern', scope: 'skill:vpatch', tags: ['虚拟补丁', '发版'] },
  { p: path.join(AI, 'skills', 'ds-vulnscan-release', 'KNOWLEDGE.md'), type: 'pattern', scope: 'skill:vulnscan', tags: ['漏洞扫描', '发版'] },
  { p: path.join(AI, 'skills', 'ds-weekly-report', 'KNOWLEDGE.md'), type: 'pattern', scope: 'skill:weekly', tags: ['周报', '漏洞专项'] },
  { p: path.join(AI, 'skills', 'ds-weekly-work-report', 'KNOWLEDGE.md'), type: 'pattern', scope: 'skill:work-report', tags: ['周报', '工作周报'] },
  { p: path.join(AI, 'skills', 'emergency-vuln-response', 'KNOWLEDGE.md'), type: 'pattern', scope: 'skill:emergency', tags: ['应急', '流程'] },
  { p: path.join(AI, 'skills', 'kev-fullscore-daily', 'KNOWLEDGE.md'), type: 'pattern', scope: 'skill:kev', tags: ['KEV', '满分', '日更'] },
  { p: path.join(AI, 'skills', '误报漏报分析', 'KNOWLEDGE.md'), type: 'pattern', scope: 'skill:adversarial', tags: ['误报', '漏报', '对抗'] },
  { p: path.join(AI, 'vulscan-script', 'KNOWLEDGE.md'), type: 'pattern', scope: 'skill:scan', tags: ['扫描脚本', '仓库', '骨架'] },
  { p: path.join(AI, '漏洞复现知识库', 'DEPLOY.md'), type: 'pitfall', scope: 'skill:deploy', tags: ['部署', '环境', '通道'] },
  { p: path.join(AI, '漏洞复现知识库', 'KNOWLEDGE.md'), type: 'pattern', scope: 'skill:reproduce', tags: ['复现'] },
  { p: path.join(AI, '漏洞复现知识库', 'POC_SOURCES.md'), type: 'pattern', scope: 'skill:reproduce', tags: ['POC', '来源'] },
  { p: path.join(AI, '漏洞复现知识库', 'RCE_LEVELS.md'), type: 'pattern', scope: 'skill:reproduce', tags: ['RCE', '分级'] },
  { p: path.join(AI, '漏洞复现知识库', 'REPRODUCE.md'), type: 'pattern', scope: 'skill:reproduce', tags: ['复现', '抓包'] },
  { p: path.join(AI, '漏洞复现知识库', 'SCAN_SCRIPT.md'), type: 'pattern', scope: 'skill:scan', tags: ['扫描脚本', '双平台'] },
  { p: path.join(AI, '漏洞复现知识库', 'VULN_TYPES.md'), type: 'pattern', scope: 'skill:judge', tags: ['漏洞类型', '判型'] },
  { p: path.join(AI, '漏洞复现知识库', 'CASES'), type: 'case', scope: 'skill:reproduce', tags: ['案例', '复现'], mode: 'cases' },
  { p: path.join(AI, '知识留存', '系统skill知识库地图.md'), type: 'skill-ref', scope: 'global', tags: ['地图', '路由'], mode: 'maprows' },
];

const PITFALL_RE = /坑|失败|复发|禁止|误|陷阱|注意|别|不要/;
const today = new Date().toISOString().slice(0, 10);

function mkEntry(type, title, lesson, srcPath, tags, scope, snippet) {
  return {
    id: stableId('scan:' + srcPath, title),
    type, title: title.slice(0, 80),
    lesson: (lesson || '').slice(0, 300),
    path: srcPath, tags, scope,
    confidence: 'proven', updated: today, created: today,
    source: 'scan', hits: 0,
    snippet: (snippet || lesson || '').slice(0, 400),
  };
}

// 按 markdown 标题切块（#/##/### 都收，body <30 字符的跳过）
function scanMarkdown(file, src) {
  const txt = fs.readFileSync(file, 'utf8');
  const lines = txt.split('\n');
  const out = [];
  let cur = null;
  const flush = () => {
    if (!cur) return;
    const body = cur.body.trim();
    if (body.length < 30) { cur = null; return; }
    const type = src.type === 'pattern' && PITFALL_RE.test(cur.title) ? 'pitfall' : src.type;
    out.push(mkEntry(type, cur.title, body.split('\n')[0].slice(0, 200), file, src.tags, src.scope, body));
    cur = null;
  };
  for (const l of lines) {
    const m = l.match(/^#{1,3}\s+(.+)/);
    if (m) { flush(); cur = { title: m[1].trim(), body: '' }; }
    else if (cur) cur.body += l + '\n';
  }
  flush();
  // 全文无标题 → 文件级一条
  if (!out.length && txt.trim().length > 50) {
    out.push(mkEntry(src.type, path.basename(file, '.md'), txt.trim().split('\n')[0].slice(0, 200), file, src.tags, src.scope, txt.trim()));
  }
  return out;
}

// 技能全局约束：按编号条目切（1. / 21b. 开头）
function scanRules(file, src) {
  const txt = fs.readFileSync(file, 'utf8');
  const out = [];
  const re = /^(\d+[a-z]?\.\s+\*\*[^*]+\*\*[^\n]*(?:\n(?!\d+[a-z]?\.\s|##\s).*)*)/gm;
  let m;
  while ((m = re.exec(txt))) {
    const body = m[1].trim();
    const title = (body.match(/\*\*([^*]+)\*\*/) || [, body.slice(0, 40)])[1];
    out.push(mkEntry('rule', title, body.slice(0, 300), file, src.tags, src.scope, body));
  }
  return out;
}

// CASES：每个文件一条案例
function scanCases(dir, src) {
  const out = [];
  for (const f of fs.readdirSync(dir)) {
    if (!f.endsWith('.md')) continue;
    const fp = path.join(dir, f);
    const txt = fs.readFileSync(fp, 'utf8');
    const firstHead = (txt.match(/^#\s+(.+)/m) || [, f.replace(/\.md$/, '')])[1];
    out.push(mkEntry('case', firstHead.trim(), txt.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').slice(0, 250),
      fp, [...src.tags, f.replace(/\.md$/, '')], src.scope, txt));
  }
  return out;
}

// 知识库地图：表格每行一条 skill-ref
function scanMapRows(file, src) {
  const txt = fs.readFileSync(file, 'utf8');
  const out = [];
  for (const line of txt.split('\n')) {
    if (!line.startsWith('|') || /^\|[\s:|-]+\|$/.test(line) || line.includes('流程步')) continue;
    const cells = line.split('|').map(c => c.trim()).filter(Boolean);
    if (cells.length < 3) continue;
    out.push(mkEntry('skill-ref', `${cells[0]} → ${cells[1]}`, cells[3] || '', file, src.tags, src.scope, line));
  }
  return out;
}

export function scan() {
  const entries = [];
  for (const src of SOURCES) {
    try {
      if (!fs.existsSync(src.p)) { console.log('[skip 不存在]', src.p); continue; }
      let got = [];
      if (src.mode === 'rules') got = scanRules(src.p, src);
      else if (src.mode === 'cases') got = scanCases(src.p, src);
      else if (src.mode === 'maprows') got = scanMapRows(src.p, src);
      else got = scanMarkdown(src.p, src);
      console.log('[scan]', path.basename(src.p), '→', got.length, '条');
      entries.push(...got);
    } catch (e) { console.log('[scan 失败]', src.p, e.message); }
  }
  // 合并：保留非 scan 条目（manual / distill 写入的），scan 条目全量重建
  let existing = [];
  try {
    for (const line of fs.readFileSync(INDEX_FILE, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      try { const e = JSON.parse(line); if (e.source !== 'scan') existing.push(e); } catch {}
    }
  } catch {}
  // scan 内部按 id 去重（同文件同标题只留一条）
  const seen = new Map();
  for (const e of entries) if (!seen.has(e.id)) seen.set(e.id, e);
  const all = [...existing, ...seen.values()];
  fs.mkdirSync(KB_DIR, { recursive: true });
  const tmp = INDEX_FILE + '.tmp';
  fs.writeFileSync(tmp, all.map(e => JSON.stringify(e)).join('\n') + '\n', 'utf8');
  fs.renameSync(tmp, INDEX_FILE);
  return { scanned: seen.size, kept: existing.length, total: all.length };
}

// 人读版目录
export function writeIndexMd() {
  const entries = [];
  try {
    for (const line of fs.readFileSync(INDEX_FILE, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      try { entries.push(JSON.parse(line)); } catch {}
    }
  } catch {}
  const byType = {};
  for (const e of entries) (byType[e.type] = byType[e.type] || []).push(e);
  const lines = ['# 知识中枢索引', '', `> 自动生成（kb-scan）；条目 ${entries.length} 条｜更新 ${today}`, ''];
  for (const t of ['rule', 'pattern', 'pitfall', 'case', 'skill-ref']) {
    const list = byType[t] || [];
    if (!list.length) continue;
    lines.push(`## ${t}（${list.length}）`, '');
    for (const e of list) lines.push(`- **${e.title}**｜${e.path}｜命中 ${e.hits || 0}｜${e.updated || ''}`);
    lines.push('');
  }
  fs.writeFileSync(path.join(KB_DIR, 'INDEX.md'), lines.join('\n'), 'utf8');
}

if (process.argv[1] && process.argv[1].endsWith('kb-scan.mjs')) {
  const r = scan();
  writeIndexMd();
  console.log('[done]', JSON.stringify(r));
}
