// engine/kb.mjs — 知识中枢核心（2026-12-01）
// 统一知识入口：INDEX.jsonl 索引 + 关键词/标签检索 + 结构化写入。
// 原则：不搬现有文件，只建索引；scan 条目可重建，manual/distill 条目永久保留。
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { P } from './paths.mjs';

export const KB_DIR = P('knowledge');
export const INDEX_FILE = path.join(KB_DIR, 'INDEX.jsonl');
export const INBOX_DIR = path.join(KB_DIR, 'inbox');

export const TYPES = ['rule', 'pattern', 'case', 'pitfall', 'skill-ref'];

// ---------- 索引加载（mtime 缓存，热路径零重读）----------
let _cache = null;   // { mtimeMs, size, entries, byId }
export function loadIndex() {
  try {
    const st = fs.statSync(INDEX_FILE);
    if (_cache && _cache.mtimeMs === st.mtimeMs && _cache.size === st.size) return _cache.entries;
    const entries = [];
    for (const line of fs.readFileSync(INDEX_FILE, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      try { entries.push(JSON.parse(line)); } catch {}
    }
    const byId = new Map(entries.map(e => [e.id, e]));
    _cache = { mtimeMs: st.mtimeMs, size: st.size, entries, byId };
    return entries;
  } catch { return []; }
}

export function stableId(source, title) {
  return 'kb-' + crypto.createHash('sha1').update(source + '|' + title).digest('hex').slice(0, 8);
}

// ---------- 检索（零依赖：ASCII 词 + 中文二元组，标题/标签加权）----------
function tokenize(s) {
  const out = [];
  const str = String(s || '').toLowerCase();
  for (const m of str.matchAll(/[a-z0-9_][a-z0-9_.-]*/g)) out.push(m[0]);
  const zh = str.match(/[一-龥]/g) || [];
  for (let i = 0; i < zh.length - 1; i++) out.push(zh[i] + zh[i + 1]);
  if (zh.length === 1) out.push(zh[0]);
  return out;
}

export function search(query, { type = null, k = 5, scope = null } = {}) {
  const qTokens = new Set(tokenize(query));
  if (!qTokens.size) return [];
  const entries = loadIndex();
  const scored = [];
  for (const e of entries) {
    if (type && e.type !== type) continue;
    if (scope && e.scope !== scope && e.scope !== 'global') continue;
    let score = 0;
    const titleT = tokenize(e.title);
    const tagT = (e.tags || []).flatMap(tokenize);
    const bodyT = tokenize((e.lesson || '') + ' ' + (e.snippet || ''));
    for (const t of titleT) if (qTokens.has(t)) score += 3;
    for (const t of tagT) if (qTokens.has(t)) score += 4;
    for (const t of bodyT) if (qTokens.has(t)) score += 1;
    // 铁律与全局条目优先；proven 置信度加权
    if (score > 0) {
      if (e.type === 'rule') score += 2;
      if (e.scope === 'global') score += 1;
      if (e.confidence === 'proven') score += 1;
      scored.push({ e, score });
    }
  }
  scored.sort((a, b) => b.score - a.score);
  return scored.slice(0, k).map(x => x.e);
}

// ---------- 结构化写入（kb_write 工具与 distill 闭环共用）----------
// 去重口径：同 title（忽略大小写）→ 更新原条目（lesson/snippet/tags 合并），不新增。
export function addEntry(entry, { writeInbox = true } = {}) {
  fs.mkdirSync(KB_DIR, { recursive: true });
  fs.mkdirSync(INBOX_DIR, { recursive: true });
  const type = TYPES.includes(entry.type) ? entry.type : 'pattern';
  const title = String(entry.title || '').trim();
  if (!title) return { ok: false, err: '缺 title' };
  const lesson = String(entry.lesson || entry.snippet || '').trim();
  const tags = Array.isArray(entry.tags) ? entry.tags.map(String) : [];
  const entries = loadIndex();
  const existing = entries.find(e => String(e.title).toLowerCase() === title.toLowerCase());
  const now = new Date().toISOString().slice(0, 10);
  let rec;
  if (existing) {
    rec = {
      ...existing,
      lesson: lesson || existing.lesson,
      tags: [...new Set([...(existing.tags || []), ...tags])],
      confidence: entry.confidence || existing.confidence || 'observed',
      updated: now,
      hits: (existing.hits || 0),
    };
  } else {
    rec = {
      id: stableId(entry.source || 'manual', title),
      type, title, lesson,
      path: entry.path || '',
      tags, scope: entry.scope || 'global',
      confidence: entry.confidence || 'observed',
      updated: now, created: now,
      source: entry.source || 'manual',
      hits: 0,
    };
  }

  // 正文落 inbox 按月归档（不碰各 skill 的 KNOWLEDGE.md，避免与人工维护内容冲突）
  if (writeInbox && lesson) {
    const month = now.slice(0, 7);
    const f = path.join(INBOX_DIR, `${month}.md`);
    const line = `\n## [${rec.type}] ${rec.title}\n\n${rec.lesson}\n\n> 来源：${rec.source}｜标签：${rec.tags.join('、') || '无'}｜置信度：${rec.confidence}｜${now}\n`;
    fs.appendFileSync(f, line, 'utf8');
    rec.path = path.relative(KB_DIR, f).replace(/\\/g, '/') + '#' + rec.title;
  }

  // 重写索引（全量 rewrite 原子写；量级小，几百条）
  const next = existing ? entries.map(e => (e.id === existing.id ? { ...rec, id: existing.id } : e)) : entries.concat(rec);
  const tmp = INDEX_FILE + '.tmp';
  fs.writeFileSync(tmp, next.map(e => JSON.stringify(e)).join('\n') + '\n', 'utf8');
  fs.renameSync(tmp, INDEX_FILE);
  _cache = null;
  return { ok: true, entry: rec, updated: !!existing };
}

// 命中计数（派单注入时调用，供「哪些知识真有用」评估）
export function touch(ids) {
  if (!ids || !ids.length) return;
  try {
    const entries = loadIndex();
    let changed = false;
    for (const e of entries) if (ids.includes(e.id)) { e.hits = (e.hits || 0) + 1; changed = true; }
    if (changed) {
      const tmp = INDEX_FILE + '.tmp';
      fs.writeFileSync(tmp, entries.map(e => JSON.stringify(e)).join('\n') + '\n', 'utf8');
      fs.renameSync(tmp, INDEX_FILE);
      _cache = null;
    }
  } catch {}
}
