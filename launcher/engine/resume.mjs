// engine/resume.mjs — 从 trace 断点续跑（2026-12-03）
//
// 用途：某一步跑到一半因「模型额度耗尽 / 进程重启 / 超时」被判 failed 或重置重跑时，
// 不再从第 0 轮重烧 token，而是把 trace.jsonl 里已发生的对话重建成 messages，接着跑。
//
// trace 事件（worker 写入）：
//   {type:'prompt', system, user}                     ← 每步开头一次
//   {type:'think', iter, content, reasoning, ms}       ← 模型一轮的可见输出
//   {type:'tool-call', iter, name, args}
//   {type:'tool-result', iter, name, ok, result}
//   {type:'retry-marker', text}                        ← 上一次尝试的分界（只取最后一段）
//
// 重建规则：
//   1. 只取最后一个 retry-marker 之后的段；
//   2. 同 iter 的 think + tool-call/results 拼成 assistant(tool_calls) → 若干 tool 消息；
//   3. tool-call 无 id → 合成 call_{iter}_{idx}；
//   4. 末尾「有 call 无 result」的轮整体丢弃（工具可能副作用，不重放）；
//   5. 按 token 预算从后往前选轮次；工具结果分两档截断（近轮详细、早期只留摘要）。
import fs from 'node:fs';

const DEFAULT_BUDGET_TOKENS = 18000;
const CAP_NEAR = 1200;     // 最近 6 轮：单条工具结果上限
const CAP_FAR = 200;       // 更早轮次：只留摘要
const NEAR_ROUNDS = 6;

export function canResume(tracePath) {
  try {
    if (!fs.existsSync(tracePath)) return { ok: false, why: 'trace 不存在' };
    if (fs.statSync(tracePath).size < 200) return { ok: false, why: 'trace 太小' };
    const r = parse(tracePath);
    if (!r.rounds.length) return { ok: false, why: '没有可续的轮次' };
    return { ok: true, rounds: r.rounds.length, droppedTail: r.droppedTail, hasPrompt: !!r.system };
  } catch (e) {
    return { ok: false, why: '解析失败：' + (e.message || e) };
  }
}

function parse(tracePath) {
  const lines = fs.readFileSync(tracePath, 'utf8').split('\n').filter(Boolean);
  let start = 0;
  for (let i = lines.length - 1; i >= 0; i--) {
    try { if (JSON.parse(lines[i]).type === 'retry-marker') { start = i + 1; break; } } catch {}
  }
  const seg = lines.slice(start);
  let system = '', user = '';
  const byIter = new Map();
  for (const ln of seg) {
    let o; try { o = JSON.parse(ln); } catch { continue; }
    if (o.type === 'prompt') { system = String(o.system || ''); user = String(o.user || ''); continue; }
    const iter = Number.isFinite(o.iter) ? o.iter : null;
    if (iter == null) continue;
    if (!byIter.has(iter)) byIter.set(iter, { think: null, calls: [], results: [] });
    const cell = byIter.get(iter);
    if (o.type === 'think') cell.think = o;
    else if (o.type === 'tool-call') cell.calls.push(o);
    else if (o.type === 'tool-result') cell.results.push(o);
  }
  const iters = [...byIter.keys()].sort((a, b) => a - b);
  const rounds = [];
  let droppedTail = 0;
  for (let k = 0; k < iters.length; k++) {
    const it = iters[k];
    const c = byIter.get(it);
    if (!c.calls.length && !c.think) continue;
    // 2026-12-04 安全审计：不只末尾轮 —— 任何 calls/results 不配对的轮都要丢弃。
    // 注释承诺「工具可能副作用，不重放」，但旧逻辑只丢最后一轮，中间残缺轮会带着
    // {ok:false,dropped:true} 的假结果进模型上下文，诱导它重跑发群/发布这类有副作用的工具。
    if (c.calls.length && c.results.length < c.calls.length) {
      droppedTail += c.calls.length - c.results.length;
      continue;
    }
    rounds.push({ iter: it, think: c.think, calls: c.calls, results: c.results });
  }
  return { system, user, rounds, droppedTail };
}

function roundPayload(rd, fromEnd) {
  const cap = fromEnd <= NEAR_ROUNDS ? CAP_NEAR : CAP_FAR;
  const parts = [];
  const content = rd.think && rd.think.content ? String(rd.think.content) : '';
  if (content) parts.push(content);
  for (let i = 0; i < rd.calls.length; i++) {
    parts.push(String(rd.calls[i].name || '') + JSON.stringify(rd.calls[i].args || {}));
    let s = '';
    try { s = JSON.stringify(rd.results[i] && rd.results[i].result !== undefined ? rd.results[i].result : {}); } catch { s = '{}'; }
    parts.push(s.length > cap ? s.slice(0, cap) + '…[已截断]' : s);
  }
  return parts.join('\n');
}

export function restoreMessages(tracePath, { budgetTokens = DEFAULT_BUDGET_TOKENS } = {}) {
  const r = parse(tracePath);
  // 从最后一轮往前，按预算选轮
  const picked = [];
  let usedTok = 0;
  for (let i = r.rounds.length - 1; i >= 0; i--) {
    const fromEnd = r.rounds.length - i;
    const cost = roundPayload(r.rounds[i], fromEnd).length / 2.5;
    if (picked.length >= 3 && usedTok + cost > budgetTokens) break;
    picked.unshift({ rd: r.rounds[i], fromEnd });
    usedTok += cost;
  }
  const messages = [];
  if (r.system) messages.push({ role: 'system', content: r.system });
  if (r.user) messages.push({ role: 'user', content: r.user });

  for (const { rd, fromEnd } of picked) {
    const cap = fromEnd <= NEAR_ROUNDS ? CAP_NEAR : CAP_FAR;
    const content = rd.think && rd.think.content ? String(rd.think.content) : '';
    if (rd.calls.length) {
      const toolCalls = rd.calls.map((c, i) => ({
        id: `call_${rd.iter}_${i}`,
        type: 'function',
        function: { name: String(c.name || ''), arguments: JSON.stringify(c.args || {}) },
      }));
      messages.push({ role: 'assistant', content: content || '（本轮无文字输出）', tool_calls: toolCalls });
      // 2026-12-04 安全审计：并行工具的结果按完成顺序落盘，与 calls 顺序不一致，
      // 按下标配对会把 A 的输出配给 B（模型基于错误事实继续决策且无告警）。
      // 改为按 name 做 FIFO 队列配对，配不上的标记 orphan。
      const _q = {};
      for (const r of rd.results) {
        const nm = String((r && r.name) || '');
        (_q[nm] = _q[nm] || []).push(r);
      }
      for (let i = 0; i < rd.calls.length; i++) {
        const nm = String(rd.calls[i].name || '');
        const res = (_q[nm] && _q[nm].length) ? _q[nm].shift() : null;
        let payload = '';
        try {
          payload = JSON.stringify(res && res.result !== undefined
            ? res.result
            : { ok: false, orphan: true, note: '该次调用的结果未落盘（可能中断），副作用未知，勿盲目重试' });
        } catch { payload = JSON.stringify({ ok: false, unserializable: true }); }
        if (payload.length > cap) payload = payload.slice(0, cap) + `…[原 ${payload.length} 字符已截断；需要细节按路径重读]`;
        messages.push({ role: 'tool', tool_call_id: `call_${rd.iter}_${i}`, content: payload });
      }
    } else if (content) {
      messages.push({ role: 'assistant', content });
    }
  }
  const chars = JSON.stringify(messages).length;
  return {
    messages,
    resumedRounds: picked.length,
    droppedTail: r.droppedTail,
    truncated: picked.length < r.rounds.length,
    total: r.rounds.length,
    usedTokens: Math.round(chars / 2.5),
  };
}

/** 续跑说明（注入给模型，避免它以为从零开始） */
export function resumeNote(info) {
  return [
    '【断点续跑】本步此前已执行过，下面保留了已完成的历史动作与其结果。',
    `- 已续轮次：${info.resumedRounds}（原 ${info.total} 轮${info.truncated ? '，早期轮次已按预算裁剪' : ''}）`,
    info.droppedTail ? `- 丢弃未完成的工具调用：${info.droppedTail} 个（可能有副作用，不重放）` : '',
    '- 请基于这些结果继续推进，不要重复已完成的工作；早期工具输出已压缩为摘要，需要细节就按路径重新读文件。',
  ].filter(Boolean).join('\n');
}
