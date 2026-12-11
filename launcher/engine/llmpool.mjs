// llmpool.mjs — 多模型池（借鉴 ARTEX-ymh 的 llmpool 设计）
// 成员链 + 熔断器 + failover：
//   - 确定性失败（402 余额不足 / 401 key 失效）第一次就熔断
//   - 瞬态失败（429 / 5xx / 网络）连续 3 次才熔断
//   - 熔断冷却阶梯 1min → 5min → 30min，成功即复位
//   - 候选按 priority 降序；同 tier 过滤；windowTokens 装不下请求的跳过
// 用法：
//   import { createPool } from './llmpool.mjs'
//   const pool = createPool({ profiles, onEvent })
//   const r = await pool.chat(messages, { tools, maxTokens, tier })
import { createLLM } from './llm.mjs';

// 冷却阶梯按失败类型分档（2026-11-25 改：429 不再等 3 次才熔断，第一次就短冷却）
//   rate     429/限流       → 30s → 120s → 600s（连续限流逐档拉长）
//   auth     401/402/403    → 600s → 1800s → 3600s（key 失效/无权限，长时间不复用）
//   transient 5xx/网络      → 下次立即重试，第 2 次起 60s → 300s
const BACKOFF = {
  rate: [30_000, 120_000, 600_000],
  auth: [600_000, 1_800_000, 3_600_000],
  transient: [0, 60_000, 300_000],
};
const LEGACY_BACKOFF = [60_000, 300_000, 1_800_000];   // 兼容保留

function errText(e) {
  const msg = String((e && e.message) || e);
  const c = e && e.cause;
  if (!c) return msg;
  const extra = [c.code, c.errno, c.message].filter(Boolean).join(' / ');
  return extra ? `${msg} (${extra})` : msg;
}
function shouldFailover(e) {
  const m = errText(e);
  return /\b(402|401|403|429|500|502|503|504)\b/.test(m)
    || /insufficient.?balance|rate.?limit|too many|timeout|timed? ?out|ECONN|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|ECONNRESET|ECONNREFUSED|EPIPE|UND_ERR|fetch failed|network|网络请求失败|bad port|EHOSTUNREACH|ENETUNREACH|EPROTO|socket hang up/i.test(m);
}
function isHardFail(e) {
  const m = errText(e);
  return /\b(402|401|403)\b/.test(m) || /insufficient.?balance|invalid.?api.?key|authentication|forbidden/i.test(m);
}
// 失败分档：rate / auth / transient
function failKind(e) {
  const m = errText(e);
  if (/\b429\b|rate.?limit|too many|quota|throttl/i.test(m)) return 'rate';
  if (isHardFail(e)) return 'auth';
  return 'transient';
}

class Registry {
  constructor() { this.states = new Map(); }
  get(id) { return this.states.get(id) || { fails: 0, trips: 0, openUntil: 0, lastError: '', lastAt: 0 }; }
  isOpen(id) { return Date.now() < this.get(id).openUntil; }
  recordSuccess(id) {
    const s = this.get(id);
    // 2026-12-04 安全审计：trips 必须随成功复位 —— 否则冷却阶梯只升不降，
    // 一个 profile 累计 3 次熔断后每次抖动都直接吃最长档（600s/3600s），与「成功即复位」的注释矛盾。
    const recentFail = s.lastAt ? (Date.now() - s.lastAt < 10 * 60 * 1000) : false;
    this.states.set(id, {
      fails: 0,
      trips: recentFail ? s.trips : 0,   // 10 分钟内的连续抖动保留档位，恢复即清零
      openUntil: 0, kind: '', lastError: '', lastAt: Date.now(),
    });
  }
  recordFailure(id, e) {
    const s = this.get(id);
    const kind = failKind(e);
    const fails = s.fails + 1;
    // rate/auth 第一次就冷却；transient 允许第一次立即换下一个成员重试
    const trip = kind === 'auth' || kind === 'rate' || fails >= 2;
    const trips = trip ? s.trips + 1 : s.trips;
    let openUntil = 0;
    if (trip) {
      const table = BACKOFF[kind] || LEGACY_BACKOFF;
      const idx = Math.min(Math.max(trips - 1, 0), table.length - 1);
      openUntil = Date.now() + table[idx];
    }
    this.states.set(id, {
      fails, trips, openUntil, kind,
      lastError: errText(e).slice(0, 200), lastAt: Date.now(),
    });
  }
  snapshot() {
    const out = {};
    for (const [id, s] of this.states) out[id] = { ...s, open: this.isOpen(id) };
    return out;
  }
}

function estimateTokens(messages) {
  let chars = 0;
  for (const m of messages) {
    chars += String(m.content || '').length;
    if (m.tool_calls) chars += JSON.stringify(m.tool_calls).length;
  }
  return Math.ceil(chars / 3);
}

export function createPool({ profiles, onEvent } = {}) {
  let eventFn = onEvent || null;
  const registry = new Registry();
  const members = (profiles || [])
    .filter(p => p && p.apiKey && p.model)
    .map((p, i) => ({
      id: p.name || `profile-${i}`,
      name: p.name || `profile-${i}`,
      model: p.model,
      tier: p.tier || 'standard',
      priority: Number(p.priority) || 0,
      windowTokens: Number(p.windowTokens) || 0,
      ratePerMin: Number(p.ratePerMin) || 0,   // 2026-12-02：每分钟调用上限（0=不限，对齐 ARTEX 限速）
      noRotate: !!p.noRotate,                  // 2026-12-02：不参与轮询（仅显式指定时使用）
      client: createLLM({ apiKey: p.apiKey, baseUrl: p.baseUrl || undefined, model: p.model, protocol: p.protocol }),
    }))
    .sort((a, b) => b.priority - a.priority);

  if (!members.length) throw new Error('llmpool: profiles 为空');

  // 每分钟调用计数（滑动窗口近似：固定 60s 桶）
  const rateWin = new Map();   // id -> { bucket, n }
  function rateOk(id, limit) {
    if (!limit) return true;
    const bucket = Math.floor(Date.now() / 60000);
    const cur = rateWin.get(id);
    if (!cur || cur.bucket !== bucket) { rateWin.set(id, { bucket, n: 0 }); return true; }
    return cur.n < limit;
  }
  function rateBump(id) {
    const bucket = Math.floor(Date.now() / 60000);
    const cur = rateWin.get(id);
    if (!cur || cur.bucket !== bucket) rateWin.set(id, { bucket, n: 1 });
    else cur.n++;
  }
  // 候选：显式 profile > tier 过滤 > 自动轮询（排除 noRotate / 冷却 / 限速/窗口不足）
  function candidatesFor(opts, est) {
    const tier = opts.tier || null;
    const pinned = String(opts.profile || '').trim();
    if (pinned) {
      const hit = members.find(m => m.id === pinned);
      if (hit && !registry.isOpen(hit.id) && rateOk(hit.id, hit.ratePerMin)) {
        // 2026-12-03 修（关键）：pinned 只决定「首选」，不再独占候选。
        // 此前 `return [hit]` 导致角色绑定的模型一旦额度用完/被限流，该轮没有任何备选 →
        // 整步直接 failed，正在跑的任务就此中断（用户问的「模型用完后任务怎么办」）。
        // 现在：首选 pinned → 同 tier 备选 → 其它成员，逐级 failover，上下文（messages）原样带过去。
        const usable = members.filter(m => {
          if (m.id === hit.id) return false;
          if (m.noRotate) return false;
          if (m.windowTokens && est > m.windowTokens * 0.8) return false;
          if (!rateOk(m.id, m.ratePerMin)) return false;
          return !registry.isOpen(m.id);
        });
        const sameTier = usable.filter(m => !tier || m.tier === tier);
        const others = usable.filter(m => !sameTier.includes(m));
        const chain = [hit, ...sameTier, ...others];
        if (chain.length > 1) {
          eventFn && eventFn({ type: 'llm-failover-chain', profile: hit.id, chain: chain.map(x => x.id) });
        }
        return chain;
      }
      eventFn && eventFn({ type: 'llm-pinned-miss', profile: pinned, reason: !hit ? '不存在' : '冷却/限速中' });
    }
    return members.filter(m => {
      if (m.noRotate) return false;
      if (tier && m.tier !== tier) return false;
      if (m.windowTokens && est > m.windowTokens * 0.8) return false;
      if (!rateOk(m.id, m.ratePerMin)) return false;
      return !registry.isOpen(m.id);
    });
  }

  async function chat(messages, opts = {}) {
    const est = estimateTokens(messages);
    const candidates = candidatesFor(opts, est);
    if (!candidates.length) {
      // 全员冷却时，等「最早恢复」的那一个（默认最多等 45s），避免整步直接 failed
      const now = Date.now();
      const opening = members.filter(m => registry.isOpen(m.id));
      const soonest = opening.length ? Math.min(...opening.map(m => registry.get(m.id).openUntil)) : 0;
      const waitMs = soonest ? Math.max(0, soonest - now) : 0;
      const maxWait = typeof opts.waitIfAllCoolingMs === 'number' ? opts.waitIfAllCoolingMs : 45_000;
      if (opts.waitIfAllCooling !== false && waitMs > 0 && waitMs <= maxWait) {
        eventFn && eventFn({ type: 'llm-wait-cooldown', ms: waitMs });
        await new Promise(r => setTimeout(r, waitMs + 500));
        return chat(messages, { ...opts, waitIfAllCooling: false });   // 只等一次，避免死循环
      }
      const why = members.map(m => {
        const st = registry.get(m.id);
        return registry.isOpen(m.id)
          ? `${m.id}:冷却中(${st.kind || '?'},剩余${Math.ceil((st.openUntil - now) / 1000)}s)`
          : (m.windowTokens && est > m.windowTokens * 0.8 ? `${m.id}:窗口不足` : `${m.id}:tier不符`);
      }).join(', ');
      throw new Error(`llmpool: 无可用模型（${why}）`);
    }
    let lastErr = null;
    for (const m of candidates) {
      try {
        rateBump(m.id);
        const r = await m.client.chat(messages, opts);
        registry.recordSuccess(m.id);
        eventFn && eventFn({ type: 'llm-success', profile: m.id, model: m.model, ms: r.durationMs });
        return { ...r, profile: m.id };
      } catch (e) {
        if (e && e.steerAbort) throw e;   // 插队中断：不记熔断、不 failover，直接上抛给 worker 注入重发
        lastErr = e;
        registry.recordFailure(m.id, e);
        eventFn && eventFn({ type: 'llm-failover', profile: m.id, model: m.model, error: errText(e).slice(0, 160) });
        if (!shouldFailover(e)) throw e;   // 不可 failover 的错误（如参数错误）直接抛
      }
    }
    throw lastErr || new Error('llmpool: 全部候选失败');
  }

  // 流式版本（2026-12-02，侧聊用）：只在「还没吐出任何增量」前允许 failover；
  // 一旦开始输出就锁定当前成员，避免换模型导致文本重复/错乱。
  async function chatStream(messages, opts = {}) {
    const est = estimateTokens(messages);
    const candidates = candidatesFor(opts, est);
    if (!candidates.length) throw new Error('llmpool: 无可用模型（流式）');
    let lastErr = null;
    for (const m of candidates) {
      let started = false;
      try {
        rateBump(m.id);
        const onDelta = opts.onDelta ? ((acc) => { started = true; opts.onDelta(acc); }) : null;
        const fn = m.client.chatStream || null;
        const r = fn
          ? await fn.call(m.client, messages, { ...opts, onDelta })
          : await m.client.chat(messages, opts).then(rr => { if (opts.onDelta && rr.content) opts.onDelta(rr.content); return rr; });
        registry.recordSuccess(m.id);
        eventFn && eventFn({ type: 'llm-success', profile: m.id, model: m.model, ms: r.durationMs });
        return { ...r, profile: m.id };
      } catch (e) {
        lastErr = e;
        if (started) throw e;   // 已输出部分内容，不再 failover
        registry.recordFailure(m.id, e);
        eventFn && eventFn({ type: 'llm-failover', profile: m.id, model: m.model, error: errText(e).slice(0, 160) });
        if (!shouldFailover(e)) throw e;
      }
    }
    throw lastErr || new Error('llmpool: 全部候选失败');
  }

  function setOnEvent(fn) { eventFn = fn; }

  function status() {
    const now = Date.now();
    return members.map(m => {
      const st = registry.get(m.id);
      return {
        id: m.id, model: m.model, tier: m.tier, priority: m.priority,
        cooling: registry.isOpen(m.id),
        cooldownLeftSec: st.openUntil ? Math.max(0, Math.ceil((st.openUntil - now) / 1000)) : 0,
        kind: st.kind || '', fails: st.fails, trips: st.trips, lastError: st.lastError,
      };
    });
  }

  return { chat, chatStream, members, registry, setOnEvent, status };
}
