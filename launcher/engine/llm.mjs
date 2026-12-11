// DeepSeek API 客户端（OpenAI 兼容，支持 tool calling）
// 独立于 DSH 会话，agent 运行时的 LLM 调用层
// protocol: 'openai'（默认）| 'anthropic'（如 https://api.kimi.com/coding 的 /v1/messages）
const DEFAULT_BASE = 'https://api.deepseek.com/v1';

// 2026-12-09（token 治理 · cache 记账）：统一归一 usage。
// 问题：三条协议的 usage 字段名各不相同，且 Anthropic 路径此前**显式丢掉 cache 字段**，
// 导致 usage.json 里永远只有 prompt/completion/total 三项 —— cache 命中率完全不可见，
// 无法回答「当前到底享受了多少缓存折扣」。归一后下游只认统一字段：
//   cache_read_tokens   命中缓存的 prompt token（DeepSeek prompt_cache_hit_tokens /
//                       OpenAI prompt_tokens_details.cached_tokens / Anthropic cache_read_input_tokens）
//   cache_write_tokens  新写入缓存的 token（Anthropic cache_creation_input_tokens）
//   cache_miss_tokens   未命中缓存的 prompt token（DeepSeek prompt_cache_miss_tokens）
//   reasoning_tokens    推理模型的思考 token（completion_tokens_details.reasoning_tokens）
// 原有三字段原样保留（向后兼容），未返回的字段为 0。
export function normUsage(raw) {
  const u = raw || {};
  const prompt = Number(u.prompt_tokens ?? u.input_tokens) || 0;
  const completion = Number(u.completion_tokens ?? u.output_tokens) || 0;
  const cacheRead = Number(
    u.prompt_cache_hit_tokens                       // DeepSeek 自动 prefix cache
    ?? u.cache_read_input_tokens                    // Anthropic
    ?? ((u.prompt_tokens_details && u.prompt_tokens_details.cached_tokens))   // OpenAI 显式 cache
    ?? 0
  ) || 0;
  const cacheWrite = Number(u.cache_creation_input_tokens) || 0;            // Anthropic
  const cacheMiss = Number(u.prompt_cache_miss_tokens) || 0;                // DeepSeek
  const reasoning = Number(
    (u.completion_tokens_details && u.completion_tokens_details.reasoning_tokens)
    ?? 0
  ) || 0;
  return {
    prompt_tokens: prompt,
    completion_tokens: completion,
    total_tokens: Number(u.total_tokens) || (prompt + completion),
    cache_read_tokens: cacheRead,
    cache_write_tokens: cacheWrite,
    cache_miss_tokens: cacheMiss,
    reasoning_tokens: reasoning,
  };
}

export function createLLM({ apiKey, baseUrl = DEFAULT_BASE, model = 'deepseek-chat', protocol = 'openai' } = {}) {
  if (!apiKey) throw new Error('缺少 apiKey（DEEPSEEK_API_KEY）');

  const isReasoner = /reasoner/i.test(model);
  const base = String(baseUrl || DEFAULT_BASE).replace(/\/+$/, '');

  async function chatOnce(messages, { tools = null, temperature = 0.3, maxTokens = 8192, timeoutMs = 240000, signal = null } = {}) {
    if (protocol === 'anthropic') {
      return anthropicChat(messages, { tools, temperature, maxTokens, timeoutMs });
    }
    const t0 = Date.now();
    // 2026-12-02 兜底：剔除非法 assistant 消息（content 空且无 tool_calls）——
    // 纯 reasoning 轮次若把空壳 assistant 写进历史，DeepSeek 会整轮 400：
    // "Invalid assistant message: content, tool_calls or reasoning_..."
    const safeMessages = (Array.isArray(messages) ? messages : []).filter((m) => {
      if (!m || typeof m !== 'object') return false;
      if (m.role !== 'assistant') return true;
      const hasContent = typeof m.content === 'string' ? m.content.trim() !== '' : m.content != null;
      const hasTools = Array.isArray(m.tool_calls) && m.tool_calls.length > 0;
      return hasContent || hasTools;
    });
    const body = { model, messages: safeMessages, max_tokens: maxTokens, stream: false };
    // reasoner（R1 思考版）不接受 temperature/top_p 等采样参数，传了会报错
    if (!isReasoner) body.temperature = temperature;
    if (tools && tools.length) { body.tools = tools; body.tool_choice = 'auto'; }
    // LLM 调用硬墙钟（借鉴 artex calltimeout）：单次调用挂死超过 timeoutMs 主动中止，
    // 交给上层（llmpool failover / worker 重试）处理，不无限等待
    const ctrl = new AbortController();
    const timer = (Number(timeoutMs) > 0) ? setTimeout(() => ctrl.abort(), timeoutMs) : null;   // 0/负 = 不设超时
    // 2026-12-02：外部 signal（插队引导中断）——与内部超时分离标记，调用方据 steerAbort 立即重发
    if (signal) {
      try {
        if (signal.aborted) ctrl.abort();
        else signal.addEventListener('abort', () => { ctrl.abort(new Error('steer')); }, { once: true });
      } catch {}
    }
    let resp;
    try {
      resp = await fetch(`${base}/chat/completions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}` },
        body: JSON.stringify(body),
        signal: ctrl.signal,
      });
    } catch (e) {
      if (timer) clearTimeout(timer);
      // 2026-12-04 安全审计：ctrl.abort(new Error('steer')) 抛出的是普通 Error（name='Error'），
      // 不是 AbortError —— 必须先用 signal.aborted 判定插队，否则飞行中插队 100% 被当成网络故障
      // （退避重试 43s + 误记熔断 + failover 到别的模型，steerAbort 变死代码）
      if (signal && signal.aborted) { const se = new Error('LLM 调用被插队引导中止'); se.steerAbort = true; throw se; }
      if (e.name === 'AbortError') {
        throw new Error(`LLM 调用超时（硬墙钟 ${Math.round(timeoutMs/1000)}s，模型 ${model}）`);
      }
      const c = (e && e.cause) || {};
      const detail = [c.code, c.errno, c.message].filter(Boolean).join(' / ');
      throw new Error(`LLM 网络请求失败${detail ? '：' + detail : ''}（模型 ${model}）`);
    }
    if (timer) clearTimeout(timer);
    if (!resp.ok) {
      const t = await resp.text().catch(() => '');
      throw new Error(`LLM ${resp.status}: ${t.slice(0, 300)}`);
    }
    const data = await resp.json();
    const msg = data.choices?.[0]?.message || {};
    return {
      content: msg.content || '',
      toolCalls: (msg.tool_calls || []).map(tc => ({
        id: tc.id,
        name: tc.function?.name,
        arguments: tc.function?.arguments || '{}',
      })),
      reasoning: msg.reasoning_content || '',   // 思考过程。**必须回传**给 thinking 模型（见 worker.mjs mkAssistant）
      usage: normUsage(data.usage),             // 2026-12-09：归一后带 cache 字段
      finishReason: data.choices?.[0]?.finish_reason,
      durationMs: Date.now() - t0,
      model,
    };
  }

  // ---- Anthropic Messages API（/v1/messages），OpenAI tool calling 双向映射 ----
  async function anthropicChat(messages, { tools = null, temperature = 0.3, maxTokens = 8192, timeoutMs = 240000, signal = null } = {}) {
    const t0 = Date.now();
    // 1) system 提取；2) tool 结果与 assistant tool_calls 做块级映射
    let system = '';
    const conv = [];
    for (const m of messages || []) {
      if (m.role === 'system') { system += (system ? '\n' : '') + (m.content || ''); continue; }
      if (m.role === 'tool') {
        // OpenAI 工具结果 → Anthropic tool_result 块（包在 user 消息里）
        conv.push({ role: 'user', content: [{ type: 'tool_result', tool_use_id: m.tool_call_id, content: String(m.content ?? '') }] });
        continue;
      }
      if (m.role === 'assistant' && Array.isArray(m.tool_calls) && m.tool_calls.length) {
        const blocks = [];
        if (m.content) blocks.push({ type: 'text', text: m.content });
        for (const tc of m.tool_calls) {
          let input = {};
          try { input = JSON.parse(tc.function?.arguments || '{}'); } catch {}
          blocks.push({ type: 'tool_use', id: tc.id, name: tc.function?.name, input });
        }
        conv.push({ role: 'assistant', content: blocks });
        continue;
      }
      conv.push({ role: m.role === 'assistant' ? 'assistant' : 'user', content: String(m.content ?? '') });
    }
    const body = { model, max_tokens: maxTokens, temperature, messages: conv };
    if (system) body.system = system;
    if (tools && tools.length) {
      body.tools = tools.map(t => ({
        name: t.function?.name,
        description: t.function?.description || '',
        input_schema: t.function?.parameters || { type: 'object', properties: {} },
      }));
      body.tool_choice = { type: 'auto' };
    }
    const ctrl = new AbortController();
    const timer = (Number(timeoutMs) > 0) ? setTimeout(() => ctrl.abort(), timeoutMs) : null;   // 0/负 = 不设超时
    // 2026-12-04 安全审计：anthropic 路径此前完全没接 signal，"插队引导"对它无效
    if (signal) {
      try {
        if (signal.aborted) ctrl.abort();
        else signal.addEventListener('abort', () => { ctrl.abort(new Error('steer')); }, { once: true });
      } catch {}
    }
    let resp;
    try {
      resp = await fetch(`${base}/v1/messages`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': apiKey,
          'anthropic-version': '2023-06-01',
        },
        body: JSON.stringify(body),
        signal: ctrl.signal,
      });
    } catch (e) {
      if (timer) clearTimeout(timer);
      // 与 chatOnce 一致：先判插队，再判超时
      if (signal && signal.aborted) { const se = new Error('LLM 调用被插队引导中止'); se.steerAbort = true; throw se; }
      if (e.name === 'AbortError') throw new Error(`LLM 调用超时（硬墙钟 ${Math.round(timeoutMs/1000)}s，模型 ${model}）`);
      const c = (e && e.cause) || {};
      const detail = [c.code, c.errno, c.message].filter(Boolean).join(' / ');
      throw new Error(`LLM 网络请求失败${detail ? '：' + detail : ''}（模型 ${model}）`);
    }
    if (timer) clearTimeout(timer);
    if (!resp.ok) {
      const t = await resp.text().catch(() => '');
      throw new Error(`LLM ${resp.status}: ${t.slice(0, 300)}`);
    }
    const data = await resp.json();
    const texts = [], toolCalls = [], thinks = [];
    for (const b of data.content || []) {
      if (b.type === 'text') texts.push(b.text || '');
      else if (b.type === 'tool_use') toolCalls.push({ id: b.id, name: b.name, arguments: JSON.stringify(b.input ?? {}) });
      else if (b.type === 'thinking') thinks.push(b.thinking || '');
    }
    const stopMap = { end_turn: 'stop', tool_use: 'tool_calls', max_tokens: 'length', stop_sequence: 'stop' };
    return {
      content: texts.join(''),
      toolCalls,
      reasoning: thinks.join(''),
      usage: normUsage(data.usage),   // 2026-12-09：原本 cache_* 字段被丢弃，改走统一归一
      finishReason: stopMap[data.stop_reason] || data.stop_reason,
      durationMs: Date.now() - t0,
      model,
    };
  }

  // 2026-12-01：瞬态故障重试（429 限流 / 5xx / 网络抖动 / 超时）。
  // 此前单次 429 就直接把整步判 failed；现在同一模型内先退避重试，仍失败才交给 llmpool failover。
  // 确定性错误（401/402/403 鉴权、400 参数）不重试，直接抛。
  const RETRYABLE = /\b(429|500|502|503|504|529)\b|rate.?limit|too many|timeout|timed? ?out|ECONN|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|ECONNRESET|ECONNREFUSED|EPIPE|UND_ERR|fetch failed|socket hang up|网络请求失败/i;
  const RETRY_DELAYS = [3000, 10000, 30000];   // 3s → 10s → 30s
  async function chat(messages, opts = {}) {
    let lastErr = null;
    for (let attempt = 0; attempt <= RETRY_DELAYS.length; attempt++) {
      try {
        return await chatOnce(messages, opts);
      } catch (e) {
        if (e && e.steerAbort) throw e;   // 插队中断：不重试，直接交给上层注入消息重发
        lastErr = e;
        const msg = String((e && e.message) || e);
        if (!RETRYABLE.test(msg) || attempt >= RETRY_DELAYS.length) throw e;
        await new Promise(r => setTimeout(r, RETRY_DELAYS[attempt]));
      }
    }
    throw lastErr;
  }

  // ---- 流式输出（2026-12-02，对齐 ARTEX /btw：侧聊边生成边显示）----
  // onDelta(accumulatedText) 每次增量回调累计全文；返回与非流式相同的结构。
  // 仅 openai 协议真正流式；anthropic 回退为非流式一次性回调。
  async function chatStreamOnce(messages, { temperature = 0.3, maxTokens = 8192, timeoutMs = 120000, onDelta = null, signal = null } = {}) {
    if (protocol === 'anthropic' || !onDelta) {
      const r = await chatOnce(messages, { temperature, maxTokens, timeoutMs });
      if (onDelta && r.content) onDelta(r.content);
      return r;
    }
    const t0 = Date.now();
    const safeMessages2 = (Array.isArray(messages) ? messages : []).filter((m) => {
    if (!m || typeof m !== 'object') return false;
    if (m.role !== 'assistant') return true;
    const hasContent = typeof m.content === 'string' ? m.content.trim() !== '' : m.content != null;
    const hasTools = Array.isArray(m.tool_calls) && m.tool_calls.length > 0;
    return hasContent || hasTools;
  });
  const body = { model, messages: safeMessages2, max_tokens: maxTokens, stream: true };
    if (!isReasoner) body.temperature = temperature;
    const ctrl = new AbortController();
    const timer = (Number(timeoutMs) > 0) ? setTimeout(() => ctrl.abort(), timeoutMs) : null;   // 0/负 = 不设超时
    if (signal) { try { signal.addEventListener('abort', () => ctrl.abort(), { once: true }); } catch {} }
    let resp;
    try {
      resp = await fetch(`${base}/chat/completions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}` },
        body: JSON.stringify(body),
        signal: ctrl.signal,
      });
    } catch (e) {
      if (timer) clearTimeout(timer);
      if (e.name === 'AbortError') throw new Error(`LLM 调用超时/中止（${Math.round(timeoutMs / 1000)}s，模型 ${model}）`);
      const c = (e && e.cause) || {};
      const detail = [c.code, c.errno, c.message].filter(Boolean).join(' / ');
      throw new Error(`LLM 网络请求失败${detail ? '：' + detail : ''}（模型 ${model}）`);
    }
    if (!resp.ok) {
      if (timer) clearTimeout(timer);
      const t = await resp.text().catch(() => '');
      throw new Error(`LLM ${resp.status}: ${t.slice(0, 300)}`);
    }
    let acc = '', reasoning = '', finishReason = '';
    try {
      const reader = resp.body.getReader();
      const dec = new TextDecoder('utf-8');
      let buf = '';
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let cut;
        while ((cut = buf.indexOf('\n\n')) >= 0) {
          const block = buf.slice(0, cut); buf = buf.slice(cut + 2);
          for (const line of block.split('\n')) {
            if (!line.startsWith('data:')) continue;
            const payload = line.slice(5).trim();
            if (payload === '[DONE]') continue;
            let j; try { j = JSON.parse(payload); } catch { continue; }
            const d = j.choices?.[0] || {};
            if (d.delta?.content) { acc += d.delta.content; try { onDelta(acc); } catch {} }
            if (d.delta?.reasoning_content) reasoning += d.delta.reasoning_content;
            if (d.finish_reason) finishReason = d.finish_reason;
          }
        }
      }
    } catch (e) {
      if (timer) clearTimeout(timer);
      if (acc) return { content: acc, toolCalls: [], reasoning, usage: {}, finishReason: finishReason || 'aborted-partial', durationMs: Date.now() - t0, model };
      if (e.name === 'AbortError') throw new Error(`LLM 调用超时/中止（${Math.round(timeoutMs / 1000)}s，模型 ${model}）`);
      throw e;
    }
    if (timer) clearTimeout(timer);
    return { content: acc, toolCalls: [], reasoning, usage: {}, finishReason, durationMs: Date.now() - t0, model };
  }

  return { chat, chatOnce, chatStream: chatStreamOnce, model };
}
