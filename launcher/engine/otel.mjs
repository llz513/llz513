/**
 * otel.mjs —— 把步骤 trace 转成 OpenTelemetry span（2026-12-08）
 *
 * 目的：自研 trace.jsonl 已经有完整执行留痕，但格式私有 —— 接不进 Langfuse / Phoenix /
 * Jaeger 这类标准平台，也没法做跨系统关联。这里做一层「私有 trace → OTLP JSON」的转换，
 * 不引入任何依赖（OTLP/JSON 就是普通 JSON over HTTP）。
 *
 * 模型：
 *   task（根 span）
 *     └─ step（每个步骤一个 span）
 *          └─ iter（每一轮 ReAct）
 *               ├─ llm（思考/回复）
 *               └─ tool（工具调用，含耗时与状态）
 *
 * 用法：
 *   const otlp = buildOtlp({ taskId, steps: [{ key, name, tracePath }] });
 *   await pushOtlp(otlp, 'http://localhost:4318/v1/traces');
 */

import fs from 'node:fs';
import crypto from 'node:crypto';

const hex = (n) => crypto.randomBytes(n).toString('hex');

/** 稳定 ID：同一 task+step+iter+seq 每次生成一致，便于重复导出不产生重复 trace */
function stableId(seed, bytes) {
  return crypto.createHash('sha256').update(seed).digest('hex').slice(0, bytes * 2);
}

function readJsonl(p) {
  const out = [];
  let raw = '';
  try { raw = fs.readFileSync(p, 'utf8'); } catch { return out; }
  for (const line of raw.split('\n')) {
    const s = line.trim();
    if (!s) continue;
    try { out.push(JSON.parse(s)); } catch { /* 半行写入忽略 */ }
  }
  return out;
}

const toNanos = (iso) => {
  const ms = Date.parse(iso || '');
  return Number.isFinite(ms) ? String(ms * 1e6) : '0';
};

/**
 * 从一个步骤的 trace.jsonl 造 span 树
 * @param {object} opt { taskId, stepKey, stepName, tracePath }
 * @returns {Array} OTLP span 数组
 */
export function buildStepSpans({ taskId, stepKey, stepName, tracePath }) {
  const evs = readJsonl(tracePath);
  if (!evs.length) return [];

  const traceId = stableId('trace:' + taskId, 16);
  const stepSpanId = stableId('span:' + taskId + ':' + stepKey, 8);
  const spans = [];

  const stepStart = evs[0].ts || new Date().toISOString();
  const stepEnd = evs[evs.length - 1].ts || stepStart;

  spans.push({
    traceId, spanId: stepSpanId, parentSpanId: '',
    name: `step ${stepKey}`, kind: 1,   // SPAN_KIND_INTERNAL
    startTimeUnixNano: toNanos(stepStart),
    endTimeUnixNano: toNanos(stepEnd),
    attributes: [
      { key: 'dsh.task_id', value: { stringValue: String(taskId) } },
      { key: 'dsh.step_key', value: { stringValue: String(stepKey) } },
      { key: 'dsh.step_name', value: { stringValue: String(stepName || stepKey) } },
      { key: 'dsh.event_count', value: { intValue: String(evs.length) } },
    ],
    status: { code: 0 },
  });

  // 按 iter 聚合工具调用
  const openTools = new Map();
  let llmStart = '';
  let llmCount = 0;
  let lastIter = -1;
  let seq = 0;

  for (const e of evs) {
    const iter = Number.isFinite(e.iter) ? e.iter : -1;
    if (iter !== lastIter) { lastIter = iter; }

    if (e.type === 'think') {
      if (!llmStart) llmStart = e.ts;
      llmCount++;
      continue;
    }

    if (e.type === 'tool-call') {
      // 上一段 LLM 思考收尾
      if (llmStart) {
        spans.push(mkSpan({
          traceId, parentSpanId: stepSpanId, seed: `llm:${taskId}:${stepKey}:${seq++}`,
          name: `llm ${llmCount} think`, start: llmStart, end: e.ts,
          attrs: { 'dsh.iter': iter, 'gen_ai.operation.name': 'chat', 'dsh.think_count': llmCount },
        }));
        llmStart = ''; llmCount = 0;
      }
      openTools.set(String(e.name) + '#' + iter + '#' + (e.args ? JSON.stringify(e.args).slice(0, 60) : ''), {
        start: e.ts, iter, name: e.name, args: e.args,
      });
      continue;
    }

    if (e.type === 'tool-result') {
      // 找到最早未闭合的同名工具
      let key = null;
      for (const k of openTools.keys()) if (k.startsWith(String(e.name) + '#')) { key = k; break; }
      const op = key ? openTools.get(key) : null;
      if (key) openTools.delete(key);
      const start = op ? op.start : e.ts;
      spans.push(mkSpan({
        traceId, parentSpanId: stepSpanId, seed: `tool:${taskId}:${stepKey}:${seq++}`,
        name: `tool ${e.name}`, start, end: e.ts,
        attrs: {
          'dsh.iter': op ? op.iter : iter,
          'gen_ai.operation.name': 'tool',
          'gen_ai.tool.name': String(e.name),
          'dsh.tool.ok': e.ok !== false ? 'true' : 'false',
        },
      }));
      continue;
    }

    if (e.type === 'audit') {
      spans.push(mkSpan({
        traceId, parentSpanId: stepSpanId, seed: `audit:${taskId}:${stepKey}:${seq++}`,
        name: `audit ${e.type}`, start: e.ts, end: e.ts,
        attrs: { 'dsh.audit.type': String(e.type || ''), 'dsh.audit.rule': String(e.rule || '') },
        events: [{ name: String(e.reason || e.type || 'audit'), timeUnixNano: toNanos(e.ts) }],
      }));
    }
  }

  // 收尾未闭合
  if (llmStart) {
    spans.push(mkSpan({
      traceId, parentSpanId: stepSpanId, seed: `llm:${taskId}:${stepKey}:${seq++}`,
      name: `llm ${llmCount} think`, start: llmStart, end: stepEnd,
      attrs: { 'gen_ai.operation.name': 'chat', 'dsh.think_count': llmCount },
    }));
  }
  for (const [k, op] of openTools) {
    spans.push(mkSpan({
      traceId, parentSpanId: stepSpanId, seed: `tool-open:${taskId}:${stepKey}:${seq++}`,
      name: `tool ${op.name} (未返回)`, start: op.start, end: stepEnd,
      attrs: { 'dsh.iter': op.iter, 'gen_ai.tool.name': String(op.name), 'dsh.tool.ok': 'unknown' },
      isError: true,
    }));
  }

  return spans;
}

function mkSpan({ traceId, parentSpanId, seed, name, start, end, attrs, events, isError }) {
  return {
    traceId,
    spanId: stableId(seed, 8),
    parentSpanId,
    name,
    kind: 1,
    startTimeUnixNano: toNanos(start),
    endTimeUnixNano: toNanos(end || start),
    attributes: Object.entries(attrs || {}).map(([k, v]) => ({
      key: k,
      value: typeof v === 'number' ? { intValue: String(v) } : { stringValue: String(v) },
    })),
    ...(events ? { events } : {}),
    status: { code: isError ? 2 : 0 },
  };
}

/** 组装成 OTLP/JSON（POST /v1/traces 的 body） */
export function buildOtlp({ serviceName = 'dsh-vuln-launcher', spans }) {
  return {
    resourceSpans: [{
      resource: {
        attributes: [
          { key: 'service.name', value: { stringValue: serviceName } },
          { key: 'telemetry.sdk.name', value: { stringValue: 'dsh-otel-exporter' } },
          { key: 'telemetry.sdk.language', value: { stringValue: 'javascript' } },
        ],
      },
      scopeSpans: [{
        scope: { name: 'dsh.step', version: '1.0.0' },
        spans,
      }],
    }],
  };
}

/** 推到 OTLP/HTTP 端点（Langfuse / Phoenix / otel-collector 的 4318 端口） */
export async function pushOtlp(payload, endpoint) {
  if (!endpoint) return { ok: false, err: '未配置 OTEL_EXPORTER_OTLP_ENDPOINT' };
  const url = endpoint.replace(/\/$/, '') + '/v1/traces';
  try {
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(15000),
    });
    return { ok: r.ok, status: r.status, url, body: (await r.text()).slice(0, 300) };
  } catch (e) {
    return { ok: false, err: String(e.message || e), url };
  }
}
