#!/usr/bin/env node
/**
 * mcp-server.mjs —— 把「AI 驱动漏洞应急响应系统」的能力暴露成 MCP 工具（2026-12-08）
 *
 * 之前系统只是 MCP 的**消费者**（调 netmcp / wireshark / vulnquery / playwright）；
 * 这个文件让它变成**提供者** —— 别的 agent（Claude、Cursor、DSH 自身）可以调它：
 *   查研判结论、起应急任务、看任务进度、检索知识库、读 POC 链接。
 *
 * 协议：MCP stdio（JSON-RPC 2.0，换行分隔）。无第三方依赖。
 *
 * 注册（在 dsh 的 MCP 配置里加一项即可）：
 *   {
 *     "name": "vuln-launcher",
 *     "command": "node",
 *     "args": ["E:\\AI-应急响应\\launcher\\scripts\\mcp-server.mjs"],
 *     "env": { "LAUNCHER_URL": "http://127.0.0.1:18081" }
 *   }
 *
 * 手测：
 *   echo {"jsonrpc":"2.0","id":1,"method":"initialize","params":{}} | node scripts/mcp-server.mjs
 */
import fs from 'node:fs';
import path from 'node:path';

const LAUNCHER = process.env.LAUNCHER_URL || 'http://127.0.0.1:18081';
const JOBS = process.env.LAUNCHER_JOBS || 'E:\\AI-应急响应\\任务';
const KB = 'E:\\AI-应急响应\\知识库';
const PROTOCOL = '2024-11-05';

/* ---------------- 工具实现 ---------------- */

async function httpJson(url, opt) {
  const r = await fetch(url, { ...opt, signal: AbortSignal.timeout(30000) });
  const text = await r.text();
  try { return JSON.parse(text); } catch { return { ok: false, raw: text.slice(0, 500) }; }
}

function listDirs(dir) {
  try { return fs.readdirSync(dir, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name); } catch { return []; }
}
function readJson(p) { try { return JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, '')); } catch { return null; } }

/** 在任务树里按 CVE 找最新一条 */
function findTaskByCve(cve) {
  const id = String(cve || '').toUpperCase();
  let best = null;
  for (const mod of listDirs(JOBS)) {
    for (const t of listDirs(path.join(JOBS, mod))) {
      if (!t.toUpperCase().includes(id)) continue;
      const st = readJson(path.join(JOBS, mod, t, 'status.json'));
      if (!st) continue;
      const at = Date.parse(st.createdAt || '') || 0;
      if (!best || at > best.at) best = { taskId: mod + '/' + t, at, st, dir: path.join(JOBS, mod, t) };
    }
  }
  return best;
}

const TOOLS = [
  {
    name: 'judge_vuln',
    description: '查询某个漏洞编号已有的研判结论（优先级/可增补性/POC/覆盖情况）。不重新研判，只读结论。',
    inputSchema: {
      type: 'object',
      properties: { cve: { type: 'string', description: 'CVE / AVE / CNVD / CNNVD 编号' } },
      required: ['cve'],
    },
    handler: async ({ cve }) => {
      const t = findTaskByCve(cve);
      if (!t) return { found: false, hint: '该编号还没有任务记录，可用 start_emergency 起一个' };
      const artRoot = path.join(t.dir, 'artifacts');
      let verdict = null;
      for (const ad of listDirs(artRoot)) {
        if (!/judge/i.test(ad)) continue;
        verdict = readJson(path.join(artRoot, ad, 'verdict.json')) || verdict;
        if (!verdict) continue;
        const rp = path.join(artRoot, ad, '研判报告.md');
        break;
      }
      const v = verdict ? (verdict.verdict || verdict) : {};
      return {
        found: true,
        taskId: t.taskId,
        taskStatus: t.st.status,
        priority: v.priority || '',
        vp_addable: v.vp_addable,
        scan_addable: v.scan_addable,
        out_of_scope: v.out_of_scope === true,
        has_poc: v.has_poc === true,
        poc_links: v.poc_links || [],
        vp_reason: String(v.vp_reason || '').slice(0, 400),
        scan_reason: String(v.scan_reason || '').slice(0, 400),
      };
    },
  },
  {
    name: 'start_emergency',
    description: '为漏洞编号创建应急响应开发任务（链路 A 先研判 / 链路 B 直接开发）。会真实建单并开始执行。',
    inputSchema: {
      type: 'object',
      properties: {
        cve: { type: 'string' },
        chain: { type: 'string', enum: ['A', 'B'], description: 'A=先研判，B=直接开发（已有研判结论时用 B）' },
      },
      required: ['cve'],
    },
    handler: async ({ cve, chain }) => {
      const existing = findTaskByCve(cve);
      if (existing && ['running', 'waiting', 'pending-approval', 'dispatched'].includes(existing.st.status)) {
        return { ok: false, skipped: true, reason: '已有在跑的任务', taskId: existing.taskId };
      }
      const qs = new URLSearchParams({ module: 'emergency', chain: chain || 'B', id: String(cve).toUpperCase() });
      const r = await httpJson(`${LAUNCHER}/start2?${qs}`, { method: 'GET' });
      return r;
    },
  },
  {
    name: 'get_task',
    description: '查看任务进度：每步状态、耗时、复现级别、规则缺口。不传 taskId 时按 cve 查最新一条。',
    inputSchema: {
      type: 'object',
      properties: { taskId: { type: 'string' }, cve: { type: 'string' } },
    },
    handler: async ({ taskId, cve }) => {
      let dir = null, id = taskId;
      if (taskId) dir = path.join(JOBS, taskId);
      else if (cve) { const t = findTaskByCve(cve); if (t) { dir = t.dir; id = t.taskId; } }
      if (!dir) return { found: false };
      const st = readJson(path.join(dir, 'status.json'));
      if (!st) return { found: false };
      return {
        found: true,
        taskId: id,
        status: st.status,
        routeChoices: st.routeChoices || [],
        steps: (st.steps || []).map((s, i) => ({
          no: i + 1, key: s.key, name: s.name, status: s.status,
          skipped: !!s.skipped, reproState: s.reproState || '',
          durMs: (Date.parse(s.completedAt || '') || 0) - (Date.parse(s.startedAt || '') || 0) || 0,
        })),
        ruleGap: st.ruleGap ? st.ruleGap.reason : '',
      };
    },
  },
  {
    name: 'search_kb',
    description: '检索应急响应知识库（复盘、澄清、案例、复现笔记）。返回最相关的文档片段。',
    inputSchema: {
      type: 'object',
      properties: { query: { type: 'string' }, limit: { type: 'number' } },
      required: ['query'],
    },
    handler: async ({ query, limit }) => {
      const q = String(query || '').toLowerCase();
      const hits = [];
      const walk = (d) => {
        for (const ent of (() => { try { return fs.readdirSync(d, { withFileTypes: true }); } catch { return []; } })()) {
          const p = path.join(d, ent.name);
          if (ent.isDirectory()) { walk(p); continue; }
          if (!/\.md$/i.test(ent.name)) continue;
          let txt = '';
          try { txt = fs.readFileSync(p, 'utf8'); } catch { continue; }
          const low = txt.toLowerCase();
          const at = low.indexOf(q);
          if (at < 0) continue;
          hits.push({ file: path.relative(KB, p), excerpt: txt.slice(Math.max(0, at - 120), at + 260).replace(/\n+/g, ' ') });
        }
      };
      walk(KB);
      return { count: hits.length, hits: hits.slice(0, Math.min(Number(limit) || 5, 10)) };
    },
  },
  {
    name: 'list_pending_approvals',
    description: '列出所有等人工确认/审批的步骤（闸门）。',
    inputSchema: { type: 'object', properties: {} },
    handler: async () => {
      const out = [];
      for (const mod of listDirs(JOBS)) {
        for (const t of listDirs(path.join(JOBS, mod))) {
          const st = readJson(path.join(JOBS, mod, t, 'status.json'));
          if (!st) continue;
          (st.steps || []).forEach((s, i) => {
            if (s.status === 'waiting' || s.status === 'pending-approval' || s.status === 'pending-select') {
              out.push({ taskId: mod + '/' + t, stepNo: i + 1, key: s.key, name: s.name, status: s.status });
            }
          });
        }
      }
      return { count: out.length, items: out.slice(0, 50) };
    },
  },
];

/* ---------------- MCP stdio 循环 ---------------- */

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buf += chunk;
  let idx;
  while ((idx = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, idx).trim();
    buf = buf.slice(idx + 1);
    if (!line) continue;
    let msg;
    try { msg = JSON.parse(line); } catch { continue; }
    handle(msg).catch((e) => {
      if (msg.id !== undefined) send({ jsonrpc: '2.0', id: msg.id, error: { code: -32603, message: String(e.message || e) } });
    });
  }
});

async function handle(msg) {
  const { id, method, params } = msg;

  if (method === 'initialize') {
    send({
      jsonrpc: '2.0', id,
      result: {
        protocolVersion: PROTOCOL,
        capabilities: { tools: {} },
        serverInfo: { name: 'vuln-launcher', version: '1.0.0' },
      },
    });
    return;
  }
  if (method === 'notifications/initialized' || method === 'initialized') return;
  if (method === 'ping') { send({ jsonrpc: '2.0', id, result: {} }); return; }

  if (method === 'tools/list') {
    send({
      jsonrpc: '2.0', id,
      result: { tools: TOOLS.map(t => ({ name: t.name, description: t.description, inputSchema: t.inputSchema })) },
    });
    return;
  }

  if (method === 'tools/call') {
    const name = params && params.name;
    const args = (params && params.arguments) || {};
    const tool = TOOLS.find(t => t.name === name);
    if (!tool) { send({ jsonrpc: '2.0', id, error: { code: -32602, message: '未知工具：' + name } }); return; }
    try {
      const result = await tool.handler(args);
      send({
        jsonrpc: '2.0', id,
        result: { content: [{ type: 'text', text: typeof result === 'string' ? result : JSON.stringify(result, null, 1) }] },
      });
    } catch (e) {
      send({
        jsonrpc: '2.0', id,
        result: { content: [{ type: 'text', text: '工具执行失败：' + String(e.message || e) }], isError: true },
      });
    }
    return;
  }

  if (id !== undefined) send({ jsonrpc: '2.0', id, error: { code: -32601, message: '不支持的方法：' + method } });
}

process.stdin.on('end', () => process.exit(0));
