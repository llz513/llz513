// engine/mcp.mjs — 本地 stdio MCP 客户端（2026-12-03）
// 目的：让 launcher 的本地 worker 也能用 MCP 工具（此前只有 dsh 会话能用）。
// 协议：MCP stdio transport，newline-delimited JSON-RPC 2.0。
// 设计：惰性连接 + 单例进程 + 失败降级（任一 MCP 起不来不影响主流程）。
import { spawn } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dir = dirname(fileURLToPath(import.meta.url));
const CONFIG_FILE = join(__dir, '..', 'mcp.json');

function loadConfig() {
  try {
    if (!existsSync(CONFIG_FILE)) return { servers: [] };
    const c = JSON.parse(readFileSync(CONFIG_FILE, 'utf8').replace(/^\uFEFF/, ''));
    return { servers: Array.isArray(c.servers) ? c.servers : [] };
  } catch { return { servers: [] }; }
}

class StdioMCP {
  constructor(cfg) {
    this.cfg = cfg;
    this.proc = null;
    this.seq = 1;
    this.pending = new Map();
    this.buf = '';
    this.tools = [];
    this.ready = false;
    this.error = null;
  }

  async start(timeoutMs = 60000) {
    if (this.ready) return true;
    // 2026-12-04 安全审计：一次失败永久闩锁（error 一旦写入，callTool 的"不 ready 就重试 start"永远立刻 false），
    // 且 start 无并发保护会双 spawn 泄漏子进程。改为：可重试 + starting 备忘。
    if (this.starting) return this.starting;
    this.error = null;
    this.starting = (async () => {
    const env = { ...process.env, ...(this.cfg.env || {}) };
    const t0 = Date.now();
    try {
      this.proc = spawn(this.cfg.command, this.cfg.args || [], {
        env,
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
        cwd: this.cfg.cwd || __dir,
      });
    } catch (e) {
      this.error = 'spawn 失败：' + e.message;
      this.starting = null;
      return false;
    }
    this.proc.on('error', (e) => { this.error = 'spawn 错误：' + e.message; });
    this.proc.stderr.on('data', () => { /* MCP 常往 stderr 打日志，忽略 */ });
    this.proc.on('exit', (code) => {
      this.error = this.error || `进程退出 code=${code}`;
      this.ready = false;
      this.proc = null;
      this.starting = null;
      for (const [, p] of this.pending) p.reject(new Error(`MCP[${this.cfg.name}] 进程已退出`));
      this.pending.clear();
    });
    this.proc.stdout.setEncoding('utf8');
    this.proc.stdout.on('data', (chunk) => {
      this.buf += chunk;
      let nl;
      while ((nl = this.buf.indexOf('\n')) >= 0) {
        const line = this.buf.slice(0, nl).trim();
        this.buf = this.buf.slice(nl + 1);
        if (!line) continue;
        let msg;
        try { msg = JSON.parse(line); } catch { continue; }
        const id = msg.id;
        if (id != null && this.pending.has(id)) {
          const p = this.pending.get(id);
          this.pending.delete(id);
          if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
          else p.resolve(msg.result);
        }
      }
    });

    // initialize 握手
    try {
      const init = await this.request('initialize', {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'launcher-worker', version: '1.0.0' },
      }, timeoutMs);
      this.notify('notifications/initialized', {});
      this.serverInfo = init && init.serverInfo ? init.serverInfo : {};
      // 拉工具清单（支持分页）
      let cursor = null, all = [];
      for (let page = 0; page < 10; page++) {
        const r = await this.request('tools/list', cursor ? { cursor } : {}, timeoutMs);
        if (Array.isArray(r && r.tools)) all.push(...r.tools);
        cursor = r && r.nextCursor;
        if (!cursor) break;
      }
      this.tools = all;
      this.ready = true;
      this.startMs = Date.now() - t0;
      this.starting = null;
      return true;
    } catch (e) {
      this.error = 'initialize 失败：' + (e.message || e);
      try { this.proc && this.proc.kill(); } catch {}
      this.proc = null;
      this.starting = null;
      return false;
    }
    })();
    try { return await this.starting; } catch { this.starting = null; return false; }
  }

  request(method, params, timeoutMs = 120000) {
    return new Promise((resolve, reject) => {
      const id = this.seq++;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP[${this.cfg.name}] ${method} 超时 ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
      const line = JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n';
      try { this.proc.stdin.write(line); } catch (e) { clearTimeout(timer); this.pending.delete(id); reject(e); }
    });
  }

  notify(method, params) {
    try { this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n'); } catch {}
  }

  async call(toolName, args, timeoutMs = 180000) {
    const r = await this.request('tools/call', { name: toolName, arguments: args || {} }, timeoutMs);
    // 结果统一转文本
    const parts = [];
    if (r && Array.isArray(r.content)) {
      for (const c of r.content) {
        if (c.type === 'text') parts.push(c.text);
        else if (c.type === 'image') parts.push(`[image ${c.mimeType || ''} ${String(c.data || '').length}B]`);
        else parts.push(JSON.stringify(c));
      }
    } else parts.push(JSON.stringify(r));
    return { ok: !(r && r.isError), text: parts.join('\n') };
  }

  kill() { try { this.proc && this.proc.kill(); } catch {} }
}

let POOL = null;

export function mcpPool() {
  if (POOL) return POOL;
  const cfg = loadConfig();
  const servers = cfg.servers.map((s) => ({ inst: new StdioMCP(s), cfg: s }));
  POOL = {
    servers,
    started: false,
    /** 启动全部 MCP（并行），返回每个的启动情况 */
    async ensure() {
      // 2026-12-04 安全审计：先置 started 再 await 会让并发第二个调用拿到 undefined status；
      // 改成缓存执行中的 promise。
      if (this.status) return this.status;
      if (!this._ensuring) {
        this._ensuring = (async () => {
          await Promise.all(servers.map((s) => s.inst.start().catch(() => false)));
          this.status = servers.map((s) => ({
            name: s.cfg.name,
            ready: s.inst.ready,
            error: s.inst.error,
            tools: s.inst.tools.length,
            startMs: s.inst.startMs,
            serverInfo: s.inst.serverInfo,
          }));
          return this.status;
        })();
      }
      try { return await this._ensuring; }
      finally { this._ensuring = null; }
    },
    /** 汇总工具定义（OpenAI function 格式，名字前缀 mcp__<server>__<tool>） */
    async toolDefs() {
      await this.ensure();
      const out = [];
      for (const s of servers) {
        if (!s.inst.ready) continue;
        const incl = Array.isArray(s.cfg.include) && s.cfg.include.length ? new Set(s.cfg.include) : null;
        for (const t of s.inst.tools) {
          if (incl && !incl.has(t.name)) continue;   // 只暴露核心子集，避免 101 个 schema 撑爆每轮 prompt
          const name = `mcp__${s.cfg.name}__${t.name}`;
          out.push({
            type: 'function',
            function: {
              name,
              description: `[${s.cfg.name}] ${t.description || t.name}`.slice(0, 900),
              parameters: t.inputSchema || { type: 'object', properties: {} },
            },
          });
        }
      }
      return out;
    },
    /** 路由调用：mcp__<server>__<tool> */
    async callTool(fullName, args) {
      const m = /^mcp__([^_]+(?:_[^_]+)*?)__(.+)$/.exec(fullName);
      if (!m) throw new Error('非法 MCP 工具名：' + fullName);
      const [, serverName, toolName] = m;
      const s = servers.find((x) => x.cfg.name === serverName) || servers.find((x) => fullName.includes(x.cfg.name + '__'));
      if (!s) throw new Error('未配置的 MCP server：' + serverName);
      if (!s.inst.ready) { const ok = await s.inst.start(); if (!ok) throw new Error(`MCP[${serverName}] 不可用：${s.inst.error}`); }
      const realTool = s.inst.tools.find((t) => t.name === toolName) ? toolName : toolName;
      const r = await s.inst.call(realTool, args);
      return { ok: r.ok, content: r.text.slice(0, 30000), truncated: r.text.length > 30000 };
    },
    killAll() { for (const s of servers) s.inst.kill(); },
  };
  return POOL;
}
