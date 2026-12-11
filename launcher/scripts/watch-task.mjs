// 任务监控（2026-12-03）：定期输出状态 + 每步耗时 + MCP 调用统计 + 失败详情
// 用法：node watch-task.mjs <任务目录名> [maxMinutes]
import fs from 'node:fs';
import path from 'node:path';

const jobDir = path.join('E:\\AI-应急响应\\任务\\应急漏洞响应开发', process.argv[2]);
const maxMin = Number(process.argv[3] || 180);
const stFile = path.join(jobDir, 'status.json');
const stepsDir = path.join(jobDir, 'steps');

function readStatus() {
  try { return JSON.parse(fs.readFileSync(stFile, 'utf8').replace(/^\uFEFF/, '')); } catch { return null; }
}

function stepTrace(idx) {
  const f = path.join(stepsDir, `${idx}.trace.jsonl`);
  if (!fs.existsSync(f)) return null;
  const lines = fs.readFileSync(f, 'utf8').split('\n').filter(Boolean);
  let first = null, last = null, mcpCalls = 0, mcpMs = 0, tools = 0, llm = 0, llmMs = 0;
  const mcpNames = {};
  let pendingMcp = null;
  for (const ln of lines) {
    let o; try { o = JSON.parse(ln); } catch { continue; }
    if (o.ts) { if (!first) first = new Date(o.ts); last = new Date(o.ts); }
    if (o.type === 'think') { llm++; if (o.ms) llmMs += o.ms; }
    if (o.type === 'tool-call') {
      tools++;
      if (String(o.name || '').startsWith('mcp__')) { pendingMcp = o.ts ? Date.parse(o.ts) : null; }
    }
    if (o.type === 'tool-result' && String(o.name || '').startsWith('mcp__')) {
      mcpCalls++;
      mcpNames[o.name] = (mcpNames[o.name] || 0) + 1;
      if (pendingMcp) { mcpMs += Date.now() - pendingMcp; pendingMcp = null; }
    }
    if (o.type === 'mcp-ready') { mcpNames['__ready__'] = o.ms; }
  }
  const mtime = fs.statSync(f).mtime;
  return { first, mtime, mins: first ? (mtime - first) / 60000 : null, mcpCalls, tools, llm, llmMs, mcpNames };
}

let lastStatus = null;
const t0 = Date.now();
for (let i = 0; i < maxMin * 2; i++) {
  const st = readStatus();
  if (!st) { console.log('等 status.json…'); await sleep(30000); continue; }
  const done = st.steps.filter(s => ['done', 'skipped', 'failed'].includes(s.status)).length;
  const running = st.steps.filter(s => ['running', 'dispatched'].includes(s.status)).map(s => s.key);
  const elapsed = ((Date.now() - new Date(st.createdAt)) / 60000).toFixed(1);
  console.log(`\n[${new Date().toLocaleTimeString('zh-CN')}] ${st.status}  ${done}/${st.steps.length}  step=${running.join(',') || '-'}  已耗时 ${elapsed}min`);

  // 每步一行
  for (let k = 0; k < st.steps.length; k++) {
    const s = st.steps[k];
    const t = stepTrace(k);
    if (!t || (t.mins == null && !['done', 'failed', 'running'].includes(s.status))) continue;
    const mcpStr = t.mcpCalls ? ` | MCP ${t.mcpCalls}次` : '';
    console.log(`   ${String(k + 1).padStart(2)} ${String(s.status).padEnd(9)} ${String(s.key).padEnd(18)} ${t.mins != null ? t.mins.toFixed(1) + 'min' : '?'} | ${t.llm}轮 ${t.tools}工具${mcpStr}`);
    if (s.status === 'failed' && s.note) console.log(`        ✗ ${String(s.note).slice(0, 200)}`);
  }

  // MCP 汇总
  let totalMcp = 0; const allMcp = {};
  for (let k = 0; k < st.steps.length; k++) {
    const t = stepTrace(k);
    if (!t) continue;
    totalMcp += t.mcpCalls;
    for (const [n, c] of Object.entries(t.mcpNames)) if (n !== '__ready__') allMcp[n] = (allMcp[n] || 0) + c;
  }
  if (totalMcp) console.log(`   ⚙ MCP 累计 ${totalMcp} 次: ` + Object.entries(allMcp).map(([n, c]) => `${n.replace('mcp__wireshark__', 'ws:').replace('mcp__netmcp__', 'nm:')}×${c}`).join(', '));

  if (['done', 'failed', 'stopped'].includes(st.status)) {
    console.log(`\n=== 任务结束: ${st.status} | 总耗时 ${elapsed}min ===`);
    // 最终汇总
    console.log('\n步骤耗时汇总:');
    for (let k = 0; k < st.steps.length; k++) {
      const t = stepTrace(k);
      if (t && t.mins != null) console.log(`  ${String(k + 1).padStart(2)} ${String(st.steps[k].key).padEnd(18)} ${t.mins.toFixed(1)}min  LLM ${t.llm}轮/${(t.llmMs / 60000).toFixed(1)}min  工具 ${t.tools}  MCP ${t.mcpCalls}`);
    }
    break;
  }
  await sleep(60000);
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
