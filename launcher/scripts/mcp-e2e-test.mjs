// 端到端验证：带 MCP 工具给 LLM，看它是否主动调用 wireshark MCP（2026-12-03）
import { mcpPool } from '../engine/mcp.mjs';
import { createLLM } from '../engine/llm.mjs';
import { TOOL_DEFS } from '../engine/tools.mjs';
import fs from 'node:fs';

const key = fs.readFileSync('C:\\Users\\xiaowang\\.dsh\\.credentials.yaml', 'utf8')
  .match(/DEEPSEEK_API_KEY:\s*(\S+)/)[1].replace(/['"]/g, '');
const llm = createLLM({ apiKey: key, model: 'deepseek-flash', baseUrl: 'https://api.deepseek.com/v1' });

const mcpDefs = await mcpPool().toolDefs();
console.log('挂载 MCP 工具:', mcpDefs.length, '（内置', TOOL_DEFS.length, '个）');

const PCAV = 'E:\\AI-应急响应\\任务\\应急漏洞响应开发\\CVE-2026-44182_20261202-225825-1dnf\\artifacts\\02-dpi_deploy\\pcap\\attack.pcap';
const prompt = [
  '分析这份 pcap，告诉我它是否像一次攻击流量，给出协议分布和可疑点：',
  PCAV,
  '要求：优先用 MCP 工具（mcp__wireshark__*），不要自己拼 tshark 命令。',
].join('\n');

const messages = [
  { role: 'system', content: '你是漏洞应急响应 worker，负责读流量包做取证。' },
  { role: 'user', content: prompt },
];

const t0 = Date.now();
const resp = await llm.chat(messages, { tools: [...TOOL_DEFS, ...mcpDefs] });
console.log(`\nLLM 首轮 ${Date.now() - t0}ms | 工具调用数: ${(resp.toolCalls || []).length}`);
for (const tc of (resp.toolCalls || [])) console.log('  →', tc.name, String(tc.arguments).slice(0, 120));

if (resp.toolCalls && resp.toolCalls.length) {
  const tc = resp.toolCalls[0];
  if (String(tc.name).startsWith('mcp__')) {
    const t1 = Date.now();
    const r = await mcpPool().callTool(tc.name, JSON.parse(tc.arguments || '{}'));
    console.log(`\nMCP 执行 ${Date.now() - t1}ms ok=${r.ok} 输出 ${r.content.length} 字符`);
    console.log(r.content.slice(0, 500));
  } else {
    console.log('\n⚠️ 模型没用 MCP，用了内置工具:', tc.name);
  }
}

mcpPool().killAll();
setTimeout(() => process.exit(0), 300);
