// 真模型单步验证：新工具集（grep/glob/edit/read_file 分页）+ result.json 落盘 + skill 注入
import fs from 'node:fs';
import path from 'node:path';
import { createLLM } from '../engine/llm.mjs';
import { runWorker, resolveSkill } from '../engine/worker.mjs';

const R = 'E:\\AI-应急响应\\launcher\\_test\\real';
fs.rmSync(R, { recursive: true, force: true });
fs.mkdirSync(path.join(R, 'artifacts'), { recursive: true });

let key = process.env.DEEPSEEK_API_KEY || '';
if (!key) {
  try {
    const y = fs.readFileSync('C:\\Users\\xiaowang\\.dsh\\.credentials.yaml', 'utf8');
    const m = y.match(/DEEPSEEK_API_KEY:\s*(\S+)/);
    if (m) key = m[1].replace(/['"]/g, '');
  } catch {}
}
if (!key) { console.error('无 API key'); process.exit(2); }

const llm = createLLM({ apiKey: key, model: process.env.WORKER_MODEL || 'deepseek-chat' });
const task = {
  id: 'real-1', module: 'test', moduleName: '引擎真跑自测', chain: 'T', chainName: '真实链路',
  title: '真模型单步：工具集与落盘验证', params: { id: 'CVE-2026-0001' },
  jobDir: R, jobsDir: path.dirname(R),
  steps: [
    { key: 'rootcause', name: '清点引擎导出函数', skill: null, gate: false, artifact: '清点报告 md', status: 'todo', artifacts: [] },
    { key: 'review', name: '复核', skill: null, gate: false, artifact: '结论', output: 'none', status: 'todo', artifacts: [] },
  ],
  status: 'running', createdAt: new Date().toISOString(),
};
fs.writeFileSync(path.join(R, 'status.json'), JSON.stringify(task, null, 2), 'utf8');

const t0 = Date.now();
const logs = [];
const res = await runWorker({ llm, task, stepIndex: 0, log: (e) => { logs.push(e); if (e.type !== 'think') console.log('[' + e.type + ']', JSON.stringify(e).slice(0, 260)); } });
const ms = Date.now() - t0;

const rp = path.join(R, 'steps', '0.result.json');
let result = null;
try { result = JSON.parse(fs.readFileSync(rp, 'utf8')); } catch {}

console.log('\n===== 结果 =====');
console.log('耗时', (ms / 1000).toFixed(1) + 's', '| LLM 调用事件', logs.filter(l => l.type === 'think').length, '| 工具调用', logs.filter(l => l.type === 'tool-call').length);
console.log('result.json 存在:', fs.existsSync(rp));
console.log('status:', result ? result.status : '(无)');
console.log('artifacts:', result ? JSON.stringify(result.artifacts) : '(无)');
console.log('note:', result ? result.note : '(无)');
const tools = [...new Set(logs.filter(l => l.type === 'tool-call').map(l => l.name))];
console.log('用到的工具:', tools.join(', '));
const exists = result && result.artifacts && result.artifacts.every(a => a.type === 'link' || fs.existsSync(a.path));
console.log('产物路径真实性:', exists ? 'PASS' : 'FAIL');
if (result && result.artifacts && result.artifacts[0]) {
  const p = result.artifacts[0].path;
  if (fs.existsSync(p)) { const c = fs.readFileSync(p, 'utf8'); console.log('产物大小', c.length, '字符，前 200 字：\n' + c.slice(0, 200)); }
}
