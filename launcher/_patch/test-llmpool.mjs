// llmpool 验证：假 key 在前（应 401 立即熔断并 failover）+ 真 key 在后
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createPool } from '../engine/llmpool.mjs';

const realKey = fs.readFileSync(path.join(os.homedir(), '.dsh', '.credentials.yaml'), 'utf8')
  .match(/DEEPSEEK_API_KEY:\s*(\S+)/)[1].replace(/['"]/g, '');

const pool = createPool({
  profiles: [
    { name: 'bad-key', baseUrl: 'https://api.deepseek.com/v1', apiKey: 'sk-invalid-000', model: 'deepseek-chat', priority: 200 },
    { name: 'real-chat', baseUrl: 'https://api.deepseek.com/v1', apiKey: realKey, model: 'deepseek-chat', priority: 100 },
  ],
  onEvent: e => console.log('[evt]', JSON.stringify(e)),
});

try {
  const r = await pool.chat([{ role: 'user', content: '回复两个字：正常' }], { maxTokens: 20 });
  console.log('RESULT profile=' + r.profile + ' | content=' + r.content.trim());
} catch (e) {
  console.log('FALLBACK-PATH（真 key 也 402，预期内）:', String(e.message).slice(0, 140));
}

const snap = pool.registry.snapshot();
for (const [id, s] of Object.entries(snap)) {
  console.log(`熔断状态 ${id}: fails=${s.fails} trips=${s.trips} open=${s.open} err=${(s.lastError || '').slice(0, 60)}`);
}

// 验证点：
// 1. bad-key 必须先被尝试（priority 高），401 后熔断（trips>=1, open=true）
// 2. failover 事件必须出现
// 3. real-chat 被尝试（成功或 402 都算走到了）
const badOpen = snap['bad-key'] && snap['bad-key'].open === true;
const badTripped = snap['bad-key'] && snap['bad-key'].trips >= 1;
console.log(`\n断言: bad-key 熔断=${badOpen} trips>=1=${badTripped} → ${badOpen && badTripped ? 'PASS' : 'FAIL'}`);
