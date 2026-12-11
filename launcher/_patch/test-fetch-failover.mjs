import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const __dir = path.dirname(fileURLToPath(import.meta.url));
const MODELS = path.join(__dir, '..', 'models.json');
import { createPool } from '../engine/llmpool.mjs';

const cfg = JSON.parse(fs.readFileSync(MODELS, 'utf8'));
const kimi = cfg.profiles.find(p => p.name === 'Kimi-lc');
const pool = createPool({
  profiles: [
    { name: 'bad-fetch', baseUrl: 'http://127.0.0.1:1/v1', apiKey: 'x', model: 'x', protocol: 'openai', priority: 999 },
    kimi,
  ],
  onEvent: e => console.log('[evt]', JSON.stringify(e).slice(0, 300)),
});

try {
  const r = await pool.chat([{ role: 'user', content: '只回复两个字：正常' }], { maxTokens: 20, timeoutMs: 30000 });
  console.log('RESULT profile=' + r.profile + ' | content=' + String(r.content).trim().slice(0, 50));
} catch (e) {
  console.log('FAILED:', String(e.message).slice(0, 200));
}
for (const [id, s] of Object.entries(pool.registry.snapshot())) {
  console.log(`${id}: fails=${s.fails} trips=${s.trips} open=${s.open} err=${(s.lastError || '').slice(0, 120)}`);
}
