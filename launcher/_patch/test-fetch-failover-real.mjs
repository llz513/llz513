import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const __dir = path.dirname(fileURLToPath(import.meta.url));
const MODELS = path.join(__dir, '..', 'models.json');
import { createPool } from '../engine/llmpool.mjs';

const cfg = JSON.parse(fs.readFileSync(MODELS, 'utf8'));
const pick = n => cfg.profiles.find(p => p.name === n);
const pool = createPool({
  profiles: [
    { name: 'bad-fetch', baseUrl: 'http://127.0.0.1:1/v1', apiKey: 'x', model: 'x', protocol: 'openai', priority: 999 },
    { ...pick('Kimi-lc'), priority: 900 },
    { ...pick('deepseek-yjj'), priority: 800 },
  ],
  onEvent: e => console.log('[evt]', JSON.stringify(e).slice(0, 220)),
});
try {
  const r = await pool.chat([{ role: 'user', content: '只回复 ok' }], { maxTokens: 8, timeoutMs: 30000 });
  console.log('RESULT', r.profile, String(r.content).trim().slice(0, 20));
} catch (e) {
  console.log('FAILED', String(e.message).slice(0, 180));
}
console.log(JSON.stringify(pool.registry.snapshot(), null, 2).slice(0, 800));
