import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const __dir = path.dirname(fileURLToPath(import.meta.url));
const MODELS = path.join(__dir, '..', 'models.json');
import { createLLM } from '../engine/llm.mjs';

const cfg = JSON.parse(fs.readFileSync(MODELS, 'utf8'));
for (const p of cfg.profiles) {
  const c = createLLM({ apiKey: p.apiKey, baseUrl: p.baseUrl, model: p.model, protocol: p.protocol });
  const t0 = Date.now();
  try {
    const r = await c.chat([{ role: 'user', content: '只回复 ok' }], { maxTokens: 8, timeoutMs: 20000 });
    console.log('OK  ', p.name, p.model, (Date.now() - t0) + 'ms', String(r.content).trim().slice(0, 20));
  } catch (e) {
    console.log('FAIL', p.name, p.model, (Date.now() - t0) + 'ms', String(e.message).slice(0, 120));
  }
}
