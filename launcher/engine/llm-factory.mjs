// engine/llm-factory.mjs — 统一构建 LLM 客户端（2026-12-08）
//
// 为什么抽出来：worker 改由**独立子进程**执行后，子进程也要自己建 LLM。
// 原来这段逻辑只写在 server.mjs 的 buildLLM() 里，子进程拿不到。
// 现在 server 与 worker-child 共用同一份，避免两边配置漂移。
import fs from 'node:fs';
import path from 'node:path';
import { createLLM } from './llm.mjs';
import { createPool } from './llmpool.mjs';

/** 回写 models-state.json 的真实调用结果（读写失败不影响主流程） */
function makePatchState(dir) {
  const sf = path.join(dir, 'models-state.json');
  return (name, patch) => {
    try {
      let cur = {};
      if (fs.existsSync(sf)) {
        cur = JSON.parse(fs.readFileSync(sf, 'utf8').replace(/^\uFEFF/, '')) || {};
      }
      const key = String(name || '');
      if (!key) return;
      cur[key] = { ...(cur[key] || {}), ...patch };
      const tmp = sf + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify(cur, null, 1), 'utf8');
      fs.renameSync(tmp, sf);
    } catch { /* 状态回写失败不阻断 */ }
  };
}

/**
 * 按 models.json 构建多模型池；没有配置则退回单模型。
 * @param {{dir: string, apiKey: string, model?: string, baseUrl?: string, quiet?: boolean}} opts
 */
export function buildDefaultLLM({ dir, apiKey, model = 'deepseek-reasoner', baseUrl, quiet = false } = {}) {
  const patchState = makePatchState(dir);
  try {
    const mf = path.join(dir, 'models.json');
    if (fs.existsSync(mf)) {
      const conf = JSON.parse(fs.readFileSync(mf, 'utf8').replace(/^\uFEFF/, ''));
      const profiles = (conf.profiles || [])
        .filter((p) => p && p.model)
        .map((p) => ({ ...p, apiKey: p.apiKey || apiKey }));
      if (profiles.length) {
        if (!quiet) {
          console.log(`[llmpool] 启用多模型池（${profiles.length} 个）：`
            + profiles.map((p) => `${p.name}[${p.tier || 'std'} p${p.priority}]`).join(' → '));
        }
        return createPool({
          profiles,
          onEvent: (e) => {
            try {
              if (e.type === 'llm-success') {
                patchState(e.profile, {
                  lastRealOk: true, lastRealAt: new Date().toISOString(),
                  lastRealErr: '', lastRealModel: e.model,
                });
              } else if (e.type === 'llm-failover') {
                patchState(e.profile, {
                  lastRealOk: false, lastRealAt: new Date().toISOString(),
                  lastRealErr: String(e.error || '').slice(0, 200),
                });
              }
            } catch { /* ignore */ }
          },
        });
      }
    }
  } catch (e) {
    if (!quiet) console.warn('[llmpool] models.json 加载失败，退回单模型:', e.message);
  }
  return createLLM({ apiKey, model, ...(baseUrl ? { baseUrl } : {}) });
}
