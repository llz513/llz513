/**
 * engine/paths.mjs —— 唯一路径真相源（2026-12-11）
 *
 * 背景：整套代码原先硬编码了大量 `E:\AI-应急响应\...` / `E:\AI\...` 盘符绝对路径，
 * 项目一旦搬家（换盘、换目录、拷给同事）就整体失效。这里把所有路径改成
 * **由本文件位置推导**（等价于相对路径），目录整体搬移后无需改任何代码。
 *
 * 用法：
 *   import { ROOT, P, JOBS, TMP, SKILLS } from './paths.mjs';
 *   P('launcher', 'agents.json')            // → <项目根>\launcher\agents.json
 *
 * 可选环境变量（一般不用设）：
 *   EMERGENCY_ROOT  覆盖项目根
 *   LAUNCHER_JOBS   覆盖任务根（默认 <项目根>\任务）
 *   LAUNCHER_QUEUE  覆盖队列根（默认 <项目根>\launcher\queue）
 */
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

// engine/ → launcher/ → 项目根
const ENGINE_DIR = path.dirname(fileURLToPath(import.meta.url));
export const LAUNCHER_DIR = path.resolve(ENGINE_DIR, '..');
export const DEFAULT_ROOT = path.resolve(LAUNCHER_DIR, '..');

/** 项目根（可用 EMERGENCY_ROOT 覆盖） */
export const ROOT = process.env.EMERGENCY_ROOT
  ? path.resolve(process.env.EMERGENCY_ROOT)
  : DEFAULT_ROOT;

/** 拼接项目内路径，最常用的入口 */
export const P = (...parts) => path.join(ROOT, ...parts);

export const LAUNCHER = P('launcher');
export const SKILLS = P('skills');
export const KNOWLEDGE = P('knowledge');
export const TMP = P('tmp');
export const JOBS = process.env.LAUNCHER_JOBS
  ? path.resolve(process.env.LAUNCHER_JOBS)
  : P('任务');
export const QUEUE = process.env.LAUNCHER_QUEUE
  ? path.resolve(process.env.LAUNCHER_QUEUE)
  : P('launcher', 'queue');

/** 当前用户家目录与常用外部目录（跨机器时按实际环境解析，不写死用户名） */
export const HOME = process.env.USERPROFILE || process.env.HOME || os.homedir();
export const AGENT_SKILLS = path.join(HOME, '.agents', 'skills');

/** 存在才返回，便于把"可选外部依赖"与"项目内路径"分开 */
export function existing(...candidates) {
  for (const c of candidates) {
    if (!c) continue;
    try { if (fs.existsSync(c)) return c; } catch { /* ignore */ }
  }
  return candidates[0];
}

/** 在 PATH 里找可执行文件（不带扩展名匹配时自动补 .exe/.cmd） */
export function which(names) {
  const exts = ['', '.exe', '.cmd', '.bat', '.ps1'];
  const dirs = String(process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const name of [].concat(names)) {
    if (!name) continue;
    if (path.isAbsolute(name) && fs.existsSync(name)) return name;
    for (const d of dirs) {
      for (const e of exts) {
        const f = path.join(d, name + e);
        try { if (fs.existsSync(f)) return f; } catch { /* ignore */ }
      }
    }
  }
  return '';
}
