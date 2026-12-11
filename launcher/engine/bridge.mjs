// bridge：把「执行这一步」外包给 dsh 会话（subagent），替代内置 mini-agent
//
// 机制：
//   调度器遇到可执行步骤 → 写 jobs/<id>/dispatch/<idx>.json（含完整 prompt）
//    dsh 侧（主 agent / 定时提醒）→ GET /api/bridge/pending 或直接读 dispatch 目录
//    → 用 subagent 执行 → POST /api/bridge/result 或直接写 steps/<idx>.result.json
//   调度器读到 result.json → 合并进 status.json → 推进下一步
//
// 超时未接单/未回结果 → 回落内置 worker（local 模式），保证无人值守也能跑。
import fs from 'node:fs';
import path from 'node:path';
import { resolveSkill, buildSystemPrompt, buildUserPrompt, upstreamDigest } from './worker.mjs';

const DEFAULT_TIMEOUT = 20 * 60 * 1000;   // 20 分钟后回落

export function bridgeConfig(launcherRoot) {
  const f = path.join(launcherRoot, 'bridge.json');
  try {
    const o = JSON.parse(fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, ''));
    return { enabled: o.enabled !== false, timeoutMs: Number(o.timeoutMs) || DEFAULT_TIMEOUT, file: f };
  } catch {
    return { enabled: true, timeoutMs: DEFAULT_TIMEOUT, file: f, missing: true };
  }
}

function dispatchDir(jobDir) { return path.join(jobDir, 'dispatch'); }
function stepsDir(jobDir) { return path.join(jobDir, 'steps'); }

export function dispatchPath(jobDir, idx) { return path.join(dispatchDir(jobDir), `${idx}.json`); }
export function resultPath(jobDir, idx) { return path.join(stepsDir(jobDir), `${idx}.result.json`); }

// 2026-12-01：status.json mtime 缓存（listPending 被 dsh 侧高频轮询，避免每次全量重解析）
const __jsonCache = new Map();
function readJsonCached(p) {
  try {
    const st = fs.statSync(p);
    const c = __jsonCache.get(p);
    if (c && c.mtimeMs === st.mtimeMs && c.size === st.size) return c.value;
    const v = JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, ''));
    if (__jsonCache.size > 5000) __jsonCache.clear();
    __jsonCache.set(p, { mtimeMs: st.mtimeMs, size: st.size, value: v });
    return v;
  } catch { return undefined; }
}

export function readResult(jobDir, idx) {
  try {
    const p = resultPath(jobDir, idx);
    if (!fs.existsSync(p)) return null;
    const o = JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, ''));
    if (!o || !o.status) return null;
    return o;
  } catch { return null; }
}

// 生成接单文件（含 dsh 侧可直接使用的完整 prompt）
export function writeDispatch(task, idx, log) {
  const step = task.steps[idx];
  const stepMeta = { ...step, index: idx, no: idx + 1 };
  const skill = step.skill ? resolveSkill(step.skill, log) : null;
  const full = { ...task, jobDir: path.join(task.jobsDir, task.id), stepIndex: idx, stepsTotal: task.steps.length };
  const dispatch = {
    jobId: task.id,
    module: task.module,
    moduleName: task.moduleName,
    chainName: task.chainName,
    title: task.title,
    params: task.params || {},
    stepIndex: idx,
    stepKey: step.key,
    stepName: step.name,
    skill: step.skill || null,
    skillPath: skill ? skill.path : null,
    artifact: step.artifact || null,
    output: step.output || null,
    gate: !!step.gate,
    jobDir: full.jobDir,
    dispatchAt: new Date().toISOString(),
    resultFile: resultPath(full.jobDir, idx),
    artifactsDir: path.join(full.jobDir, 'artifacts'),
    upstream: task.upstreamArtifacts || [],
    promptSystem: buildSystemPrompt(full, stepMeta, skill),
    promptUser: buildUserPrompt(full, stepMeta, skill),
  };
  const dir = dispatchDir(full.jobDir);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(dispatchPath(full.jobDir, idx), JSON.stringify(dispatch, null, 2), 'utf8');
  // 2026-12-03 用户定：bridge 派单时也落提示词快照到 trace（此前只有本地 worker 写 prompt 事件，
  // bridge 步骤在对话视图里没有「提示词注入工程」黑盒、断点续跑也拿不到 prompt 起点）。
  // dsh 侧执行器若自己也写 prompt 则以最后一条为准（resume parse 取最后），不会冲突。
  try {
    const tf = path.join(stepsDir(full.jobDir), idx + '.trace.jsonl');
    fs.mkdirSync(stepsDir(full.jobDir), { recursive: true });
    const existed = fs.existsSync(tf) && fs.statSync(tf).size > 0;
    if (existed) {
      fs.appendFileSync(tf, JSON.stringify({ ts: new Date().toISOString(), type: 'retry-marker', text: '── bridge 第 N 次派单（以上为上次尝试） ──' }) + '\n', 'utf8');
    }
    fs.appendFileSync(tf, JSON.stringify({
      ts: new Date().toISOString(), type: 'prompt', via: 'bridge',
      system: dispatch.promptSystem, user: dispatch.promptUser,
    }) + '\n', 'utf8');
  } catch (e) {
    log && log({ type: 'warn', text: 'bridge trace prompt 快照写入失败（不影响派单）：' + (e.message || e) });
  }
  return dispatch;
}

export function clearDispatch(jobDir, idx) {
  try { fs.unlinkSync(dispatchPath(jobDir, idx)); } catch {}
}

// 列出待接单（供 /api/bridge/pending 与 dsh 侧轮询）
// 任务树为 <jobsDir>/<模块>/<任务id>（id 自带模块前缀），需递归一层
export function listPending(jobsDir) {
  const out = [];
  if (!fs.existsSync(jobsDir)) return out;
  const roots = [];
  for (const d of fs.readdirSync(jobsDir, { withFileTypes: true })) {
    if (!d.isDirectory()) continue;
    const sf = path.join(jobsDir, d.name, 'status.json');
    if (fs.existsSync(sf)) { roots.push(d.name); continue; }   // 兼容旧根级任务
    try {
      for (const d2 of fs.readdirSync(path.join(jobsDir, d.name), { withFileTypes: true })) {
        if (d2.isDirectory() && fs.existsSync(path.join(jobsDir, d.name, d2.name, 'status.json'))) {
          roots.push(d.name + '/' + d2.name);
        }
      }
    } catch {}
  }
  for (const rel of roots) {
    const jobDir = path.join(jobsDir, rel);
    const sf = path.join(jobDir, 'status.json');
    const task = readJsonCached(sf);
    if (!task) continue;
    if (task.status !== 'running' && task.status !== 'waiting') continue;
    for (const s of task.steps || []) {
      if (s.status !== 'dispatched') continue;
      const idx = task.steps.indexOf(s);
      let dispatch = null;
      try { dispatch = JSON.parse(fs.readFileSync(dispatchPath(jobDir, idx), 'utf8').replace(/^\uFEFF/, '')); } catch {}
      out.push({
        jobId: task.id, title: task.title, stepIndex: idx, stepKey: s.key, stepName: s.name,
        skill: s.skill || null, dispatchedAt: s.dispatchedAt || null,
        resultFile: resultPath(jobDir, idx),
        artifactsDir: path.join(jobDir, 'artifacts'),
        hasPrompt: !!dispatch,
        promptFile: dispatchPath(jobDir, idx),
      });
    }
  }
  return out;
}

export { dispatchDir, stepsDir };
