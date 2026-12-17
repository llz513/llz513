// server.mjs — 任务启动台后端 + 任务队列（http://127.0.0.1:18081）
// 点选 → 写入 queue/<id>.json（后台执行器认领）→ 看板看状态。
import { createServer } from 'node:http'
import { readFileSync, existsSync, readdirSync, writeFileSync, mkdirSync, unlinkSync, statSync , renameSync, rmdirSync, appendFileSync, copyFileSync } from 'node:fs'
import { execFile, spawn, spawnSync } from 'node:child_process'
import crypto from 'node:crypto'   // 2026-12-11：访问认证用（HMAC 签名）+ 密码 SHA256
import { fileURLToPath } from 'node:url'
import { dirname, join, extname, basename, resolve } from 'node:path'
import path from 'node:path'   // 2026-12-08：多处 path.join(…) 一直在用但从未导入，确认路由（route 决策插入开发步）一触发就 ReferenceError 崩进程
import fs from 'node:fs'       // 同上：shiftStepFiles 里的 fs.existsSync/readdirSync/renameSync 也一直在裸用
import { MODULES, STEPS, expandChain, buildDevSteps, buildReleaseSteps } from './modules.js'

import { createScheduler } from './engine/scheduler.mjs'
import { readProc, pidAlive, shiftStepFiles } from './engine/wproc.mjs'
import { createLLM } from './engine/llm.mjs'
import { TOOL_DEFS } from './engine/tools.mjs'
import { createPool } from './engine/llmpool.mjs'
import { probeBalance, patchState, allStates, deriveStatus, probeAll } from './engine/modelstate.mjs'
import { search as kbSearch, loadIndex, KB_DIR } from './engine/kb.mjs'
import { ROOT, P, JOBS as JOBS_DIR, SKILLS as SKILLS_DIR, AGENT_SKILLS, HOME, which } from './engine/paths.mjs'

// ---- 读 DeepSeek API key（环境变量优先，其次 credentials.yaml refs）----
function readApiKey() {
  if (process.env.DEEPSEEK_API_KEY) return process.env.DEEPSEEK_API_KEY;
  try {
    const y = readFileSync(join(HOME, '.dsh', '.credentials.yaml'), 'utf8');
    const m = y.match(/DEEPSEEK_API_KEY:\s*(\S+)/);
    if (m) return m[1].replace(/['"]/g, '');
  } catch {}
  return null;
}

// 探测 Wireshark 安装路径（返回路径或 null）
function findWireshark() {
  const candidates = [
    'D:\\Wireshark\\Wireshark.exe',
    'C:\\Program Files\\Wireshark\\Wireshark.exe',
    'C:\\Program Files (x86)\\Wireshark\\Wireshark.exe',
    'E:\\Wireshark\\Wireshark.exe',
    'E:\\Program Files\\Wireshark\\Wireshark.exe',
    'D:\\Program Files\\Wireshark\\Wireshark.exe',
  ];
  for (const f of candidates) { try { if (existsSync(f)) return f; } catch {} }
  return null;
}

// 2026-12-11：长驻服务不能因为某个异步请求的 AbortError 直接退出（DPI 事件流拉取曾触发）
process.on('unhandledRejection', (e) => { try { console.warn('[unhandledRejection]', (e && e.message) || e) } catch {} })
const __dir = dirname(fileURLToPath(import.meta.url))
// ---- 项目内路径统一从 engine/paths.mjs 推导（2026-12-11：不再写死盘符，整套目录可搬移）----
// 2026-12-15 修（合并相对化后情报监听空了）：daily-vuln-brief 的 watchd 守护进程是历史部署，
// 实际跑在 E:\AI\skills\daily-vuln-brief（心跳/pending 每分钟都在那边写），项目内同名目录
// 只是仓库拷贝（数据停在 12-04）。情报监听必须读活数据源：环境变量 DAILY_BRIEF_ROOT 可覆盖，
// 默认优先外部活目录，不存在才退回项目内。
const WROOT_DIR = (() => {
  if (process.env.DAILY_BRIEF_ROOT) return process.env.DAILY_BRIEF_ROOT
  const ext = 'E:\\AI\\skills\\daily-vuln-brief'
  try { if (existsSync(join(ext, 'watch', 'state', 'watchd-heartbeat.json'))) return ext } catch {}
  return P('skills', 'daily-vuln-brief')
})()
const WSTATE_DIR = join(WROOT_DIR, 'watch', 'state')
const PYTHON = process.env.LAUNCHER_PYTHON || which(['python', 'python3']) || 'python'
function isInside(target, root) {
  try {
    const a = resolve(String(target)).toLowerCase()
    const r = resolve(root).toLowerCase().replace(/[\\/]+$/, '')
    return a === r || a.startsWith(r + '\\') || a.startsWith(r + '/')
  } catch { return false }
}

// ===== DPI 工坊（2026-12-11）：对接外部 D:\test\DPI 的本地情报库与规则生成 =====
// 设计：不重写 DPI 逻辑，把它当作旁路服务（默认 127.0.0.1:8000），本项目只做入口与聚合。
// 服务没起时按需拉起（python main.py --webui）；路径/端口都可用环境变量覆盖。
const DPI_HOME = process.env.DPI_HOME || 'D:\\test\\DPI'
const DPI_URL = (process.env.DPI_URL || 'http://127.0.0.1:8000').replace(/\/+$/, '')
const DPI_PY = process.env.DPI_PYTHON || join(DPI_HOME, '.venv', 'Scripts', 'python.exe')
const dpiTasks = new Map()   // taskId -> { seq, logs:[], task }
const DPI_VERIFY_SCRIPT = join(__dir, 'scripts', 'dpi_ruleverify_all.py')
const DPI_VERIFY_OUT = P('tmp', 'dpi-dsm')
const dpiVerifyJobs = new Map()   // id -> { id, cve, status, logs, exit, outDir, report, files }
function listVerifyFiles(dir) {
  const out = []
  const walk = (d, depth) => {
    if (depth > 3) return
    let ents = []
    try { ents = readdirSync(d, { withFileTypes: true }) } catch { return }
    for (const e of ents) {
      const fp = join(d, e.name)
      if (e.isDirectory()) { walk(fp, depth + 1); continue }
      if (!/\.(png|md|json|log|txt|xml)$/i.test(e.name)) continue
      try { out.push({ name: e.name, path: fp, size: statSync(fp).size }) } catch {}
    }
  }
  walk(dir, 0)
  return out.sort((x, y) => x.name.localeCompare(y.name))
}
function findPcapForCve(cve) {
  const roots = [P('任务')]
  const hit = []
  const walk = (d, depth) => {
    if (depth > 6 || hit.length > 3) return
    let ents = []
    try { ents = readdirSync(d, { withFileTypes: true }) } catch { return }
    for (const e of ents) {
      const fp = join(d, e.name)
      if (e.isDirectory()) { walk(fp, depth + 1); continue }
      if (!/^attack\.pcap$/i.test(e.name)) continue
      if (!fp.toLowerCase().includes(cve.toLowerCase())) continue
      try { hit.push({ path: fp, size: statSync(fp).size }) } catch {}
    }
  }
  for (const r of roots) walk(r, 0)
  return hit[0] || null
}
async function tcpReachable(host, port, timeoutMs = 1800) {
  const net = await import('node:net')
  return new Promise((resolve) => {
    const sock = net.connect({ host, port })
    const done = (v) => { try { sock.destroy() } catch {} ; resolve(v) }
    sock.setTimeout(timeoutMs)
    sock.once('connect', () => done(true))
    sock.once('timeout', () => done(false))
    sock.once('error', () => done(false))
  })
}

async function dpiRequest(path, opts = {}, timeoutMs = 120000) {
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(), timeoutMs)
  try {
    const r = await fetch(DPI_URL + path, { ...opts, signal: ctrl.signal })
    const text = await r.text()
    let json = null
    try { json = JSON.parse(text) } catch { /* 非 JSON（如 500 文本） */ }
    return { status: r.status, ok: r.ok, json, text }
  } finally { clearTimeout(timer) }
}
async function dpiUp() {
  try { const r = await dpiRequest('/api/config', { method: 'GET' }, 2500); return r.ok } catch { return false }
}
/** DPI 服务没起时按需拉起（静默后台），最多等 ~30s */
async function ensureDpi() {
  if (await dpiUp()) return true
  if (!existsSync(join(DPI_HOME, 'main.py'))) return false
  try {
    const port = (new URL(DPI_URL)).port || '8000'
    const py = existsSync(DPI_PY) ? DPI_PY : PYTHON
    const ch = spawn(py, ['main.py', '--webui', '--port', String(port)], {
      cwd: DPI_HOME, detached: true, stdio: 'ignore', windowsHide: true,
      env: { ...process.env, PYTHONIOENCODING: 'utf-8' },
    })
    ch.unref()
  } catch { return false }
  for (let i = 0; i < 40; i++) {
    await new Promise(r => setTimeout(r, 800))
    if (await dpiUp()) return true
  }
  return false
}

// ===== NVD 披露时间缓存（2026-12-03）=====
// pending.json 的采集结果里已有 nvd_published；这里补历史/KEV 行缺失的部分：
// 缓存 30 天有效；失败记 failedAt，7 天内不再重试，避免反复打 NVD（公共限速 5 次/30 秒）。
const CVE_META_DIR = join(__dir, 'state');
const CVE_META_FILE = join(CVE_META_DIR, 'cve-meta.json');

// 2026-12-04：《DS规则重点漏洞响应》基线（161 条业务认定重大）—— 情报页打 ⭐ 用。
// 只用于标注与筛选，不参与优先级计算。文件由 watch 侧维护，缺失时静默降级为空集。
const MAJOR_BASELINE_FILE = join(WROOT_DIR, 'watch', 'state', 'major-vuln-baseline.json');
let MAJOR_SET = null, MAJOR_SET_MT = 0;
function majorSet() {
  try {
    const st = statSync(MAJOR_BASELINE_FILE);
    const mt = st.mtimeMs || 0;
    if (MAJOR_SET && mt === MAJOR_SET_MT) return MAJOR_SET;
    const j = JSON.parse(readFileSync(MAJOR_BASELINE_FILE, 'utf8').replace(/^\uFEFF/, ''));
    MAJOR_SET = new Set((j.ids || []).map(x => String(x).toUpperCase()));
    MAJOR_SET_MT = mt;
    return MAJOR_SET;
  } catch { MAJOR_SET = MAJOR_SET || new Set(); return MAJOR_SET; }
}
let CVE_META = null, CVE_META_BUSY = false;
function cveMetaLoad() {
  if (CVE_META) return CVE_META;
  try { CVE_META = JSON.parse(readFileSync(CVE_META_FILE, 'utf8').replace(/^\uFEFF/, '')); }
  catch { CVE_META = {}; }
  return CVE_META;
}
function cveMetaSave() {
  try { mkdirSync(CVE_META_DIR, { recursive: true }); writeFileSync(CVE_META_FILE, JSON.stringify(CVE_META), 'utf8'); } catch {}
}
function cveMetaUsable(e) {
  if (!e) return false;
  const now = Date.now();
  // 2026-12-04：缓存加了 CVSS 维度 —— 老条目只有 published、没有 cvss 字段时强制重补一次
  if (e.cvss === undefined && e.published) return false;
  // 2026-12-07：NVD 常先发 CVE 后出分（vulnStatus=Received/Awaiting Analysis）。
  // 这类「有发布日期、没分数」的条目此前按 30 天缓存，出分后要等一个月才补上，
  // 情报页就一直挂「无评分」。改为 3 天重试一次，出分后最多 3 天补齐。
  if (e.published && e.cvss == null) return (now - (e.fetchedAt || 0)) < 3 * 86400000;
  if (e.published || e.cvss != null) return (now - (e.fetchedAt || 0)) < 30 * 86400000;
  return (now - (e.failedAt || 0)) < 7 * 86400000;            // 失败冷却期内直接跳过
}
/** 从 NVD metrics 里按 v40 → v31 → v30 → v2 取分数 */
function nvdPickCvss(metrics) {
  const M = metrics || {};
  for (const [k, ver] of [['cvssMetricV40', '4.0'], ['cvssMetricV31', '3.1'], ['cvssMetricV30', '3.0'], ['cvssMetricV2', '2.0']]) {
    const arr = M[k];
    if (Array.isArray(arr) && arr.length) {
      const d = (arr.find(x => x.type === 'Primary') || arr[0] || {}).cvssData || {};
      const s = Number(d.baseScore);
      if (Number.isFinite(s)) return { cvss: s, cvssVer: d.version || ver };
    }
  }
  return { cvss: null, cvssVer: '' };
}
/** 后台串行补 NVD（披露时间 + CVSS，不阻塞请求） */
function cveMetaBackfill(ids) {
  const cache = cveMetaLoad();
  const todo = [...new Set(ids)].filter(id => /^(CVE|AVE|CNVD|CNNVD|GHSA)-\d{4}/i.test(id) && !cveMetaUsable(cache[id]));
  if (!todo.length || CVE_META_BUSY) return todo.length;
  CVE_META_BUSY = true;
  (async () => {
    // 2026-12-04：一次多补些（252 条历史缺分），间隔仍守 NVD 公共限速 6.5s
    for (const id of todo.slice(0, 220)) {
      try {
        const u = 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + encodeURIComponent(id.toUpperCase());
        const r = await fetch(u, { headers: { 'User-Agent': 'launcher-intel/1.0' }, signal: AbortSignal.timeout(20000) });
        if (r.ok) {
          const j = await r.json();
          const cve = (((j.vulnerabilities || [])[0] || {}).cve) || {};
          const { cvss, cvssVer } = nvdPickCvss(cve.metrics);
          cache[id] = { published: cve.published || '', lastModified: cve.lastModified || '', status: cve.vulnStatus || '',
                        cvss, cvssVer, fetchedAt: Date.now() };
        } else cache[id] = { published: '', failedAt: Date.now(), httpStatus: r.status };
      } catch (e) { cache[id] = { published: '', failedAt: Date.now(), err: String(e.message || e).slice(0, 80) }; }
      cveMetaSave();
      await new Promise(res => setTimeout(res, 6500));       // NVD 公共限速
    }
    CVE_META_BUSY = false;
  })().catch(() => { CVE_META_BUSY = false; });
  return todo.length;
}

const PORT = Number(process.env.LAUNCHER_PORT) || 18081
const HOST = process.env.LAUNCHER_HOST || '0.0.0.0'
const QUEUE = process.env.LAUNCHER_QUEUE || join(__dir, 'queue')
const JOBS = JOBS_DIR   // 默认 <项目根>\任务，可用 LAUNCHER_JOBS 覆盖（见 engine/paths.mjs）
mkdirSync(QUEUE, { recursive: true })
mkdirSync(JOBS, { recursive: true })

// TIP API Key 兜底（2026-11-24）：DSH 宿主进程早于用户级环境变量设置时整棵进程树都没有该变量，
// 导致 worker 报「无 API Key」。env 缺失时从 launcher/ti-key.txt 兜底注入，子进程全部继承。
if (!process.env.ASIAINFO_TI_API_KEY) {
  try {
    const k = readFileSync(join(__dir, 'ti-key.txt'), 'utf8').trim();
    if (k) { process.env.ASIAINFO_TI_API_KEY = k; console.log('[tip] ASIAINFO_TI_API_KEY 已从 ti-key.txt 注入'); }
  } catch {}
}

// ---- 独立 agent 运行时（调度器 + SSE 事件总线）----
const API_KEY = readApiKey();
// ---- 构建 LLM 客户端：models.json 存在则启用多模型池（llmpool），否则退回单模型 ----
function buildLLM() {
  try {
    const mf = join(__dir, 'models.json');
    if (existsSync(mf)) {
      const conf = JSON.parse(readFileSync(mf, 'utf8').replace(/^\uFEFF/, ''));
      const profiles = (conf.profiles || []).filter(p => p && p.model).map(p => ({ ...p, apiKey: p.apiKey || API_KEY }));
      if (profiles.length) {
        console.log(`[llmpool] 启用多模型池（${profiles.length} 个）：${profiles.map(p => `${p.name}[${p.tier || 'std'} p${p.priority}]`).join(' → ')}`);
        // 2026-12-03：把真实调用的成功/失败回写到 models-state.json
  // （之前只靠「测试连接」记录，worker 真跑时撞上的 402/429 完全不进状态，前端永远显示可用）
  return createPool({
    profiles,
    onEvent: (e) => {
      try {
        if (e.type === 'llm-success') {
          patchState(e.profile, { lastRealOk: true, lastRealAt: new Date().toISOString(), lastRealErr: '', lastRealModel: e.model });
        } else if (e.type === 'llm-failover') {
          patchState(e.profile, { lastRealOk: false, lastRealAt: new Date().toISOString(), lastRealErr: String(e.error || '').slice(0, 200) });
        }
      } catch {}
    },
  });
      }
    }
  } catch (e) { console.warn('[llmpool] models.json 加载失败，退回单模型:', e.message); }
  return createLLM({ apiKey: API_KEY, model: 'deepseek-reasoner' });
}

// 原子写 status.json（tmp+rename，防撕裂读）——模块顶层定义，createTask 与 handler 共用

// 2026-12-02：插入开发步骤前，把已存在的 per-step 文件整体后移，避免 result/trace/usage/dispatch 索引错位
// 2026-12-15：实现挪到 engine/wproc.mjs（scheduler 的自检补跑插入也要用，且补上 _workers/ 与 artifacts/ 后移）

function writeJsonAtomic(p, obj) {
  const tmp = p + '.tmp';
  writeFileSync(tmp, JSON.stringify(obj, null, 2), 'utf8');
  renameSync(tmp, p);
}

// 2026-12-01：status.json 读缓存（mtime+size 未变就直接复用解析结果）。
// /api/jobs、/api/jobs2、bridge/pending 都是全量遍历任务目录的高频接口，
// 任务数上来后每次请求重解析全部 JSON 是看板卡顿主因之一。writeJsonAtomic 走 rename，mtime 必变，缓存安全。
const __jsonCache = new Map();   // path -> { mtimeMs, size, value }
function readJsonCached(p) {
  try {
    const st = statSync(p);
    const c = __jsonCache.get(p);
    if (c && c.mtimeMs === st.mtimeMs && c.size === st.size) return c.value;
    const v = JSON.parse(readFileSync(p, 'utf8').replace(/^\uFEFF/, ''));
    if (__jsonCache.size > 5000) __jsonCache.clear();   // 兜底防膨胀
    __jsonCache.set(p, { mtimeMs: st.mtimeMs, size: st.size, value: v });
    return v;
  } catch { return undefined; }
}

// 侧聊在途请求登记（2026-12-02，对齐 ARTEX：同一线程同一时刻只允许一个在答，全局最多 4 个）
const chatInflight = new Map();   // '<jobId>|<stepKey>' -> startedAt

// 全量任务读取（/api/jobs2、/api/stats 共用：两级目录 + 旧根级兼容）
// 2026-12-07 用户定：研判任务不进看板/启动页 —— 研判只做情报侧的后台动作，
// 结论在情报页看报告，不占任务看板的版面和人工确认动作。
const HIDDEN_MOD_NAMES = new Set(['单编号研判（自动）']);
function isHiddenJob(o) {
  if (!o) return false;
  const mn = String(o.moduleName || o.module || '');
  if (HIDDEN_MOD_NAMES.has(mn)) return true;
  return String(o.id || '').startsWith('单编号研判（自动）/');
}
function readAllJobs() {
  const out = [];
  try {
    for (const d of readdirSync(JOBS, { withFileTypes: true })) {
      if (!d.isDirectory()) continue;
      if (HIDDEN_MOD_NAMES.has(d.name)) continue;       // 整个隐藏模块目录直接跳过
      const sf = join(JOBS, d.name, 'status.json');
      if (existsSync(sf)) { const o = readJsonCached(sf); if (o && !isHiddenJob(o)) out.push(o); continue; }
      let subs = [];
      try { subs = readdirSync(join(JOBS, d.name), { withFileTypes: true }); } catch { continue; }
      for (const d2 of subs) if (d2.isDirectory()) { const o = readJsonCached(join(JOBS, d.name, d2.name, 'status.json')); if (o && !isHiddenJob(o)) out.push(o); }
    }
  } catch {}
  return out;
}
function dayKeyOf(iso) {
  const d = new Date(iso || 0);
  if (isNaN(d.getTime())) return '';
  return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
}
// 2026-12-17：仪表盘「披露→规则最快」由静态快照改为实时计算（原读 state/value-stats.json，永不刷新）
// 披露时间以 NVD Published Date 为准（launcher/state/cve-meta.json 的 published，NVD API 原值）；缺失时回退任务情报
const RULE_PROD_STEP_KEYS = ['dpi_rulegen', 'dpi_rulecreate', 'dpi_create', 'scan_build'];
const DISCLOSED_KEYS = ['published', 'publish_time', 'disclosed_at'];
function taskDisclosedMs(job) {
  const cve = String((job && job.params && (job.params.id || job.params.cve)) || '').trim();
  if (!cve) return 0;
  // ① NVD Published Date 优先
  try {
    const meta = readJsonCached(join(ROOT, 'launcher', 'state', 'cve-meta.json'));
    const pub = meta && meta[cve] && meta[cve].published;
    if (typeof pub === 'string' && /^\d{4}-\d{2}-\d{2}/.test(pub)) {
      const t = Date.parse(pub);
      if (t) return t;
    }
  } catch {}
  // ② 回退：任务自己的研判情报（published / publish_time / disclosed_at）
  const dir = join(JOBS, ...String(job.id || '').split('/'));
  for (const sub of ['01-judge', '01-judge1']) {
    try {
      const o = readJsonCached(join(dir, 'artifacts', sub, 'intel.json'));
      if (o) for (const k of DISCLOSED_KEYS) {
        const v = o[k];
        if (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}/.test(v)) {
          const t = Date.parse(v);
          if (t) return t;
        }
      }
    } catch {}
  }
  return 0;
}
function computeFastestDisclosureRule(jobs) {
  let best = null;
  for (const j of (jobs || [])) {
    if (j.status !== 'done') continue;
    const pubMs = taskDisclosedMs(j);
    if (!pubMs) continue;
    let ruleMs = 0;
    for (const s of (j.steps || [])) {
      if (!RULE_PROD_STEP_KEYS.includes(s.key) || !s.completedAt) continue;
      const t = Date.parse(s.completedAt);
      if (t && (!ruleMs || t < ruleMs)) ruleMs = t;
    }
    if (!ruleMs) continue;
    const hours = (ruleMs - pubMs) / 3600000;
    if (!(hours >= 0) || !isFinite(hours)) continue;
    const cve = String((j.params && j.params.id) || '');
    if (!best || hours < best.hours) best = { cve, hours: +hours.toFixed(2), date: dayKeyOf(new Date(pubMs).toISOString()) };
  }
  return best;
}
// 侧聊线程扫描（/api/stats 汇总 + /api/chats 列表共用）
function scanChatThreads(limit = 500) {
  const out = [];
  try {
    for (const d of readdirSync(JOBS, { withFileTypes: true })) {
      if (!d.isDirectory()) continue;
      const base = join(JOBS, d.name);
      const dirs = [];
      if (existsSync(join(base, 'status.json'))) dirs.push({ rel: d.name, dir: base });
      else {
        let subs = [];
        try { subs = readdirSync(base, { withFileTypes: true }); } catch { continue; }
        for (const d2 of subs) if (d2.isDirectory()) dirs.push({ rel: d.name + '/' + d2.name, dir: join(base, d2.name) });
      }
      for (const { rel, dir } of dirs) {
        let files = [];
        try { files = readdirSync(dir).filter(f => /^chat-.+\.jsonl$/.test(f)); } catch { continue; }
        for (const f of files) {
          const p = join(dir, f);
          let msgs = 0, userMsgs = 0, lastTs = '', preview = '', mtime = 0;
          try {
            const lines = readFileSync(p, 'utf8').split('\n').filter(Boolean);
            let lastUser = null, lastBot = null;
            for (const l of lines) {
              let o; try { o = JSON.parse(l); } catch { continue; }
              if (o.role !== 'user' && o.role !== 'assistant') continue;
              msgs++;
              if (o.role === 'user') { userMsgs++; lastUser = o; } else lastBot = o;   // userMsgs = 我插队注入的次数
              if (o.ts) lastTs = o.ts;
            }
            preview = String((lastUser && lastUser.text) || (lastBot && lastBot.text) || '').slice(0, 90);
            mtime = statSync(p).mtimeMs;
          } catch {}
          if (msgs) out.push({ job: rel, step: f.replace(/^chat-/, '').replace(/\.jsonl$/, ''), msgs, userMsgs, lastTs, preview, mtime });
        }
      }
    }
  } catch {}
  out.sort((a, b) => (b.mtime || 0) - (a.mtime || 0));
  return out.slice(0, limit);
}

// 2026-12-08 修（根因）：settleWait 原先只定义在「步骤回报」那条路由的闭包里，
// 人工确认（/api/confirm）里也调它 → ReferenceError 直接把整个进程打挂，
// 前端只看到「操作失败」，后台服务已经死了。这里提到模块级，入参 job/step。
function settleWaitOf(job, step) {
  try {
    const ws = Date.parse(step.waitStartedAt || '');
    if (!ws) return;
    const delta = Math.max(0, Date.now() - ws);
    job.waitMs = (job.waitMs || 0) + delta;
    step.waitMs = (step.waitMs || 0) + delta;
    delete step.waitStartedAt;
  } catch {}
}

// 2026-12-08 用户定：一个编号只要研判过，任何来源的应急任务都不再重跑研判流程，
// 但「显示研判报告」这一步保留 —— 建单时把既有 verdict/报告挂到 judge 步上。
function findJudgeArtifacts(cve) {
  const id = String(cve || '').trim().toUpperCase();
  if (!/^[A-Z]+-\d{4}-\d{3,}/.test(id)) return null;
  const ROOTS = [JOBS];
  for (const root of ROOTS) {
    const modDir = join(root, '单编号研判（自动）');
    if (!existsSync(modDir)) continue;
    let dirs = [];
    try { dirs = readdirSync(modDir, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name); } catch { continue; }
    const hits = dirs.filter(d => d.toUpperCase().startsWith(id)).sort().reverse();
    for (const h of hits) {
      const tdir = join(modDir, h);
      let artDirs = [];
      try { artDirs = readdirSync(join(tdir, 'artifacts'), { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name); } catch {}
      for (const ad of artDirs) {
        const base = join(tdir, 'artifacts', ad);
        const vp = join(base, 'verdict.json');
        if (!existsSync(vp)) continue;
        const rp = join(base, '研判报告.md');
        let v = null;
        try { v = JSON.parse(readFileSync(vp, 'utf8').replace(/^\uFEFF/, '')); } catch {}
        return {
          taskId: '单编号研判（自动）/' + h,
          verdictPath: vp,
          reportPath: existsSync(rp) ? rp : '',
          verdict: (v && v.verdict) || v || {},
        };
      }
    }
  }
  return null;
}

// 任务创建（/start2 与 scheduler 的 fork 子任务共用同一入口，2026-11-24 fork 并发引入）
function createTask(modId, chainId, params, gates = {}, extra = {}) {
  const mod = MODULES.find(m => m.id === modId);
  const chain = mod && mod.chains.find(c => c.id === chainId);
  if (!mod || !chain) return { ok: false, err: '模块或链路不存在' };
  const steps = expandChain(chain).map((s) => ({
    key: s.key, name: s.name, skill: s.skill, artifact: s.artifact,
    gate: gates[s.key] !== undefined ? !!gates[s.key] : !!s.gate,
    optional: !!s.optional, status: 'todo', artifacts: [],
    ...(s.output ? { output: s.output } : {}),
    ...(s.select ? { select: true } : {}),
    ...(s.options ? { options: s.options, multi: !!s.multi } : {}),
  }));
  const base = nextId();
  const slug = slugify(params.id || params.title || (params.doc || '').split('/').pop() || params.line);
  // 2026-12-01 修：模块名含 / 或 \ 时，id 会产生三级以上嵌套目录，
  // listActive/listPending 只递归两层 → 任务永远不被调度（KEV/满分漏洞日更 曾因此卡死）。
  // 模块名作为目录前缀必须净化；任务 slug 已由 slugify 处理。
  const modDir = String(mod.name || modId).replace(/[\/:*?"<>|]/g, '-');
  const id = modDir + '/' + (slug ? slug + '_' + base : base);
  // 标题（2026-11-25 改）：避免出现「xxx · 任务」这种无信息标题
  const d = new Date();
  const stamp = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  let title;
  if (modId === 'dpi-release') {
    title = `DPI 发版 · ${stamp}`;   // 读表后会补成「DPI 发版 · <发版日期> · N 个漏洞」
  } else {
    const tail = params.id || params.title || (params.doc || '').split('/').pop() || params.line || '';
    title = tail ? `${mod.name} · ${tail}` : mod.name;
  }
  const job = { id, module: modId, moduleName: mod.name, chain: chainId, chainName: chain.name, icon: mod.icon, title, params, steps, status: 'running', createdAt: new Date().toISOString(), startedAt: new Date().toISOString() };
  // 2026-12-07 组合任务（用户定）：family = 同源缺陷族（多 CVE 一条规则族）；chain = 漏洞链（按环拆判据）
  // 链路/步骤不变，只在产物层与展示层分化；worker 由 buildUserPrompt 的「组合任务关系」块约束。
  if (extra.relation && extra.relation !== 'single') {
    job.relation = extra.relation;                       // family | chain
    job.cves = Array.isArray(extra.cves) ? extra.cves : [];
    if (extra.family) job.family = extra.family;         // {product, cwe, entries:[{cve,handler,param,role?}]}
    if (extra.chainMeta) job.chainMeta = extra.chainMeta; // {rings:[{seq,role,judge,note?}]}
    if (extra.relation === 'family' && job.cves.length > 1) {
      job.title = `${mod.name} · ${job.cves[0]} 等 ${job.cves.length} 条（同源缺陷族）`;
    } else if (extra.relation === 'chain') {
      const rings = (extra.chainMeta && extra.chainMeta.rings) || [];
      job.title = `${mod.name} · ${job.cves[0] || params.id}（漏洞链${rings.length ? '·' + rings.length + ' 环' : ''}）`;
    }
  }
  if (extra.autoDecide) job.autoDecide = true;
  if (extra.forceFork) job.forceFork = true;
  if (extra.parent) job.parent = extra.parent;
  if (extra.preArtifacts) job.preArtifacts = extra.preArtifacts;

  // 2026-12-08 用户定：应急任务（情报来的 / 手动起的都一样）只要该编号已研判过，
  // 就不再重跑研判流程；但「显示研判报告」这一步保留，把既有结论直接挂上去。
  if (modId === 'emergency') {
    const jn = findJudgeArtifacts(params.id);
    const js = steps.find(s => s.key === 'judge');
    if (jn && js) {
      // 2026-12-08：原有研判产物在 E:\AI\任务 下，/api/artifact 只放行 E:\AI-应急响应，
      // 直接引用会「打不开」——复制进本任务 artifacts/01-judge/，任务自包含。
      const localDir = join(JOBS, id, 'artifacts', '01-judge');
      const arts = [];
      try {
        mkdirSync(localDir, { recursive: true });
        if (jn.reportPath) {
          const dst = join(localDir, '研判报告.md');
          copyFileSync(jn.reportPath, dst);
          arts.push({ name: '研判报告.md', path: dst, reuseFrom: jn.taskId });
        }
        if (jn.verdictPath) {
          const dst = join(localDir, 'verdict.json');
          copyFileSync(jn.verdictPath, dst);
        }
        // intel.json 带上，POC 链接（exploit.poc_list）才能继续用
        const srcIntel = join(dirname(jn.verdictPath), 'intel.json');
        if (existsSync(srcIntel)) copyFileSync(srcIntel, join(localDir, 'intel.json'));
      } catch { /* 复制失败时不阻塞建单 */ }
      js.status = 'done';
      js.skipped = true;
      js.skipReason = '该编号已研判，复用既有结论，未重复执行研判流程';
      js.note = `复用 ${jn.taskId} 的研判结论（优先级 ${jn.verdict?.priority || '-'}）`;
      js.dirName = '01-judge';
      js.artifacts = arts;                       // 只挂研判报告，verdict 不进展示
      js.reuseFrom = jn.taskId;
      js.completedAt = new Date().toISOString();
      js.finishedAt = js.completedAt;
      job.preArtifacts = [...(job.preArtifacts || []), ...arts,
        ...(existsSync(join(localDir, 'verdict.json')) ? [{ name: 'verdict.json', path: join(localDir, 'verdict.json') }] : [])];
      job.judgeReused = { from: jn.taskId, at: js.completedAt };
    }
  }
  mkdirSync(join(JOBS, id), { recursive: true });
  writeJsonAtomic(join(JOBS, id, 'status.json'), job);
  return { ok: true, id, title, autoDecide: !!extra.autoDecide };
}

const llmInst = API_KEY ? buildLLM() : null;
const scheduler = API_KEY ? createScheduler({
  jobsDir: JOBS,
  apiKey: API_KEY,
  llm: llmInst,
  bypassFile: join(__dir, 'bypass.json'),
  launcherRoot: __dir,
  maxConcurrent: Number(process.env.DSH_MAX_CONCURRENT || 5),   // 2026-11-26 用户定：并发 5
  hooks: {
    // fork 并发：route 自动决策多选时，拆成并发子任务（dpi-rule / vulscan-script 各自独立任务并行跑）
    spawnTask: (o) => createTask(o.module, o.chain, o.params, o.gates || {}, o),
    // select 步：从上游 rel_fetch 的结果/产物读候选，填进步骤 options（2026-11-25）
    fillSelectOptions(task, idx) {
      const st = task.steps && task.steps[idx];
      if (!st || !st.select) return;
      const base = path.join(JOBS, task.id);
      let opts = null;
      // 1) 上游步骤 result.json 里的 options
      try {
        const stepsDir = path.join(base, 'steps');
        for (const f of readdirSync(stepsDir)) {
          if (!/^\d+\.result\.json$/.test(f)) continue;
          try {
            const j = JSON.parse(readFileSync(path.join(stepsDir, f), 'utf8'));
            const o = j.options || (j.result && j.result.options);
            if (Array.isArray(o) && o.length) { opts = o; break; }
          } catch {}
        }
      } catch {}
      // 2) artifacts 里的 batch-manifest.json
      if (!opts) {
        try {
          const artRoot = path.join(base, 'artifacts');
          for (const d of readdirSync(artRoot)) {
            const p2 = path.join(artRoot, d, 'batch-manifest.json');
            if (!existsSync(p2)) continue;
            const mf = JSON.parse(readFileSync(p2, 'utf8'));
            const rows = mf.rows || mf.items || [];
            opts = rows.map(r => ({ cve: r.cve, hasPcap: !!r.hasPcap, note: r.note || '' }));
            break;
          }
        } catch {}
      }
      if (Array.isArray(opts) && opts.length) {
        st.options = opts.map(o => ({
          value: o.cve, label: o.cve,
          hasPcap: !!o.hasPcap, note: o.note || '',
        }));
        st.note = '共 ' + st.options.length + ' 个漏洞待勾选（' + st.options.filter(o => o.hasPcap).length + ' 个已有真实流量）';
      }
    },
  },
}) : null;
if (scheduler) {
  // pool 的 failover 事件接到 SSE（看板能看到 402→切换 的过程）
  if (llmInst && llmInst.setOnEvent) llmInst.setOnEvent(ev => scheduler.bus.emit('log', { taskId: '-', ts: new Date().toISOString(), ...ev }));
  scheduler.start(3000);
  console.log('[engine] agent 运行时已启动（调度间隔 3s）');
} else {
  console.warn('[engine] 未找到 DEEPSEEK_API_KEY，agent 运行时未启动（任务需手动推进）');
}

const ID_RE = /^(CVE|AVE|CNVD|CNNVD|GHSA)-\d{4,}[-\d]*$/i
const URL_RE = /^https?:\/\/\S+$/i

const TASKS = [
  {
    id: 'emergency', icon: '🚨', name: '应急响应', desc: '全流水线：情报→研判→G0→规则→验证→输出',
    fields: [{ k: 'id', label: '漏洞编号', ph: 'CVE-2025-XXXXX / AVE-XXXX', required: true, kind: 'id' }],
    build: p => `应急 ${p.id}`
  },
  {
    id: 'judge', icon: '🔍', name: '只研判', desc: '出研判报告：能否加规则 / P0-P3 优先级',
    fields: [{ k: 'id', label: '漏洞编号', ph: 'CVE-2025-XXXXX', required: true, kind: 'id' }],
    build: p => `研判 ${p.id}，出研判报告`
  },
  {
    id: 'release', icon: '📦', name: '规则库发版', desc: '6 产品线例行发版（全量一轮出，公司圈确认后覆盖）',
    fields: [{ k: 'line', label: '产品线', required: true, kind: 'select',
      options: ['虚拟补丁', '漏洞扫描', 'Webshell', 'IOA', '系统漏洞', '容器安全'] }],
    build: p => `${p.line}开始发版`
  },
  {
    id: 'brief', icon: '📅', name: '今日巡检', desc: '每日漏洞简报：增量情报 + 建议动作',
    fields: [], build: () => '今日漏洞'
  },
  {
    id: 'weekly-work', icon: '📝', name: '工作周报', desc: '本周工作周报条目（追加到周报记录）',
    fields: [{ k: 'link', label: '周报记录链接（可空）', ph: 'https://asiainfo.feishu.cn/wiki/...', kind: 'url' }],
    build: p => p.link ? `写周报，周报记录：${p.link}` : '写本周周报'
  },
  {
    id: 'dpi-rule', icon: '🛠', name: 'DPI 规则', desc: '根因分析→POC→写规则→校验→出 XML+pcap',
    fields: [{ k: 'id', label: '漏洞编号', ph: 'CVE-2025-XXXXX', required: true, kind: 'id' }],
    build: p => `给 ${p.id} 写 DPI 规则`
  },
  {
    id: 'vulscan-script', icon: '🧪', name: '扫描脚本', desc: 'P1-P6：版本矩阵→部署→脚本→验证',
    fields: [{ k: 'id', label: '漏洞编号', ph: 'CVE-2025-XXXXX', required: true, kind: 'id' }],
    build: p => `给 ${p.id} 写漏洞扫描脚本`
  },
  {
    id: 'vul-verify', icon: '🔬', name: '复现验证', desc: 'S0-S5：搭环境→PoC→取证→归档',
    fields: [
      { k: 'id', label: '漏洞编号', ph: 'CVE-2025-XXXXX', required: true, kind: 'id' },
      { k: 'env', label: '环境', ph: '靶机 IP:端口 + 凭证，或「本地起环境」', required: true }
    ],
    build: p => `${p.id} 复现验证，环境：${p.env}`
  },
  {
    id: 'top10-sync', icon: '📊', name: '研判落表', desc: 'TOP10 研判结果写入「漏洞覆盖情况」',
    fields: [
      { k: 'doc', label: '周报文档链接', ph: 'https://asiainfo.feishu.cn/docx/...', required: true, kind: 'url' },
      { k: 'base', label: 'Base 链接（可空）', ph: 'https://asiainfo.feishu.cn/wiki/...', kind: 'url' }
    ],
    build: p => `研判 TOP10 并落表：周报 ${p.doc}${p.base ? '，表 ' + p.base : ''}`
  },
  {
    id: 'subscribe', icon: '📣', name: '订阅号发文', desc: '封面生成→校验→无头建草稿→截图',
    fields: [{ k: 'doc', label: '主通告文档链接', ph: 'https://asiainfo.feishu.cn/docx/...', required: true, kind: 'url' }],
    build: p => `订阅号开始发版，文档：${p.doc}`
  },
  {
    id: 'open-dashboard', icon: '🖥', name: '作战指挥台', desc: '流水线全景 + 任务看板（本地打开）',
    fields: [], action: 'open', target: P('skills', 'emergency-vuln-response', 'dashboard', 'dashboard.html')
  },
  {
    id: 'open-mermaid', icon: '🗺', name: '流程图集', desc: 'Mermaid 三张图（贴飞书文档用）',
    fields: [], action: 'open', target: P('skills', 'emergency-vuln-response', 'dashboard', 'mermaid-图集.md')
  }
]

function validate(task, params) {
  for (const f of task.fields || []) {
    const v = (params[f.k] || '').trim()
    if (f.required && !v) return `缺少必填项：${f.label}`
    if (!v) continue
    if (f.kind === 'id' && !ID_RE.test(v)) return `${f.label} 格式不对：${v}`
    if (f.kind === 'url' && !URL_RE.test(v)) return `${f.label} 不是有效链接`
    if (f.kind === 'select' && !f.options.includes(v)) return `${f.label} 取值无效`
    if (v.length > 500) return `${f.label} 过长`
  }
  return null
}

const SUBLIME_PATHS = [
  'D:\\Sublime Text\\sublime_text.exe',
  'C:\\Program Files\\Sublime Text\\sublime_text.exe',
  'C:\\Program Files (x86)\\Sublime Text\\sublime_text.exe',
]
const SUBLIME_EXTS = ['py', 'sh', 'ps1', 'bat', 'cmd', 'js', 'mjs', 'ts', 'rulexml', 'xml', 'yaml', 'yml', 'conf', 'ini', 'txt']

function findSublime() {
  for (const f of SUBLIME_PATHS) { try { if (existsSync(f)) return f } catch {} }
  return null
}

function openPath(p) {
  if (!existsSync(p)) return { ok: false, err: '文件不存在：' + p }
  const ext = String(p).split('.').pop().toLowerCase()
  if ((ext === 'pcap' || ext === 'pcapng')) {
    // pcap 默认用 Wireshark 打开（找到 Wireshark 就直启，不依赖文件关联）
    const ws = findWireshark()
    if (ws) { spawn(ws, [p], { detached: true, windowsHide: true }).unref(); return { ok: true, opened: p, via: 'wireshark' } }
  }
  if (SUBLIME_EXTS.includes(ext)) {
    // 脚本/规则类默认用 Sublime 打开
    const sb = findSublime()
    if (sb) { spawn(sb, [p], { detached: true, windowsHide: true }).unref(); return { ok: true, opened: p, via: 'sublime' } }
  }
  spawn('cmd.exe', ['/c', 'start', '', p], { detached: true, windowsHide: true }).unref()
  return { ok: true, opened: p }
}

function copyToClipboard(text) {
  return new Promise(resolve => {
    execFile('powershell.exe', ['-NoLogo', '-NoProfile', '-Command', 'Set-Clipboard -Value $args[0]', text],
      { timeout: 10000, windowsHide: true }, () => resolve())
  })
}

// 清掉某步骤的执行残留（重试/恢复时用，避免旧结果被当成新结果合并）
function clearStepFiles(jobId, idx) {
  try { unlinkSync(join(JOBS, jobId, 'steps', `${idx}.result.json`)) } catch {}
  try { unlinkSync(join(JOBS, jobId, 'dispatch', `${idx}.json`)) } catch {}
}

function nextId() {
  const t = new Date()
  const pad = n => String(n).padStart(2, '0')
  return `${t.getFullYear()}${pad(t.getMonth() + 1)}${pad(t.getDate())}-${pad(t.getHours())}${pad(t.getMinutes())}${pad(t.getSeconds())}-${Math.random().toString(36).slice(2, 6)}`
}

// 任务目录可读化：<id>_<slug>，slug 取漏洞编号/标题，便于按名字定位（ id 即目录名，全链路一致 ）
function slugify(raw) {
  return String(raw || '')
    .replace(/[\\/:*?"<>|\s]+/g, '-')
    .replace(/[^\w\u4e00-\u9fa5-]/g, '')
    .replace(/-{2,}/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40)
}

const server = createServer(async (req, res) => {
  const u = new URL(req.url, `http://${HOST}:${PORT}`)
  const send = (code, obj, type = 'application/json; charset=utf-8') => {
    res.writeHead(code, { 'Content-Type': type })
    res.end(typeof obj === 'string' ? obj : JSON.stringify(obj))
  }
  const readBody = (limit = 4 * 1024 * 1024) => new Promise(resolve => {
    const chunks = []
    let size = 0
    req.on('data', c => { chunks.push(c); size += c.length; if (size > limit) { try { req.destroy() } catch {} } })
    req.on('end', () => {
      try { resolve(Buffer.concat(chunks).toString('utf8')) } catch { resolve('') }
    })
    req.on('error', () => resolve(''))
  })
  const bridgeCfg = () => {
    try { const o = JSON.parse(readFileSync(join(__dir, 'bridge.json'), 'utf8').replace(/^\uFEFF/, '')); return { enabled: o.enabled !== false, timeoutMs: Number(o.timeoutMs) || 20 * 60000 } }
    catch { return { enabled: true, timeoutMs: 20 * 60000 } }
  }

  // ==================== 访问认证（2026-12-11）====================
  // 配置：launcher/auth.json；登录页：launcher/login.html
  // 会话：HttpOnly Cookie + HMAC 签名（无状态，重启不失效）
  const AUTH = (() => {
    try {
      const p = join(__dir, 'auth.json')
      if (!existsSync(p)) return { enabled: false }
      const o = JSON.parse(readFileSync(p, 'utf8').replace(/^\uFEFF/, ''))
      return {
        enabled: o.enabled !== false,
        user: String(o.user || ''),
        salt: String(o.salt || ''),
        passwordHash: String(o.passwordHash || ''),
        secret: String(o.secret || ''),
        days: Math.max(1, Number(o.sessionDays) || 7),
      }
    } catch { return { enabled: false } }
  })()

  if (AUTH.enabled && AUTH.secret && AUTH.passwordHash) {
    const CK = 'dsh_auth'
    const hashPass = (pw) => crypto.createHash('sha256').update(AUTH.salt + String(pw)).digest('hex')
    const sign = (v) => crypto.createHmac('sha256', AUTH.secret).update(String(v)).digest('hex').slice(0, 32)
    const mkToken = (days) => { const exp = Date.now() + days * 86400000; return exp + '.' + sign(exp) }
    const okToken = (tk) => {
      const parts = String(tk || '').split('.')
      if (parts.length !== 2) return false
      const [exp, sig] = parts
      if (!/^\d{9,}$/.test(exp)) return false
      if (Date.now() > Number(exp)) return false
      return sign(exp) === sig
    }
    const cookieOf = (h) => {
      const out = {}
      String(h || '').split(';').forEach(s => {
        const i = s.indexOf('=')
        if (i > 0) out[s.slice(0, i).trim()] = decodeURIComponent(s.slice(i + 1).trim())
      })
      return out
    }
    const LOGIN_FILE = join(__dir, 'login.html')
    const sendLogin = (code, extra) => {
      try {
        const html = readFileSync(LOGIN_FILE, 'utf8')
        res.writeHead(code, Object.assign({ 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }, extra || {}))
        return res.end(html)
      } catch {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' })
        return res.end('login.html 读取失败')
      }
    }

    // 登录 / 登出
    if (u.pathname === '/login') {
      if (req.method === 'POST') {
        const body = await readBody(1 << 20)
        const p = new URLSearchParams(body)
        const uu = String(p.get('user') || '').trim()
        const pp = String(p.get('password') || '')
        const remember = p.get('remember') === '1'
        if (uu === AUTH.user && hashPass(pp) === AUTH.passwordHash) {
          const days = remember ? AUTH.days : 1
          res.writeHead(302, {
            'Set-Cookie': `${CK}=${encodeURIComponent(mkToken(days))}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${days * 86400}`,
            'Location': '/',
            'Cache-Control': 'no-store',
          })
          return res.end()
        }
        return sendLogin(302, { 'Location': '/login?e=1&m=' + encodeURIComponent('用户名或密码错误') })
      }
      return sendLogin(200)
    }
    if (u.pathname === '/logout') {
      res.writeHead(302, {
        'Set-Cookie': `${CK}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`,
        'Location': '/login',
      })
      return res.end()
    }

    // 放行静态资源（登录页需要），其余全部校验
    // 本机回环免认证：本地脚本（start_emergency / cover_register 等）调接口不带 Cookie。
    // 本机进程本就能读 auth.json、执行命令，认证挡不住它，放行不降低安全边界。
    // 严格按 socket 来源 IP 判断，局域网/外网访问仍需登录。
    const isPublic = u.pathname.startsWith('/static/') || u.pathname === '/favicon.ico'
    const ra = String((req.socket && req.socket.remoteAddress) || '')
    const isLoopback = ra === '127.0.0.1' || ra === '::1' || ra === '::ffff:127.0.0.1'
    if (!isPublic && !isLoopback) {
      if (!okToken(cookieOf(req.headers.cookie)[CK])) {
        if (u.pathname.startsWith('/api/')) {
          return send(401, { ok: false, err: '未登录或会话已过期，请重新登录', needLogin: true })
        }
        res.writeHead(302, { 'Location': '/login' })
        return res.end()
      }
    }
  }
  // ================== 认证结束 ==================

  // ---- 任务管理：暂停/继续/结束/重试/删除 ----
  // ---- 换道：把一个漏洞的泳道整体替换成另一个漏洞（2026-11-25 用户定）----
  if (u.pathname === '/api/task/swap-lane') {
    if (!scheduler) return send(503, { ok: false, err: '调度器未启动' });
    const id = u.searchParams.get('id') || '';
    const removeCve = (u.searchParams.get('remove') || '').toUpperCase();
    const addCve = (u.searchParams.get('add') || '').toUpperCase();
    const rc = u.searchParams.get('rootcause') !== '0';
    const adv = u.searchParams.get('adversarial') !== '0';
    const hasPcap = u.searchParams.get('hasPcap') === '1';
    if (!id || !removeCve || !addCve) return send(400, { ok: false, err: '缺参数 id/remove/add' });

    const out = await scheduler.withTaskLock(id, () => {
      const t = scheduler.readTask(id);
      if (!t) return { ok: false, err: '任务不存在' };
      const shortOld = removeCve.replace(/^CVE-/, '');
      const shortNew = addCve.replace(/^CVE-/, '');
      const laneOld = 'cve-' + shortOld;
      const laneNew = 'cve-' + shortNew;
      const startIdx = t.steps.findIndex(x => x.lane === laneOld);
      if (startIdx < 0) return { ok: false, err: '找不到该漏洞的泳道：' + removeCve };
      const removed = t.steps.filter(x => x.lane === laneOld).map(x => x.key);
      // 1) 删除旧泳道步骤
      t.steps = t.steps.filter(x => x.lane !== laneOld);
      // 2) 生成新泳道步骤并插到原位置
      const added = buildReleaseSteps([{ cve: addCve, rootcause: rc, adversarial: adv, hasPcap }]);
      t.steps.splice(Math.min(startIdx, t.steps.length), 0, ...added);
      // 3) 更新勾选记录
      const sel = (t.steps.find(x => x.select || x.key === 'rel_select') || {}).selection || [];
      const kept = sel.filter(x => String(x.cve || '').toUpperCase() !== removeCve);
      kept.push({ cve: addCve, rootcause: rc, adversarial: adv, hasPcap });
      const selStep = t.steps.find(x => x.select || x.key === 'rel_select');
      if (selStep) {
        selStep.selection = kept;
        selStep.note = `换道后：${kept.length} 个漏洞（${removeCve} → ${addCve}）`;
      }
      // 4) 同步 manifest（删旧行、加新行；标 notInSheet）
      try {
        const mfPath = path.join(JOBS, id, 'artifacts', '01-rel_fetch', 'batch-manifest.json');
        if (existsSync(mfPath)) {
          const mf = JSON.parse(readFileSync(mfPath, 'utf8'));
          mf.rows = (mf.rows || []).filter(r => String(r.cve || '').toUpperCase() !== removeCve);
          mf.rows.push({
            cve: addCve, release_date: mf.week || '', name_zh: '', rule_text: '', rule_filled: false,
            poc: '', poc_url: '', requirements: '', ai_col: '', hasPcap, pcapPath: '',
            pcapCandidate: '', note: hasPcap ? '复用真实流量（换道指定）' : '不在增补表中（换道指定），需造包',
            notInSheet: true,
          });
          mf.count = mf.rows.length;
          mf.withPcap = mf.rows.filter(r => r.hasPcap).length;
          mf.withRuleText = mf.rows.filter(r => r.rule_filled).length;
          writeFileSync(mfPath, JSON.stringify(mf, null, 2), 'utf8');
        }
      } catch (e) { /* manifest 同步失败不阻断 */ }
      t.updatedAt = new Date().toISOString();
      scheduler.writeTask(t);
      return { ok: true, removedSteps: removed.length, addedSteps: added.length, lane: laneNew };
    });
    return send(out.ok ? 200 : 400, out);
  }

  // ---- DPI 发版：启动前读表预览（只读，供启动页勾选，2026-11-25）----
  if (u.pathname === '/api/release/preview') {
    const sheet = u.searchParams.get('sheet') || '';
    if (!/^https?:/i.test(sheet)) return send(400, { ok: false, err: '需要飞书表格链接' });
    const { spawnSync } = await import('node:child_process');
    const PY = PYTHON;
    const outDir = join(__dir, 'tmp', 'preview-' + Date.now());
    try { mkdirSync(outDir, { recursive: true }); } catch {}
    const r = spawnSync(PY, [join(__dir, 'scripts', 'dpi_fetch_batch.py'),
      '--url', sheet, '--out', outDir], { encoding: 'utf8', timeout: 300000, windowsHide: true, maxBuffer: 32 * 1024 * 1024 });
    const mfPath = join(outDir, 'batch-manifest.json');
    if (!existsSync(mfPath)) {
      let rawDump = '';
      try {
        const rp = join(outDir, 'raw-sheet.json');
        if (existsSync(rp)) rawDump = rp;
      } catch {}
      return send(500, { ok: false, err: (r.stderr || r.stdout || '读表失败').slice(0, 800), outDir, rawDump });
    }
    const mf = JSON.parse(readFileSync(mfPath, 'utf8'));
    const rows = (mf.rows || []).map(x => ({
      cve: x.cve, hasPcap: !!x.hasPcap, ruleFilled: !!x.rule_filled,
      note: x.note || '', pcapPath: x.pcapPath || '',
    }));
    return send(200, { ok: true, count: rows.length, withPcap: mf.withPcap || 0, rows, outDir });
  }

  // ---- 人工多选提交（DPI 发版：勾选需做根因/对抗的漏洞，2026-11-25）----
  if (u.pathname === '/api/task/select') {
    if (!scheduler) return send(503, { ok: false, err: '调度器未启动' });
    const id = u.searchParams.get('id') || '';
    const stepKey = u.searchParams.get('step') || '';
    let choices = [];
    try { choices = JSON.parse(u.searchParams.get('choices') || '[]'); } catch { return send(400, { ok: false, err: 'choices 不是合法 JSON' }); }
    if (!Array.isArray(choices)) return send(400, { ok: false, err: 'choices 必须是数组' });
    const task = scheduler.readTask ? scheduler.readTask(id) : null;
    if (!task) return send(404, { ok: false, err: '任务不存在：' + id });
    const idx = task.steps.findIndex(s => s.key === stepKey || String(s.no) === stepKey);
    if (idx < 0) return send(404, { ok: false, err: '步骤不存在：' + stepKey });
    const step = task.steps[idx];
    if (!step.select) return send(400, { ok: false, err: '该步骤不是选择步' });
    // 归一化选择项；hasPcap 未传时从 options（manifest 探测结果）补齐
    const optMap = {};
    for (const o of (step.options || [])) optMap[String(o.value || '')] = o;
    const sel = choices.map(c => {
      const cve = String(c.cve || '').trim();
      const o = optMap[cve] || {};
      return {
        cve,
        rootcause: !!c.rootcause,
        adversarial: !!c.adversarial,
        hasPcap: c.hasPcap !== undefined ? !!c.hasPcap : !!o.hasPcap,
      };
    }).filter(c => c.cve);
    if (!sel.length) return send(400, { ok: false, err: '至少要选一个漏洞' });

    step.selection = sel;
    step.status = 'done';
    step.selectedAt = new Date().toISOString();
    step.note = '已勾选 ' + sel.length + ' 个漏洞；其中根因 ' + sel.filter(x => x.rootcause).length
      + ' 个、对抗 ' + sel.filter(x => x.adversarial).length + ' 个；'
      + sel.filter(x => x.hasPcap).length + ' 个复用真实流量、' + sel.filter(x => !x.hasPcap).length + ' 个造包';

    // 插入泳道步骤（在 select 步之后、rel_plan 之前）
    const laneSteps = buildReleaseSteps(sel);
    const exists = new Set(task.steps.map(x => x.key));
    const toAdd = laneSteps.filter(x => !exists.has(x.key));
    if (toAdd.length) {
      // 泳道插在 rel_select 之后（2026-11-25：不再有 rel_plan，编号/名称/作者统一在预检步确认）
      const at = idx + 1;
      task.steps.splice(at, 0, ...toAdd);
    }
    task.updatedAt = new Date().toISOString();
    scheduler.writeTask(task);
    try { scheduler.bus.emit('log', { taskId: id, ts: new Date().toISOString(), type: 'selected', step: idx + 1, count: sel.length, added: toAdd.length }); } catch {}
    return send(200, { ok: true, selected: sel.length, addedSteps: toAdd.length, lanes: [...new Set(toAdd.map(x => x.lane))] });
  }

  if (u.pathname.startsWith('/api/task/')) {
    const action = u.pathname.split('/')[3];
    const id = u.searchParams.get('id') || '';
    if (!id) return send(400, { ok: false, err: '缺 id' });
    const dir = join(JOBS, id);
    const sf = join(dir, 'status.json');

    // ---- 状态机 API（2026-11-25）：不再手改 status.json 推进/定格/跳过步骤 ----
    // POST /api/task/step?id=<task>&step=<key>&action=done|skip|finalize|reopen[&note=&artifacts=<json|file>]
    if (action === 'step') {
      const stepKey = u.searchParams.get('step') || '';
      const act = u.searchParams.get('action') || 'done';
      const note = u.searchParams.get('note') || '';
      let arts = null;
      const aRaw = u.searchParams.get('artifacts');
      if (aRaw) {
        try { arts = JSON.parse(aRaw); } catch { try { arts = JSON.parse(readFileSync(aRaw, 'utf8')); } catch {} }
      }
      if (!scheduler) return send(503, { ok: false, err: '引擎未启动（无 API_KEY）' })
      if (!stepKey) return send(400, { ok: false, err: '缺 step' });
      if (!existsSync(sf)) return send(404, { ok: false, err: '任务不存在' });
      let out = null;
      await scheduler.withTaskLock(id, async () => {
        const t = JSON.parse(readFileSync(sf, 'utf8').replace(/^\uFEFF/, ''));
        const idx = t.steps.findIndex(s => s.key === stepKey);
        if (idx < 0) { out = { code: 404, body: { ok: false, err: '步骤不存在：' + stepKey } }; return; }
        const s = t.steps[idx];
        // 2026-12-07：闸门等待结算 —— 从 waitStartedAt 到此刻的时长累加到任务 waitMs，
        // 该步也记一份，方便看「这一步等人等了多久」。SLA 口径可据此扣除人工等待。
        const settleWait = () => {
          try {
            const ws = Date.parse(s.waitStartedAt || '');
            if (!ws) return;
            const delta = Math.max(0, Date.now() - ws);
            t.waitMs = (t.waitMs || 0) + delta;
            s.waitMs = (s.waitMs || 0) + delta;
            delete s.waitStartedAt;
          } catch {}
        };
        if (act === 'done' || act === 'skip') {
          s.status = 'done';
          s.skipped = act === 'skip';
          if (note) s.note = note;
          if (Array.isArray(arts) && arts.length) s.artifacts = arts;
          // 推进会交给 pickStepIdx（泳道感知），这里只把后续同 lane 的下一步恢复 todo
          const nextLane = t.steps.slice(idx + 1).find(x => x.lane && x.lane === s.lane);
          if (nextLane && nextLane.status === 'blocked') nextLane.status = 'todo';
        } else if (act === 'finalize') {
          // 定稿：标记该步为人工定稿，worker 不再覆盖，调度器不再派单
          s.status = 'done';
          s.finalized = true;
          s.finalizedAt = new Date().toISOString();
          if (note) s.note = note;
          if (Array.isArray(arts) && arts.length) s.artifacts = arts;
          t.finalized = t.finalized || {};
          t.finalized[stepKey] = { at: s.finalizedAt, doc: (arts && arts[0] && arts[0].path) || '' };
        } else if (act === 'reopen') {
          s.status = 'todo';
          s.finalized = false;
          delete s.finalizedAt;
        } else return { code: 400, body: { ok: false, err: '未知 action：' + act } };
        writeJsonAtomic(sf, t);
      });
      if (out) return send(out.code, out.body);
      return send(200, { ok: true, id, step: stepKey, action: act });
    }

    // ---- 取消某条并行泳道/子任务（2026-11-25）：把该 lane 未完成步置 disabled ----
    if (action === 'drop-lane') {
      const lane = u.searchParams.get('lane') || '';
      if (!lane) return send(400, { ok: false, err: '缺 lane' });
      if (!existsSync(sf)) return send(404, { ok: false, err: '任务不存在' });
      await scheduler.withTaskLock(id, async () => {
        const t = JSON.parse(readFileSync(sf, 'utf8').replace(/^\uFEFF/, ''));
        let n = 0;
        for (const s of t.steps) {
          if (s.lane === lane && s.status !== 'done' && s.status !== 'failed') { s.status = 'disabled'; s.note = '已按用户指示取消该泳道'; n++; }
        }
        writeJsonAtomic(sf, t);
        send(200, { ok: true, lane, disabled: n });
      });
      return;
    }

    if (!existsSync(dir)) {
      // 删除时目录已不存在 → 视为已删除（友好提示，不报错）
      if (action === 'delete') return send(200, { ok: true, deleted: id, already: true, msg: '任务已删除（无需重复删除）' });
      return send(404, { ok: false, err: '任务不存在' });
    }

    if (action === 'delete') {
      // 删除前先做知识留存：① 提炼 steps note 成结构化知识档案 ② 归档产物文件，然后才删任务
      try {
        const { cpSync, rmSync } = await import('node:fs');
        const artDir = join(dir, 'artifacts');
        const keepRoot = P('知识留存');
        // 读任务
        let task = null;
        try { task = JSON.parse(readFileSync(sf, 'utf8').replace(/^\uFEFF/, '')); } catch {}
        const title = (task && (task.title || task.module)) || id;
        const safeTitle = String(title).replace(/[\\/:*?"<>|]/g, '_').slice(0, 40);
        const keepDir = join(keepRoot, `${String(id).replace(/[\\/]/g, '_')}_${safeTitle}`);
        mkdirSync(keepDir, { recursive: true });
        // ① 提炼知识档案（steps note + 产物清单，结构化，供后续整理进知识库）
        if (task && task.steps) {
          const stepLines = task.steps.map((s, i) => {
            const arts = (s.artifacts || []).map(a => `    - ${a.name}: ${a.path}`).join('\n');
            return `- **${i + 1}. ${s.name}**（${s.key}·${s.status}）\n  - 结论：${s.note || '（无）'}\n${arts ? '  - 产物：\n' + arts : ''}`;
          }).join('\n');
          const useful = task.steps.filter(s => s.note && /失败|坑|修正|发现|错误|边界|绕过|要点|注意|误报|漏报/.test(s.note))
            .map(s => `- [${s.name}] ${s.note}`).join('\n');
          const archive = `# 任务知识档案：${title}

> 任务 ID：${id} | 模块：${task.module || '?'} | 链路：${task.chain || '?'} | 状态：${task.status}
> 创建：${task.createdAt || '?'} | 完成：${task.finishedAt || '进行中'}

## 各步骤经验沉淀

${stepLines}

## 可复用经验（坑/修正/边界/要点，供知识库整理）

${useful || '（无显著可复用条目，见各步骤结论）'}

## 知识赋能建议

- 复现类 → 整理进 漏洞复现知识库/CASES/{编号}.md
- 对抗分析类 → 整理进 skills/误报漏报分析/KNOWLEDGE.md
- 规则套路 → 整理进 漏洞复现知识库/KNOWLEDGE.md
`;
          writeFileSync(join(keepDir, '任务知识档案.md'), archive, 'utf8');
        }
        // ② 归档产物文件
        if (existsSync(artDir)) cpSync(artDir, keepDir, { recursive: true });
        // 删任务
        rmSync(dir, { recursive: true, force: true });
        return send(200, { ok: true, deleted: id, archive: existsSync(join(keepDir, '任务知识档案.md')) });
      } catch (e) { return send(500, { ok: false, err: String(e.message || e) }); }
    }

    if (!existsSync(sf)) return send(404, { ok: false, err: 'status.json 不存在' });
    let task;
    try { task = JSON.parse(readFileSync(sf, 'utf8').replace(/^\uFEFF/, '')); } catch { return send(500, { ok: false, err: 'status.json 解析失败' }); }

    const runAction = async () => {
    if (action === 'pause') {
      task.status = 'paused';
      writeJsonAtomic(sf, task);
      return send(200, { ok: true, status: 'paused' });
    }
    if (action === 'resume') {
      task.status = 'running';
      // 当前 running 步骤如果是孤儿（worker 已不在），重置为 todo 让 scheduler 重派
      const idx = task.steps.findIndex(s => s.status === 'running');
      if (idx >= 0) {
        // 2026-12-15 修（CVE-2026-7020 实测）：worker 子进程还活着的 running 步不是孤儿——
        // 重置+清文件后子进程照常写 result，调度器重派一次，stale 闸门把真结果判「过期」打死。
        // 活进程在 → 不动步骤，只把任务拉回 running，交给调度器接管收割。
        const _jd = dirname(sf);
        const _pr = readProc(_jd, idx);
        if (!(_pr && pidAlive(_pr.pid))) {
          task.steps[idx].status = 'todo';
          clearStepFiles(id, idx);
        }
      }
      writeJsonAtomic(sf, task);
      return send(200, { ok: true, status: 'running' });
    }
    if (action === 'stop') {
      task.status = 'stopped';
      task.stoppedAt = new Date().toISOString();
      writeJsonAtomic(sf, task);
      return send(200, { ok: true, status: 'stopped' });
    }
    if (action === 'retry') {
      // 重试：指定 step > failed 步骤 > 第一个非 done 步骤（支持 stopped/waiting 任务恢复）
      const stepKey = u.searchParams.get('step');
      let idx = -1;
      if (stepKey) idx = task.steps.findIndex(s => s.key === stepKey);
      if (idx < 0) idx = task.steps.findIndex(s => s.status === 'failed');
      if (idx < 0) idx = task.steps.findIndex(s => s.status !== 'done');
      if (idx < 0) return send(400, { ok: false, err: '没有可重试的步骤（任务已全部完成）' });
      // 2026-12-15 修：重试一个 worker 子进程还在跑的步骤会双 worker 竞态（旧进程照写 result，
      // 新派单又把旧结果判「过期」）。活进程在 → 拒绝重试，先 stop 或等它跑完。
      {
        const _pr = readProc(dirname(sf), idx);
        if (_pr && pidAlive(_pr.pid) && task.steps[idx].status === 'running') {
          return send(409, { ok: false, err: '该步骤的 worker 还在运行（pid ' + _pr.pid + '），不能重试；请先停止或等待完成' });
        }
      }
      task.steps[idx].status = 'todo';
      task.steps[idx].artifacts = [];
      // 2026-12-07：重试要清掉上一次的计时，否则「步骤耗时」会跨两次执行累加，
      // 出现「16:27 开始、16:50 才开始跑」这种虚高的时长。
      delete task.steps[idx].startedAt;
      delete task.steps[idx].completedAt;
      delete task.steps[idx].finishedAt;
      delete task.steps[idx].waitStartedAt;
      // 人工等待累计保留（那是真实发生过的时间），不清 task.waitMs / step.waitMs
      // 2026-12-02：带意见重跑 —— note 写进 step.feedback，worker 重跑时注入 prompt（失败后修正指引）
      const retryNote = u.searchParams.get('note') || '';
      if (retryNote) task.steps[idx].feedback = String(retryNote).slice(0, 2000);
      delete task.steps[idx].note;
      delete task.steps[idx].dispatchedAt;
      clearStepFiles(id, idx);   // 清掉旧的 result/dispatch，避免重试时把上次结果当新结果合并
      task.status = 'running';
      task.currentStep = idx;
      delete task.finishedAt;
      delete task.stoppedAt;
      writeJsonAtomic(sf, task);
      return send(200, { ok: true, status: 'running', retryStep: task.steps[idx].key });
    }
    if (action === 'priority') {
      // 调整优先级：level=数值直接设，或 delta=+1/-1 增减
      const delta = parseInt(u.searchParams.get('delta') || '0', 10);
      const level = parseInt(u.searchParams.get('level') || '', 10);
      const cur = task.priority || 0;
      const next = Number.isFinite(level) && u.searchParams.get('level') !== null ? level : cur + (Number.isFinite(delta) ? delta : 0);
      task.priority = next;
      writeJsonAtomic(sf, task);
      return send(200, { ok: true, priority: next });
    }
    if (action === 'skip') {
      // 跳过可选步骤（optional:true）：直接标 done，不执行，推进下一步
      const stepKey = u.searchParams.get('step');
      const idx = stepKey ? task.steps.findIndex(s => s.key === stepKey) : task.steps.findIndex(s => s.status !== 'done' && s.status !== 'failed');
      if (idx < 0) return send(400, { ok: false, err: '没有可跳过的步骤' });
      if (!task.steps[idx].optional) return send(400, { ok: false, err: '该步骤不是可选步骤，不能跳过' });
      task.steps[idx].status = 'done';
      // 2026-12-08 修：跳过必须同时置 skipped:true，否则界面按「完成」显示（141353 实测）
      task.steps[idx].skipped = true;
      task.steps[idx].skipReason = '人工跳过（可选步骤）';
      task.steps[idx].note = '已跳过（可选步骤）';
      task.steps[idx].skippedAt = new Date().toISOString();
      // 2026-12-15 修：跳过最后一步时原来无条件 task.status='done'，
      // 导致前置 todo 步骤被「完成」吞掉（实测 4 个任务：跳过 article+subscribe 后
      // dpi_deploy..dpi_ruleverify 仍 todo，任务却已 done，调度器不再接管）。
      // 改成：只有全部步骤都是终态才判 done；否则保持 running 让调度器继续推进剩余步骤。
      const TERM = ['done', 'skipped', 'failed', 'disabled'];
      if (idx + 1 < task.steps.length) {
        // 只复位「非终态」的下一步，不能把已完成的步骤重新变 todo（会重跑）
        if (!TERM.includes(task.steps[idx + 1].status)) task.steps[idx + 1].status = 'todo';
      }
      const _allTerm = (task.steps || []).every(x => TERM.includes(x.status));
      if (_allTerm) {
        task.status = 'done';
        task.finishedAt = new Date().toISOString();
      } else {
        task.status = 'running';
        delete task.finishedAt;
      }
      writeJsonAtomic(sf, task);
      return send(200, { ok: true, status: task.status, skippedStep: task.steps[idx].key, remaining: (task.steps || []).filter(x => !TERM.includes(x.status)).length });
    }
    return send(400, { ok: false, err: '未知操作：' + action });
    };
    if (scheduler && scheduler.withTaskLock) return await scheduler.withTaskLock(id, runAction);
    return runAction();
  }

  
// ---- SSE：agent 实时事件流 ----
  if (u.pathname === '/api/events') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
      'Access-Control-Allow-Origin': '*',
    });
    res.write('retry: 2000\n\n');
    if (scheduler) {
      const onLog = (rec) => {
        try { res.write(`data: ${JSON.stringify(rec)}\n\n`); } catch {}
      };
      scheduler.bus.on('log', onLog);
      const ka = setInterval(() => { try { res.write(': ka\n\n'); } catch {} }, 15000);
      req.on('close', () => { clearInterval(ka); scheduler.bus.off('log', onLog); });
    }
    return;
  }

  if (u.pathname === '/') {
    // index.html 禁缓存（UI 高频迭代，避免浏览器拿旧版页面看不到新功能）
    try {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache, no-store, must-revalidate', 'Pragma': 'no-cache', 'Expires': '0' });
      return res.end(readFileSync(join(__dir, 'index.html'), 'utf8'));
    }
    catch { return send(500, { ok: false, err: 'index.html 读取失败' }) }
  }

  if (u.pathname === '/api/tasks') return send(200, TASKS.map(({ build, action, target, ...rest }) => rest))

  // 工作模块目录（含展开的链路步骤）
  if (u.pathname === '/api/modules') {
    // 2026-12-07 用户定：研判模块不在启动页展示（autopilot 仍可通过 /start2 建单，只是不给人工入口）
    const mods = MODULES.filter(m => !m.hidden).map(m => ({
      id: m.id, name: m.name, icon: m.icon, desc: m.desc, todo: !!m.todo,
      params: m.params || [],
      inputs: m.inputs || null,
      chains: m.chains.map(c => ({ id: c.id, name: c.name, desc: c.desc, steps: expandChain(c) })),
    }));
    return send(200, mods);
  }

  // 2026-12-07：查某编号是否已有研判结论（judge-one 任务产出的 verdict.json）。
  // 用途：应急任务启动前判断「情报侧是否已研判」，有就提示走链路 B，避免链路 A 重复研判一遍。
  if (u.pathname === '/api/verdict') {
    const cve = String(u.searchParams.get('id') || '').trim().toUpperCase();
    if (!cve) return send(400, { ok: false, err: '缺 id' });
    const ROOTS = [JOBS];
    for (const root of ROOTS) {
      const modDir = join(root, '单编号研判（自动）');
      if (!existsSync(modDir)) continue;
      let dirs = [];
      try { dirs = readdirSync(modDir, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name) } catch { continue }
      const hit = dirs.filter(d => d.toUpperCase().startsWith(cve)).sort().reverse()[0];
      if (!hit) continue;
      const tdir = join(modDir, hit);
      let artDirs = [];
      try { artDirs = readdirSync(tdir, { withFileTypes: true }).filter(d => d.isDirectory() && d.name.startsWith('artifacts')).map(d => d.name) } catch {}
      for (const ad of artDirs) {
        let subs = [];
        try { subs = readdirSync(join(tdir, ad), { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name) } catch {}
        for (const sd of subs) {
          const vf = join(tdir, ad, sd, 'verdict.json');
          if (!existsSync(vf)) continue;
          let v = null;
          try { v = JSON.parse(readFileSync(vf, 'utf8').replace(/^\uFEFF/, '')) } catch {}
          const vv = (v && v.verdict) || v || {};
          return send(200, {
            ok: true, found: true, path: vf, taskId: '单编号研判（自动）/' + hit,
            priority: vv.priority || '', vp: vv.vp_addable, scan: vv.scan_addable,
            cn: vv.cn_exposure || '', poc: vv.poc, wild: vv.wild, at: vv.at || '',
          });
        }
      }
    }
    return send(200, { ok: true, found: false });
  }

  // 2026-12-08 用户定：增补研判评估步骤如有公开 POC，展示 POC 链接（点开即用）。
  // 数据源：artifacts/0X-judge*/intel.json 的 exploit.poc_list + verdict.json 的 has_poc。
  if (u.pathname === '/api/poc') {
    const id = String(u.searchParams.get('id') || '').trim();
    if (!id) return send(400, { ok: false, err: '缺 id' });
    const ROOTS = [JOBS];
    let tdir = '';
    for (const root of ROOTS) {
      const cand = join(root, id);
      if (existsSync(join(cand, 'status.json'))) { tdir = cand; break; }
    }
    if (!tdir) return send(200, { ok: true, found: false, has_poc: false, pocs: [] });
    let artDirs = [];
    try {
      artDirs = readdirSync(join(tdir, 'artifacts'), { withFileTypes: true })
        .filter(d => d.isDirectory() && /judge/i.test(d.name))
        .map(d => d.name).sort();
    } catch {}
    let hasPoc = false;
    const seen = new Set();
    const pocs = [];
    for (const ad of artDirs) {
      const base = join(tdir, 'artifacts', ad);
      // ① verdict.json 里引擎固化的 poc_links（2026-12-08 起研判步落盘，优先用它）
      try {
        const vp = join(base, 'verdict.json');
        if (existsSync(vp)) {
          const v = JSON.parse(readFileSync(vp, 'utf8').replace(/^\uFEFF/, ''));
          const vv = v.verdict || v;
          if (vv.has_poc === true || vv.poc_public === true) hasPoc = true;
          for (const p of (Array.isArray(vv.poc_links) ? vv.poc_links : [])) {
            const url = (p && typeof p === 'object') ? String(p.url || '') : String(p || '');
            if (!/^https?:\/\//i.test(url) || seen.has(url)) continue;
            seen.add(url);
            pocs.push({ url, at: (p && p.at) ? String(p.at) : '' });
          }
        }
      } catch {}
      // ② intel.json 的 exploit.poc_list（"url (日期)" 形态）
      try {
        const ip = join(base, 'intel.json');
        if (existsSync(ip)) {
          const it = JSON.parse(readFileSync(ip, 'utf8').replace(/^\uFEFF/, ''));
          const ex = it.exploit || {};
          if (ex.has_poc === true || ex.poc_exists === true || (ex.poc_list || []).length) hasPoc = true;
          for (const raw of (ex.poc_list || [])) {
            const s = String(raw || '').trim();
            const m = s.match(/^(https?:\/\/\S+?)(?:\s*\(([^)]*)\))?$/);
            const url = m ? m[1] : s;
            if (!/^https?:\/\//i.test(url) || seen.has(url)) continue;
            seen.add(url);
            pocs.push({ url, at: m && m[2] ? m[2] : '' });
          }
        }
      } catch {}
    }
    // 2026-12-08 用户定：卡片上只显示一条「最可用于复现」的 POC；排序按
    // ①仓库名就是 CVE ②名字含 PoC ③GitHub star 数 ④最近 commit 时间。
    const GH_CACHE = join(__dir, '_poc-gh-cache.json');
    let ghCache = {};
    try { ghCache = JSON.parse(readFileSync(GH_CACHE, 'utf8').replace(/^\uFEFF/, '')) || {}; } catch {}
    const GH_TTL = 7 * 864e5;
    const ghMeta = async (url) => {
      const m = String(url).match(/github\.com\/([^/]+)\/([^/?#]+)/i);
      if (!m) return null;
      const key = (m[1] + '/' + m[2]).toLowerCase();
      const c = ghCache[key];
      if (c && (Date.now() - (c.at || 0)) < GH_TTL) return c;
      try {
        const r = await fetch(`https://api.github.com/repos/${m[1]}/${m[2]}`, {
          headers: { 'User-Agent': 'dsh-launcher', Accept: 'application/vnd.github+json' },
          signal: AbortSignal.timeout(4000),
        });
        if (!r.ok) return c || null;
        const j = await r.json();
        const meta = { stars: Number(j.stargazers_count || 0), pushed: j.pushed_at || '', at: Date.now() };
        ghCache[key] = meta;
        return meta;
      } catch { return c || null; }
    };
    // 最多补 8 个仓库，避免一次请求打太多 GitHub API（未授权限速 60/h）
    for (const p of pocs.slice(0, 8)) { p.gh = await ghMeta(p.url); }
    try { writeFileSync(GH_CACHE, JSON.stringify(ghCache, null, 0), 'utf8'); } catch {}
    const pocScore = (p) => {
      const u = String(p.url || '').toLowerCase();
      let s = 0;
      const repo = (u.match(/github\.com\/[^/]+\/([^/?#]+)/) || [])[1] || '';
      if (/^cve-\d{4}-\d{3,}$/.test(repo)) s += 4;          // 仓库名就是编号，通常是专供该漏洞的 PoC
      else if (/cve-\d{4}-\d{3,}/.test(repo)) s += 2;
      if (/poc|exploit|rce|vuln/.test(repo)) s += 2;
      const gh = p.gh || {};
      if (gh.stars) s += Math.min(4, Math.log10(gh.stars + 1) * 2);    // star 数（对数，避免大库碾压）
      const last = Date.parse(gh.pushed || p.at || '');
      if (!Number.isNaN(last)) s += Math.min(2.5, Math.max(0, (last - Date.parse('2026-06-01')) / (1000 * 86400 * 60)));
      return s;
    };
    pocs.sort((a, b) => pocScore(b) - pocScore(a));
    return send(200, { ok: true, found: true, has_poc: hasPoc || pocs.length > 0, pocs, primary: pocs[0] || null });
  }

  // 2026-12-08 可观测：把某任务的步骤 trace 导出成 OTLP/JSON（可被 Langfuse / Phoenix / Jaeger 直接吃）
  //   GET /api/trace/otel?id=<任务路径>            → 返回 OTLP JSON（浏览器可直接下载）
  //   GET /api/trace/otel?id=<任务路径>&push=1     → 同时推到 OTEL_EXPORTER_OTLP_ENDPOINT
  if (u.pathname === '/api/trace/otel') {
    const id = String(u.searchParams.get('id') || '').trim();
    if (!id) return send(400, { ok: false, err: '缺 id' });
    const ROOTS2 = [JOBS];
    let tdir = '';
    for (const root of ROOTS2) {
      const cand = join(root, id);
      if (existsSync(join(cand, 'status.json'))) { tdir = cand; break; }
    }
    if (!tdir) return send(404, { ok: false, err: '任务不存在' });
    let st = null;
    try { st = JSON.parse(readFileSync(join(tdir, 'status.json'), 'utf8').replace(/^\uFEFF/, '')); } catch { return send(500, { ok: false, err: 'status.json 读取失败' }); }
    const { buildStepSpans, buildOtlp, pushOtlp } = await import('./engine/otel.mjs');
    const spans = [];
    (st.steps || []).forEach((s, idx) => {
      const tracePath = join(tdir, 'steps', `${idx}.trace.jsonl`);
      if (!existsSync(tracePath)) return;
      try {
        spans.push(...buildStepSpans({ taskId: id, stepKey: s.key, stepName: s.name, tracePath }));
      } catch {}
    });
    const payload = buildOtlp({ spans });
    let pushed = null;
    if (String(u.searchParams.get('push') || '') === '1') {
      pushed = await pushOtlp(payload, process.env.OTEL_EXPORTER_OTLP_ENDPOINT || '');
    }
    return send(200, { ok: true, taskId: id, spans: spans.length, pushed, otlp: payload });
  }

  // 2026-12-07：研判报告读取 —— 研判任务从看板/启动页隐藏后，结论统一在情报页查看。
  // 返回 verdict.json 的关键字段 + 研判报告.md 原文（有就返回，没有给 null）。
  if (u.pathname === '/api/judge-report') {
    const cve = String(u.searchParams.get('id') || '').trim().toUpperCase();
    if (!cve) return send(400, { ok: false, err: '缺 id' });
    const ROOTS = [JOBS];
    for (const root of ROOTS) {
      const modDir = join(root, '单编号研判（自动）');
      if (!existsSync(modDir)) continue;
      let dirs = [];
      try { dirs = readdirSync(modDir, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name) } catch { continue }
      const hits = dirs.filter(d => d.toUpperCase().startsWith(cve)).sort().reverse();
      for (const hit of hits) {
        const tdir = join(modDir, hit);
        let artDirs = [];
        try { artDirs = readdirSync(tdir, { withFileTypes: true }).filter(d => d.isDirectory() && d.name.startsWith('artifacts')).map(d => d.name) } catch {}
        for (const ad of artDirs) {
          const base = join(tdir, ad);
          let subs = [];
          try { subs = readdirSync(base, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name) } catch {}
          for (const sd of subs) {
            const dir = join(base, sd);
            const vf = join(dir, 'verdict.json');
            if (!existsSync(vf)) continue;
            let v = null, md = null, mdName = '';
            try { v = JSON.parse(readFileSync(vf, 'utf8').replace(/^\uFEFF/, '')) } catch {}
            try {
              for (const f of readdirSync(dir)) {
                if (!/\.md$/i.test(f)) continue;
                const p2 = join(dir, f);
                const st = statSync(p2);
                if (st.size > 2 * 1024 * 1024) continue;             // 防超大文件
                md = readFileSync(p2, 'utf8');
                mdName = f;
                break;                                               // 取第一个 md（研判报告.md）
              }
            } catch {}
            const vv = (v && v.verdict) || v || {};
            return send(200, {
              ok: true, found: true, taskId: '单编号研判（自动）/' + hit, dir,
              verdict: vv, reportMd: md, reportName: mdName || '', verdictPath: vf,
            });
          }
        }
      }
    }
    return send(200, { ok: true, found: false });
  }

  // ---- 人工材料上传：{line, filename, dataBase64} → 落到该产品线输入物目录 ----
  if (u.pathname === '/api/upload' && req.method === 'POST') {
    const raw = await readBody(200 * 1024 * 1024);
    let body;
    try { body = JSON.parse(raw || '{}') } catch { return send(400, { ok: false, err: 'body 必须是 JSON' }) }
    const line = String(body.line || '');
    const mod = MODULES.find(m => m.id === 'release');
    const decl = mod && mod.inputs && mod.inputs[line];
    if (!decl || !decl.dir) return send(400, { ok: false, err: '未知产品线或无输入物目录：' + line });
    const fname = String(body.filename || '').replace(/[\\/:*?"<>|]/g, '_');
    if (!fname) return send(400, { ok: false, err: '缺 filename' });
    if (!body.dataBase64) return send(400, { ok: false, err: '缺 dataBase64' });
    const target = join(decl.dir, fname);
    if (!resolve(target).startsWith(resolve(decl.dir))) return send(400, { ok: false, err: '非法路径' });
    try {
      mkdirSync(decl.dir, { recursive: true });
      writeFileSync(target, Buffer.from(String(body.dataBase64), 'base64'));
      return send(200, { ok: true, path: target, size: statSync(target).size });
    } catch (e) { return send(500, { ok: false, err: String(e.message || e) }) }
  }

  // ---- 发版输入物检查：GitLab 已拉到什么 + 人工材料是否就位 ----
  if (u.pathname === '/api/inputs') {
    const line = u.searchParams.get('line') || '';
    const mod = MODULES.find(m => m.id === 'release');
    const decl = mod && mod.inputs && mod.inputs[line];
    if (!decl) return send(404, { ok: false, err: '未知产品线：' + line });
    const dirFiles = [];
    try {
      for (const f of readdirSync(decl.dir, { withFileTypes: true })) {
        const st = f.isFile() ? (await import('node:fs')).statSync(join(decl.dir, f.name)) : null;
        dirFiles.push({ name: f.name, dir: f.isDirectory(), size: st ? st.size : 0, mtime: st ? st.mtime.toISOString() : null });
      }
    } catch {}
    dirFiles.sort((a, b) => String(b.mtime || '').localeCompare(String(a.mtime || '')));
    const walk = (root, depth) => {
      const out = [];
      try {
        for (const f of readdirSync(root, { withFileTypes: true })) {
          const p = join(root, f.name);
          if (f.isDirectory() && depth > 0) out.push(...walk(p, depth - 1));
          else if (f.isFile()) out.push(p);
        }
      } catch {}
      return out;
    };
    const manual = (decl.manual || []).map(m => {
      if (m.via === 'param') return { ...m, present: true, matched: '由启动参数 doc 提供' };
      const key = m.name.replace(/YYYYMMDD|YYYY_MM_DD|YYYY-MM-DD/gi, '');
      const hit = walk(decl.dir, 3).find(p => p.toLowerCase().includes(key.toLowerCase()) || p.toLowerCase().includes(m.name.toLowerCase()));
      return { ...m, present: !!hit, matched: hit || null };
    });
    return send(200, { ok: true, line, gitlab: decl.gitlab || null, note: decl.note || '', dir: decl.dir, dirFiles: dirFiles.slice(0, 30), manual, ready: manual.every(m => m.present) });
  }

  // 队列 + 运行状态（供看板）
  if (u.pathname === '/api/jobs') {
    const out = []
    for (const f of readdirSync(QUEUE)) {
      if (!f.endsWith('.json')) continue
      try {
        const job = JSON.parse(readFileSync(join(QUEUE, f), 'utf8').replace(/^\uFEFF/, ''))
        out.push({ ...job, status: job.status || 'queued' })
      } catch { /* skip */ }
    }
    for (const d of readdirSync(JOBS, { withFileTypes: true })) {
      if (!d.isDirectory()) continue
      if (HIDDEN_MOD_NAMES.has(d.name)) continue          // 研判任务不上看板
      const sf = join(JOBS, d.name, 'status.json')
      if (existsSync(sf)) { const o = readJsonCached(sf); if (o && !isHiddenJob(o)) out.push(o); continue }
      for (const d2 of readdirSync(join(JOBS, d.name), { withFileTypes: true })) {
        if (!d2.isDirectory()) continue
        const sf2 = join(JOBS, d.name, d2.name, 'status.json')
        if (!existsSync(sf2)) continue
        const o = readJsonCached(sf2); if (o && !isHiddenJob(o)) out.push(o);
      }
    }
    out.sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')))
    return send(200, out)
  }

  // ---- 24h 监听模式开关（2026-11-26，系统一键）----
  if (u.pathname === '/api/watch/status' || u.pathname === '/api/watch/toggle') {
    // 2026-12-04：路径修正 —— watchd 实际读的是 E:\AI\skills\...，开关必须写同一个文件，
    // 否则 UI 关了但 daemon 照跑（或反之），表现为"监听关了采集还在继续"或"开了却不动"
    const WSTATE = WSTATE_DIR;
    const FLAG = join(WSTATE, 'watchd-enabled.json');
    const HB = join(WSTATE, 'watchd-heartbeat.json');
    const rd = (f, dft) => { try { return JSON.parse(readFileSync(f, 'utf8')) } catch { return dft } };
    const outboxStats = () => {
      try {
        const lines = readFileSync(join(WSTATE, 'outbox.jsonl'), 'utf8').split('\n').filter(Boolean);
        const ack = rd(join(WSTATE, 'outbox-ack.json'), {});
        let sent = 0, dead = 0;
        for (const l of lines) {
          let r; try { r = JSON.parse(l) } catch { continue }
          const st = (ack[r.id] || {}).state;
          if (st === 'sent') sent++; else if (st === 'dead') dead++;
        }
        return { total: lines.length, sent, dead, pending: lines.length - sent - dead };
      } catch { return { total: 0, sent: 0, dead: 0, pending: 0 } }
    };
    // 2026-12-07：情报监听是**全局单例**（watchd.py 单 PID 锁 + 硬编码 STATE 目录），
    // 两个实例（18080/18081）读写的是同一份 watchd-enabled.json。
    // 原来 by 一律写 'workbench'，关掉后查不出是哪个实例关的 → 这里带上端口。
    if (u.pathname === '/api/watch/toggle') {
      const on = ['1', 'true', 'on'].includes(String(u.searchParams.get('enabled') || '').toLowerCase());
      const rec = { enabled: on, since: Math.floor(Date.now() / 1000),
                    since_h: new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 19).replace('T', ' '),
                    by: 'workbench:' + PORT };
      mkdirSync(WSTATE, { recursive: true });
      writeFileSync(FLAG, JSON.stringify(rec, null, 1), 'utf8');
      if (on) {
        try {
          spawn(PYTHON,
                [join(WSTATE_DIR, '..', 'scripts', 'guard.py')],
                { detached: true, stdio: 'ignore', windowsHide: true }).unref();
        } catch (e) {}
      }
      return send(200, { ok: true, ...rec });
    }
    const flag = rd(FLAG, { enabled: false });
    const hb = rd(HB, {});
    const age = hb.ts ? Math.floor(Date.now() / 1000) - hb.ts : null;
    let pending = 0, results = 0;
    try { pending = (rd(join(WSTATE, 'pending.json'), { msgs: [] }).msgs || []).length } catch {}
    try { results = readFileSync(join(WSTATE, 'results.jsonl'), 'utf8').split('\n').filter(Boolean).length } catch {}
    return send(200, { ok: true, enabled: !!flag.enabled, since: flag.since_h || '',
                       by: flag.by || '',                       // 2026-12-07：哪个实例最后改的（workbench:18080）
                       scope: 'global',                          // 2026-12-07：情报监听是全局单例，两个实例共享
                       heartbeat: hb, heartbeatAge: age, pending, results, outbox: outboxStats() });
  }

  // ---- 新版：带步骤的看板 ----
  if (u.pathname === '/api/jobs2') {
    const out = [];
    for (const d of readdirSync(JOBS, { withFileTypes: true })) {
      if (!d.isDirectory()) continue;
      const pushOne = (sf) => {
        if (!existsSync(sf)) return;
        const o = readJsonCached(sf);
        if (!o) return;
        if (isHiddenJob(o)) return;                       // 研判任务不上看板
        // 2026-12-07：给前端算「响应时效」用 —— 附上该编号的 NVD 披露时间
        try {
          const cid = (o.params && o.params.id) ? String(o.params.id).toUpperCase() : '';
          if (cid) {
            const e = cveMetaLoad()[cid];
            if (e && e.published) { o.published = e.published; o.publishedMs = Date.parse(e.published) || 0; }
          }
        } catch {}
        if (!o.steps) o.steps = [{ key: 'run', name: o.text || o.name || '执行任务', status: o.status === 'done' ? 'done' : o.status, artifacts: [] }];
        // 2026-12-02：侧聊线程统计（chat-<step>.jsonl 的 mtime，前端比对已读标记做 💬 未读角标）
        try {
          const jd = dirname(sf);
          const cs = {};
          for (const f of readdirSync(jd)) {
            if (/^chat-.+\.jsonl$/.test(f)) { try { cs[f.replace(/^chat-/, '').replace(/\.jsonl$/, '')] = statSync(join(jd, f)).mtimeMs; } catch {} }
          }
          if (Object.keys(cs).length) o.chatStats = cs;
        } catch {}
        out.push(o);
      };
      const sf = join(JOBS, d.name, 'status.json');
      if (existsSync(sf)) { pushOne(sf); continue; }
      for (const d2 of readdirSync(join(JOBS, d.name), { withFileTypes: true })) {
        if (d2.isDirectory()) pushOne(join(JOBS, d.name, d2.name, 'status.json'));
      }
    }
    out.sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
    return send(200, out);
  }

  // ---- 新版：模块化任务启动 ----
  if (u.pathname === '/start2') {
    const modId = u.searchParams.get('module');
    const chainId = u.searchParams.get('chain');
    let gates = {};
    try { gates = JSON.parse(u.searchParams.get('gates') || '{}'); } catch {}
    const mod = MODULES.find(m => m.id === modId);
    const chain = mod && mod.chains.find(c => c.id === chainId);
    if (!mod || !chain) return send(400, { ok: false, err: '模块或链路不存在' });
    const params = {};
    for (const [k, v] of u.searchParams) if (!['module', 'chain', 'gates'].includes(k)) params[k] = v;
    // autoDecide：P0 等场景免人工——decision 步（如 route 方向选择）自动全选（dpi+vulscan 双路）
    const autoDecide = ['1', 'true', 'yes'].includes(String(u.searchParams.get('autoDecide') || '').toLowerCase());
    if (!mod || !chain) return send(400, { ok: false, err: '模块或链路不存在' });
    // parent / preArtifacts：允许外部（或 fork 复用）显式注入上游上下文，避免手工改 status.json
    let extra = { autoDecide };
    const parent = u.searchParams.get('parent');
    if (parent) extra.parent = parent;
    const preA = u.searchParams.get('preArtifacts');
    if (preA) {
      try { extra.preArtifacts = JSON.parse(preA); } catch {
        try { extra.preArtifacts = JSON.parse(readFileSync(preA, 'utf8')); } catch {}
      }
    }
    if (['1', 'true', 'yes'].includes(String(u.searchParams.get('forceFork') || '').toLowerCase())) extra.forceFork = true;
    // 2026-12-07 组合任务：relation=family（同源缺陷族，多 CVE 一条规则族）/ chain（漏洞链，按环拆判据）
    // 前端启动页传 relation + cves（逗号分隔）+ 可选 family / chainmeta JSON；研判步会逐个补全条目元数据。
    {
      const rel = String(u.searchParams.get('relation') || '').toLowerCase();
      if (rel === 'family' || rel === 'chain') {
        const cves = String(u.searchParams.get('cves') || params.id || '')
          .split(',').map(x => x.trim().toUpperCase()).filter(x => /^(CVE|AVE|CNVD|CNNVD|GHSA)-/i.test(x));
        if (rel === 'family' && cves.length < 2) return send(400, { ok: false, err: 'family 任务至少需要 2 个漏洞编号（cves 用逗号分隔）' });
        if (!cves.length) return send(400, { ok: false, err: '组合任务缺少漏洞编号' });
        extra.relation = rel;
        extra.cves = cves;
        if (!params.id || !cves.includes(String(params.id).toUpperCase())) params.id = cves[0];
        try { const f = JSON.parse(u.searchParams.get('family') || ''); if (f && typeof f === 'object') extra.family = f; } catch {}
        try { const c = JSON.parse(u.searchParams.get('chainmeta') || ''); if (c && typeof c === 'object') extra.chainMeta = c; } catch {}
        if (rel === 'family' && !extra.family) extra.family = { product: '', cwe: '', entries: cves.map(c => ({ cve: c })) };
        if (rel === 'chain' && !extra.chainMeta) extra.chainMeta = { rings: [] };
      }
    }
    const r = createTask(modId, chainId, params, gates, extra);
    if (!r.ok) return send(400, r);
        // 启动前勾选（2026-11-25）：把 selection 直接落到 select 步并插泳道，跳过人工等待
    try {
      const selRaw = u.searchParams.get('selection') || '';
      if (selRaw && r && r.ok && r.id) {
        const sel = JSON.parse(selRaw);
        if (Array.isArray(sel) && sel.length) {
          const t2 = scheduler.readTask(r.id);
          const si = t2.steps.findIndex(x => x.select);
          if (si >= 0) {
            const st = t2.steps[si];
            st.selection = sel.map(c => ({ cve: String(c.cve || '').trim(), rootcause: !!c.rootcause, adversarial: !!c.adversarial, hasPcap: !!c.hasPcap })).filter(c => c.cve);
            st.status = 'done';
            st.selectedAt = new Date().toISOString();
            st.options = st.selection.map(c => ({ value: c.cve, label: c.cve, hasPcap: c.hasPcap, note: c.hasPcap ? '真实流量' : '需造包' }));
            st.note = '启动前已勾选 ' + st.selection.length + ' 个漏洞（根因 ' + st.selection.filter(x => x.rootcause).length + '、对抗 ' + st.selection.filter(x => x.adversarial).length + '）';
            const laneSteps = buildReleaseSteps(st.selection);
            const exists = new Set(t2.steps.map(x => x.key));
            const toAdd = laneSteps.filter(x => !exists.has(x.key));
            if (toAdd.length) {
              const at = si + 1;   // 泳道紧跟勾选步（不再有 rel_plan）
              t2.steps.splice(at, 0, ...toAdd);
            }
            scheduler.writeTask(t2);
            r.selectionApplied = st.selection.length;
            r.addedSteps = toAdd.length;
          }
        }
      }
    } catch (e) { r.selectionErr = String(e.message || e); }

return send(200, { ok: true, id: r.id, title: r.title, autoDecide });
  }

  // ---- 产物内容预览（文本/图片/pcap 摘要，前端内嵌显示）----
  if (u.pathname === '/api/artifact') {
    const p = u.searchParams.get('path') || '';
    // 2026-12-03：情报页简报（E:\AI\skills\daily-vuln-brief\daily-brief）只读预览
    const ART_OK = isInside(p, ROOT) || isInside(p, join(WROOT_DIR, 'daily-brief'));
    if (!ART_OK) return send(403, { ok: false, err: '路径不允许（仅项目根下）' });
    if (!existsSync(p)) return send(404, { ok: false, err: '文件不存在：' + p });
    const ext = extname(p).toLowerCase();
    if (['.png', '.jpg', '.jpeg', '.gif', '.bmp'].includes(ext)) {
      try { const buf = readFileSync(p); return send(200, { ok: true, type: 'image', data: buf.toString('base64'), ext: ext.slice(1) }); }
      catch (e) { return send(500, { ok: false, err: e.message }); }
    }
    if (['.pcap', '.pcapng'].includes(ext)) {
      // 调 python 解析 pcap 摘要
      try {
        const PY = PYTHON;
        const { spawnSync } = await import('node:child_process');
        const r = spawnSync(PY, [join(__dir, 'engine', 'pcap_summary.py'), p], { encoding: 'utf8', timeout: 30000, windowsHide: true });
        let summary = null;
        try { summary = JSON.parse(r.stdout || '{}'); } catch { summary = { error: '解析失败', raw: (r.stdout || '').slice(0, 500) }; }
        return send(200, { ok: true, type: 'pcap', summary, wireshark: !!findWireshark() });
      } catch (e) { return send(500, { ok: false, err: e.message }); }
    }
    if (['.md', '.json', '.xml', '.rulexml', '.txt', '.log', '.csv', '.yaml', '.yml', '.ini', '.sh', '.py', '.js', '.conf', '.ts', '.html', '.css', '.sql'].includes(ext)) {
      try {
        // 文本分页（2026-11-25）：单次默认 4MB，支持 ?offset=&limit= 续读 → 任意大小文件都能看全。
        // 实测任务库 2380 个文本文件、118 个 >80KB、最大 2.75MB，旧 80000 字符上限会截断这批。
        const MAX_CHUNK = 4 * 1024 * 1024;
        const offset = Math.max(0, parseInt(u.searchParams.get('offset') || '0', 10) || 0);
        const limit = Math.min(MAX_CHUNK, Math.max(1024, parseInt(u.searchParams.get('limit') || String(MAX_CHUNK), 10) || MAX_CHUNK));
        const buf = readFileSync(p);
        const total = buf.length;
        let sliceEnd = Math.min(total, offset + limit);
        // 按字节切、回退到换行处，避免中文/多字节被切半个
        if (sliceEnd < total) {
          const back = buf.lastIndexOf(0x0a, sliceEnd);
          if (back > offset + 1024) sliceEnd = back + 1;
        }
        const content = buf.subarray(offset, sliceEnd).toString('utf8');
        const truncated = sliceEnd < total;
        return send(200, {
          ok: true, type: 'text', content, ext,
          truncated, offset, nextOffset: truncated ? sliceEnd : null,
          size: total, chunkBytes: sliceEnd - offset,
        });
      } catch { return send(200, { ok: true, type: 'binary' }) }
    }
    return send(200, { ok: true, type: 'binary', ext });
  }

  // ---- pcap 浏览器内查看（2026-11-25）：包列表分页 / HTTP 请求 / TCP 流 / 流重组 ----
  if (u.pathname === '/api/pcap') {
    const p = u.searchParams.get('path') || '';
    if (!isInside(p, ROOT)) return send(403, { ok: false, err: '路径不允许（仅项目根下）' });
    if (!existsSync(p)) return send(404, { ok: false, err: '文件不存在：' + p });
    const mode = u.searchParams.get('mode') || 'list';
    const offset = parseInt(u.searchParams.get('offset') || '0', 10) || 0;
    const limit = Math.min(500, parseInt(u.searchParams.get('limit') || '200', 10) || 200);
    const stream = parseInt(u.searchParams.get('stream') || '0', 10) || 0;
    const PY = PYTHON;
    const { spawnSync } = await import('node:child_process');
    const r = spawnSync(PY, [join(__dir, 'engine', 'pcap_view.py'),
      '--path', p, '--mode', mode, '--offset', String(offset), '--limit', String(limit), '--stream', String(stream)],
      { encoding: 'utf8', timeout: 120000, windowsHide: true, maxBuffer: 32 * 1024 * 1024 });
    try {
      const j = JSON.parse(r.stdout || '{}');
      return send(200, { ok: true, ...j });
    } catch {
      return send(500, { ok: false, err: (r.stderr || 'pcap 解析失败').slice(0, 300) });
    }
  }

  // ---- 知识中枢（2026-12-01）：统一检索 / 索引浏览 / 重建 ----
  if (u.pathname === '/api/kb/search') {
    const q = u.searchParams.get('q') || '';
    const type = u.searchParams.get('type') || null;
    const k = Math.min(50, Number(u.searchParams.get('k')) || 10);
    const hits = kbSearch(q, { type, k });
    return send(200, { ok: true, count: hits.length, hits });
  }
  if (u.pathname === '/api/kb/index') {
    const entries = loadIndex();
    const byType = {};
    for (const e of entries) byType[e.type] = (byType[e.type] || 0) + 1;
    const page = Math.max(0, Number(u.searchParams.get('page')) || 0);
    const size = Math.min(200, Number(u.searchParams.get('size')) || 50);
    return send(200, { ok: true, total: entries.length, byType,
      entries: entries.slice(page * size, page * size + size).map(e => ({ ...e, snippet: undefined })) });
  }
  if (u.pathname === '/api/kb/rebuild') {
    const { scan, writeIndexMd } = await import('./engine/kb-scan.mjs');
    const r = scan(); writeIndexMd();
    return send(200, { ok: true, ...r });
  }

  // ---- 全局约束（只读展示 + 一致性审计，2026-11-25）----
  if (u.pathname === '/api/global-rules') {
    const gp = P('技能全局约束.md');
    if (!existsSync(gp)) return send(404, { ok: false, err: '全局约束文件不存在：' + gp });
    const md = readFileSync(gp, 'utf8');
    const st = statSync(gp);
    return send(200, { ok: true, path: gp, mtime: st.mtimeMs, size: st.size, content: md });
  }
  if (u.pathname === '/api/audit-rules') {
    const { spawnSync } = await import('node:child_process');
    const PY = PYTHON;
    const r = spawnSync(PY, [join(__dir, 'scripts', 'audit_global_rules.py')],
      { encoding: 'utf8', timeout: 120000, windowsHide: true, maxBuffer: 8 * 1024 * 1024 });
    return send(200, { ok: r.status === 0, out: (r.stdout || r.stderr || '').trim() });
  }

  // ==================== DPI 工坊 API（对接外部 D:\test\DPI 服务） ====================
  // intel/status、intel/sync、analyze、tasks 全部代理到 DPI 的 FastAPI（默认 127.0.0.1:8000），
  // 本项目只负责：入口聚合 + 任务日志拉取 + 结果索引 + 文件预览。
  if (u.pathname.startsWith('/api/dpi/')) {
    const dpiApi = u.pathname.slice('/api/dpi/'.length)
    const dpiErr = (e, extra = {}) => send(502, { ok: false, err: 'DPI 服务不可用：' + (e && e.message || e), home: DPI_HOME, url: DPI_URL, ...extra })

    if (dpiApi === 'status') {
      let up = false, cfg = null
      try { const r = await dpiRequest('/api/config', {}, 4000); up = r.ok; cfg = r.json } catch {}
      const models = cfg && cfg.models ? Object.keys(cfg.models) : []
      return send(200, {
        ok: true, home: DPI_HOME, url: DPI_URL, up, models, current: (cfg && cfg.current_model) || '',
        python: existsSync(DPI_PY) ? DPI_PY : PYTHON,
        createDir: join(DPI_HOME, 'create'),
      })
    }

    if (dpiApi === 'intel/status') {
      try {
        const r = await dpiRequest('/api/intel/status', {}, 90000)
        return send(r.status, r.json || { ok: false, err: (r.text || '').slice(0, 800) })
      } catch (e) { return dpiErr(e) }
    }

    if (dpiApi === 'intel/sync' && req.method === 'POST') {
      const skip = u.searchParams.get('skip_nvd') === '1' ? '?skip_nvd=true' : ''
      try {
        const r = await dpiRequest('/api/intel/sync' + skip, { method: 'POST' }, 15000)
        return send(r.status, r.json || { ok: false, err: (r.text || '').slice(0, 800) })
      } catch (e) { return dpiErr(e) }
    }

    if (dpiApi === 'analyze' && req.method === 'POST') {
      const raw = await readBody(2 * 1024 * 1024)
      let body = {}
      try { body = JSON.parse(raw || '{}') } catch { return send(400, { ok: false, err: 'body 必须是 JSON' }) }
      const cve = String(body.cve_id || '').trim().toUpperCase()
      if (!cve) return send(400, { ok: false, err: '缺 cve_id' })
      try {
        const r = await dpiRequest('/api/analyze', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            cve_id: cve, model: String(body.model || ''),
            allow_no_poc: !!body.allow_no_poc,
            poc_text: String(body.poc_text || ''), poc_name: String(body.poc_name || ''),
          }),
        }, 20000)
        return send(r.status, r.json || { ok: false, err: (r.text || '').slice(0, 800) })
      } catch (e) { return dpiErr(e) }
    }

    // 任务进度：DPI 的事件只有 SSE，这里每次拉 ~900ms 的事件窗口并累积
    if (dpiApi === 'task') {
      const id = u.searchParams.get('id') || ''
      if (!id) return send(400, { ok: false, err: '缺 id' })
      const ent = dpiTasks.get(id) || { seq: 0, logs: [], task: null }
      try {
        const ctrl = new AbortController()
        const timer = setTimeout(() => ctrl.abort(), 900)
        try {
          const r = await fetch(`${DPI_URL}/api/tasks/${encodeURIComponent(id)}/events?last_seq=${ent.seq}`, { signal: ctrl.signal })
          if (r.ok && r.body) {
            const reader = r.body.getReader()
            let buf = ''
            try {
              for (;;) {
                const { done, value } = await reader.read()
                if (done) break
                buf += Buffer.from(value).toString('utf8')
                if (buf.length > 400000) break
              }
            } catch { /* 超时中止即正常结束 */ }
            try { reader.cancel().catch(() => {}) } catch {}
            let lastSeq = ent.seq
            for (const block of buf.split('\n\n')) {
              let ev = '', data = '', seq = lastSeq
              for (const line of block.split('\n')) {
                if (line.startsWith('id:')) seq = parseInt(line.slice(3).trim() || '0', 10) || seq
                else if (line.startsWith('event:')) ev = line.slice(6).trim()
                else if (line.startsWith('data:')) data += line.slice(5).trim()
              }
              if (!data) continue
              let obj = null
              try { obj = JSON.parse(data) } catch { continue }
              if (obj && obj.type === 'snapshot' && obj.data && obj.data.id) { ent.task = obj.data; continue }
              ent.logs.push({ seq, type: ev || (obj && obj.type) || 'log', data: obj })
              lastSeq = Math.max(lastSeq, seq)
            }
            ent.seq = Math.max(ent.seq, lastSeq)
            if (ent.logs.length > 1000) ent.logs.splice(0, ent.logs.length - 1000)
          }
        } finally { clearTimeout(timer) }
      } catch { /* 服务暂不可达时返回已有日志 */ }
      try {
        const r = await dpiRequest('/api/tasks/' + encodeURIComponent(id), {}, 5000)
        if (r.json) ent.task = r.json
      } catch {}
      dpiTasks.set(id, ent)
      if (dpiTasks.size > 200) { const k = dpiTasks.keys().next().value; dpiTasks.delete(k) }
      return send(200, { ok: true, task: ent.task, seq: ent.seq, logs: ent.logs.slice(-160) })
    }

    // 结果索引：直接扫 create/**/*.meta.json（DPI 侧没有列表接口），并解析 txt 的证据等级
    if (dpiApi === 'results') {
      const out = []
      const root = join(DPI_HOME, 'create')
      let tagMap = {}
      try { tagMap = JSON.parse(readFileSync(join(root, '.tags.json'), 'utf8')) } catch {}
      const walk = (dir, depth) => {
        if (depth > 3) return
        let ents = []
        try { ents = readdirSync(dir, { withFileTypes: true }) } catch { return }
        for (const e of ents) {
          const fp = join(dir, e.name)
          if (e.isDirectory()) { walk(fp, depth + 1); continue }
          if (!e.isFile() || !e.name.endsWith('.meta.json')) continue
          let meta = {}
          try { meta = JSON.parse(readFileSync(fp, 'utf8')) } catch {}
          const base = fp.slice(0, -'.meta.json'.length)
          const xml = base + '.xml'
          const txt = base + '.txt'
          const relParts = dir.slice(root.length).split(/[\\/]+/).filter(Boolean)
          const subdir = relParts.length >= 2 ? relParts[0] : ''
          const rid = meta.id || basename(base)
          const tagKey = subdir ? subdir + '/' + rid : rid
          const noteFile = join(dir, rid + '.note.md')
          let evidence = '', note = '', hasRule = false, insufficient = false
          if (existsSync(txt)) {
            try {
              const t = readFileSync(txt, 'utf8')
              const m = t.match(/当前证据等级[:：]\s*([a-z_]+)/i)
              evidence = m ? m[1] : ''
              const n = t.match(/##\s*提示\s*\n+([^\n]+)/)
              note = n ? n[1].trim() : ''
              insufficient = /未生成检测规则|证据不足，未生成/.test(t)
              if (!note && insufficient) note = '证据不足，未生成规则'
            } catch {}
          }
          const hasXml = existsSync(xml)
          // 证据不足时 DPI 不会写 xml；若目录里还留着上一轮的旧 xml，这里按「本轮无规则」处理并标注 stale
          hasRule = !insufficient && hasXml
          if (hasRule) { try { hasRule = statSync(xml).size > 200 } catch { hasRule = false } }
          out.push({
            id: rid, model: meta.model || '',
            saved_at: meta.saved_at || '', evidence, note, hasRule,
            subdir, tagKey, tags: Array.isArray(tagMap[tagKey]) ? tagMap[tagKey] : [],
            hasNote: existsSync(noteFile),
            dir: dir.slice(DPI_HOME.length).replace(/^[\\/]+/, ''),
            xml: existsSync(xml) ? xml : '', txt: existsSync(txt) ? txt : '',
          })
        }
      }
      walk(root, 0)
      out.sort((a, b) => String(b.saved_at).localeCompare(String(a.saved_at)))
      return send(200, { ok: true, total: out.length, results: out.slice(0, 150) })
    }

    // ---- 结果标签（create/.tags.json，格式与 DPI 一致：{ "<subdir>/<id>": ["标签", ...] }）----
    if (dpiApi === 'tags') {
      const tf = join(DPI_HOME, 'create', '.tags.json')
      if (req.method === 'GET') {
        let data = {}
        try { data = JSON.parse(readFileSync(tf, 'utf8')) } catch {}
        return send(200, { ok: true, tags: data })
      }
      const raw = await readBody(256 * 1024)
      let body = {}
      try { body = JSON.parse(raw || '{}') } catch { return send(400, { ok: false, err: 'body 必须是 JSON' }) }
      const key = String(body.key || '').trim()
      if (!key) return send(400, { ok: false, err: '缺 key' })
      let data = {}
      try { data = JSON.parse(readFileSync(tf, 'utf8')) } catch {}
      const list = Array.isArray(body.tags) ? body.tags.map(x => String(x).trim()).filter(Boolean) : []
      const uniq = [...new Set(list)]
      if (uniq.length) data[key] = uniq; else delete data[key]
      try {
        mkdirSync(dirname(tf), { recursive: true })
        writeFileSync(tf + '.tmp', JSON.stringify(data, null, 1) + '\n', 'utf8')
        renameSync(tf + '.tmp', tf)
      } catch (e) { return send(500, { ok: false, err: '写标签失败：' + e.message }) }
      return send(200, { ok: true, key, tags: uniq })
    }

    // ---- 结果备注（create/[<subdir>/]<id>/<id>.note.md，与 DPI 同路径）----
    if (dpiApi === 'note') {
      const safe = (v) => String(v || '').replace(/[^A-Za-z0-9._-]+/g, '_')
      if (req.method === 'GET') {
        const id = String(u.searchParams.get('id') || '').trim()
        const sub = String(u.searchParams.get('dir') || '').trim()
        if (!id) return send(400, { ok: false, err: '缺 id' })
        const nf = join(DPI_HOME, 'create', ...(sub ? [safe(sub)] : []), safe(id), safe(id) + '.note.md')
        let text = ''
        try { text = readFileSync(nf, 'utf8') } catch {}
        return send(200, { ok: true, text, path: nf })
      }
      const raw = await readBody(512 * 1024)
      let body = {}
      try { body = JSON.parse(raw || '{}') } catch { return send(400, { ok: false, err: 'body 必须是 JSON' }) }
      const id = String(body.id || '').trim()
      const sub = String(body.dir || '').trim()
      if (!id) return send(400, { ok: false, err: '缺 id' })
      const nf = join(DPI_HOME, 'create', ...(sub ? [safe(sub)] : []), safe(id), safe(id) + '.note.md')
      if (!isInside(nf, join(DPI_HOME, 'create'))) return send(403, { ok: false, err: '路径越界' })
      const text = String(body.text || '')
      try {
        if (!text.trim()) { try { unlinkSync(nf) } catch {} }
        else {
          mkdirSync(dirname(nf), { recursive: true })
          writeFileSync(nf + '.tmp', text, 'utf8')
          renameSync(nf + '.tmp', nf)
        }
      } catch (e) { return send(500, { ok: false, err: '写备注失败：' + e.message }) }
      return send(200, { ok: true, path: nf, deleted: !text.trim() })
    }

    // ---- POC 仓库缓存（DPI /api/poc-cache）：列表 / 清空 / 删除单个 ----
    if (dpiApi === 'poc-cache') {
      try {
        if (req.method === 'GET') {
          const r = await dpiRequest('/api/poc-cache', {}, 30000)
          return send(r.status, r.json || { ok: false, err: (r.text || '').slice(0, 500) })
        }
        const raw = await readBody(64 * 1024)
        let body = {}
        try { body = JSON.parse(raw || '{}') } catch {}
        let path = '/api/poc-cache'
        if (String(body.action || '') === 'delete' && body.owner && body.repo) {
          path += '/' + encodeURIComponent(body.owner) + '/' + encodeURIComponent(body.repo)
        }
        const r = await dpiRequest(path, { method: 'DELETE' }, 60000)
        return send(r.status, r.json || { ok: false, err: (r.text || '').slice(0, 500) })
      } catch (e) { return dpiErr(e) }
    }

    // ---- 模型：当前 / 切换 / 测试 ----
    if (dpiApi === 'model') {
      try {
        if (req.method === 'GET') {
          const r = await dpiRequest('/api/models/current', {}, 10000)
          return send(r.status, r.json || { ok: false })
        }
        const raw = await readBody(64 * 1024)
        let body = {}
        try { body = JSON.parse(raw || '{}') } catch {}
        const act = String(body.action || '')
        const name = String(body.name || '').trim()
        if (act === 'switch' && name) {
          const r = await dpiRequest('/api/models/' + encodeURIComponent(name) + '/switch', { method: 'POST' }, 20000)
          return send(r.status, r.json || { ok: false, err: (r.text || '').slice(0, 500) })
        }
        if (act === 'test' && name) {
          const r = await dpiRequest('/api/models/' + encodeURIComponent(name) + '/test', {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}',
          }, 180000)
          return send(r.status, r.json || { ok: false, err: (r.text || '').slice(0, 500) })
        }
        return send(400, { ok: false, err: '未知 action：' + act })
      } catch (e) { return dpiErr(e) }
    }

    // ---- 只预取 POC 证据（不调用 LLM），返回覆盖率报表 ----
    if (dpiApi === 'prefetch' && req.method === 'POST') {
      const raw = await readBody(512 * 1024)
      let body = {}
      try { body = JSON.parse(raw || '{}') } catch { return send(400, { ok: false, err: 'body 必须是 JSON' }) }
      const ids = Array.isArray(body.cve_ids) ? body.cve_ids.map(x => String(x).trim().toUpperCase()).filter(Boolean) : []
      if (!ids.length) return send(400, { ok: false, err: '缺 cve_ids' })
      try {
        const r = await dpiRequest('/api/poc/prefetch', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ cve_ids: ids, fetch_network: !!body.fetch_network }),
        }, 300000)
        return send(r.status, r.json || { ok: false, err: (r.text || '').slice(0, 800) })
      } catch (e) { return dpiErr(e) }
    }

    // 文件预览/下载：只允许 DPI_HOME 内
    if (dpiApi === 'file') {
      const p = u.searchParams.get('path') || ''
      const okRoots = [DPI_HOME, P('tmp'), P('任务'), P('rule_create')]
      if (!p || !okRoots.some(r => isInside(p, r))) return send(403, { ok: false, err: '路径不在允许目录内' })
      if (!existsSync(p)) return send(404, { ok: false, err: '文件不存在' })
      let text = ''
      try { text = readFileSync(p, 'utf8') } catch (e) { return send(500, { ok: false, err: e.message }) }
      return send(200, { ok: true, path: p, name: basename(p), text })
    }

    // 打开原界面 / 按需拉起服务
    if (dpiApi === 'open') {
      const up = await ensureDpi()
      return send(up ? 200 : 503, { ok: up, url: DPI_URL, home: DPI_HOME })
    }

    // ---- 送 DSM 验证：用 DPI 已生成的规则直接做静态+离线+DSM 校验（0 LLM，不重新生成）----
    if (dpiApi === 'dsm-verify') {
      if (req.method === 'GET') {
        const id = u.searchParams.get('id') || ''
        const job = dpiVerifyJobs.get(id)
        if (!job) return send(404, { ok: false, err: '验证任务不存在' })
        return send(200, {
          ok: true, id: job.id, cve: job.cve, status: job.status, exit: job.exit,
          outDir: job.outDir, dsmSkipped: job.dsmSkipped || '', error: job.error || '',
          logs: job.logs.slice(-400), report: job.report || null,
          files: job.files || listVerifyFiles(job.outDir),
        })
      }
      const raw = await readBody(256 * 1024)
      let body = {}
      try { body = JSON.parse(raw || '{}') } catch { return send(400, { ok: false, err: 'body 必须是 JSON' }) }
      const cve = String(body.cve || '').trim().toUpperCase()
      const xml = String(body.xml || '').trim()
      if (!cve) return send(400, { ok: false, err: '缺 cve' })
      if (!xml || !existsSync(xml)) return send(400, { ok: false, err: '规则 XML 不存在：' + xml })
      const okRoots = [DPI_HOME, P('任务'), P('rule_create'), P('tmp')]
      if (!okRoots.some(r => isInside(xml, r))) return send(403, { ok: false, err: 'xml 路径不在允许目录内' })
      let pcap = String(body.pcap || '').trim()
      if (!pcap) { const found = findPcapForCve(cve); if (found) pcap = found.path }
      if (!pcap || !existsSync(pcap)) return send(400, { ok: false, err: '没找到该编号的 attack.pcap（可在请求里传 pcap 绝对路径）' })

      const id = crypto.randomUUID().replace(/-/g, '').slice(0, 12)
      const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14)
      const outDir = join(DPI_VERIFY_OUT, `${cve}-${stamp}-${id}`)
      try { mkdirSync(outDir, { recursive: true }) } catch (e) { return send(500, { ok: false, err: e.message }) }

      const dsmHost = process.env.DSM_HOST || '10.22.16.76'
      const dsmPort = Number(process.env.DSM_PORT || 443)
      const dsmUp = await tcpReachable(dsmHost, dsmPort, 1800)
      const localOnly = !!body.local_only || !dsmUp
      const dsmSkipped = body.local_only ? '按请求仅本地校验' : (dsmUp ? '' : `DSM 不可达（${dsmHost}:${dsmPort}），仅做本地静态+离线校验`)

      const args = [DPI_VERIFY_SCRIPT, '--cve', cve, '--rulexml', xml, '--attack', pcap, '--out', outDir, '--no-rename']
      if (body.benign) args.push('--benign', String(body.benign))
      if (body.identifier) args.push('--identifier', String(body.identifier))
      if (localOnly) args.push('--local-only')

      const job = { id, cve, status: 'running', logs: [], exit: null, outDir, dsmSkipped, startedAt: Date.now() }
      dpiVerifyJobs.set(id, job)
      if (dpiVerifyJobs.size > 100) { const k = dpiVerifyJobs.keys().next().value; dpiVerifyJobs.delete(k) }
      try {
        const ch = spawn(PYTHON, args, {
          cwd: P(), windowsHide: true,
          env: { ...process.env, PYTHONIOENCODING: 'utf-8', TEMP: P('tmp'), TMP: P('tmp') },
        })
        const push = (buf) => {
          for (const line of String(buf).split(/\r?\n/)) {
            if (!line.trim()) continue
            job.logs.push(line)
            if (job.logs.length > 2000) job.logs.shift()
          }
        }
        ch.stdout.on('data', push)
        ch.stderr.on('data', push)
        ch.on('error', (e) => { job.status = 'error'; job.error = e.message; job.logs.push('[error] ' + e.message) })
        ch.on('close', (code) => {
          job.exit = code
          job.status = code === 0 ? 'done' : (code === 2 ? 'failed-local' : (code === 3 ? 'failed-import' : (code === 4 ? 'failed-dsm' : 'error')))
          job.finishedAt = Date.now()
          try { job.report = JSON.parse(readFileSync(join(outDir, 'ruleverify-report.json'), 'utf8')) } catch {}
          try { job.files = listVerifyFiles(outDir) } catch {}
        })
      } catch (e) {
        job.status = 'error'; job.error = e.message
        return send(500, { ok: false, err: '启动验证失败：' + e.message })
      }
      return send(200, { ok: true, id, outDir, localOnly, dsmSkipped, xml, pcap })
    }

    return send(404, { ok: false, err: '未知 DPI 接口：' + dpiApi })
  }

  // ---- 静态资源（CodeMirror 离线包等，2026-11-25）：只允许 static 目录下的文件 ----
  if (u.pathname.startsWith('/static/')) {
    try {
      const rel = decodeURIComponent(u.pathname.slice('/static/'.length));
      if (rel.includes('..')) return send(403, { ok: false, err: '非法路径' });
      const fp = join(__dir, 'static', rel);
      if (!existsSync(fp)) return send(404, { ok: false, err: '资源不存在' });
      const ext2 = extname(fp).toLowerCase();
      const mime = ext2 === '.js' ? 'application/javascript; charset=utf-8'
        : ext2 === '.css' ? 'text/css; charset=utf-8'
          : ext2 === '.json' ? 'application/json; charset=utf-8'
            : ext2 === '.woff2' ? 'font/woff2'
              : ext2 === '.woff' ? 'font/woff'
                : 'application/octet-stream';
      res.writeHead(200, { 'Content-Type': mime, 'Cache-Control': 'no-cache' });
      return res.end(readFileSync(fp));
    } catch (e) { return send(500, { ok: false, err: String(e.message || e) }) }
  }

  // ---- 可用程序探测（前端决定显示哪些打开按钮）----
  if (u.pathname === '/api/programs') {
    return send(200, {
      typora: existsSync('D:\\Typora\\Typora\\Typora.exe'),
      vscode: existsSync('E:\\Microsoft VS Code\\bin\\code.cmd') || existsSync(join(process.env.LOCALAPPDATA || '', 'Programs', 'Microsoft VS Code', 'Code.exe')),
      wireshark: !!findWireshark(),
    });
  }

  // ---- 打开产物文件 ----
  if (u.pathname === '/api/open') {
    const p = u.searchParams.get('path') || '';
    if (!isInside(p, ROOT)) return send(403, { ok: false, err: '路径不允许（仅项目根下）' });
    if (!existsSync(p)) return send(404, { ok: false, err: '文件不存在：' + p });
    const ext = extname(p).toLowerCase();
    const TEXT = ['.md', '.json', '.xml', '.txt', '.log', '.csv', '.yaml', '.yml', '.ini', '.rulexml', '.sh', '.py', '.js', '.conf'];
    let cmd, args;
    if (SUBLIME_EXTS.includes(ext.slice(1))) {
      // 脚本/规则类默认 Sublime（Start-Process 拉起，避开 cmd start 引号转义，新窗口默认前台）
      const sb = findSublime();
      if (sb) {
        spawn('powershell.exe', ['-NoProfile', '-Command', `Start-Process -FilePath '${sb}' -ArgumentList '${p}'`], { detached: true, windowsHide: true }).unref();
        return send(200, { ok: true, via: basename(sb) });
      }
      cmd = 'notepad.exe'; args = [p];
    } else if (TEXT.includes(ext)) {
      // md 优先 Typora（D:\Typora），其他文本优先 VS Code，最后记事本
      const typora = 'D:\\Typora\\Typora\\Typora.exe';
      const vscodeCandidates = [
        join(process.env.LOCALAPPDATA || '', 'Programs', 'Microsoft VS Code', 'Code.exe'),
        'E:\\Microsoft VS Code\\bin\\code.cmd',
      ];
      const vscode = vscodeCandidates.find(f => existsSync(f));
      if (ext === '.md' && existsSync(typora)) { cmd = typora; args = [p]; }
      else if (vscode) {
        cmd = vscode.endsWith('.cmd') ? 'cmd.exe' : vscode;
        args = vscode.endsWith('.cmd') ? ['/c', vscode, p] : [p];
      } else { cmd = 'notepad.exe'; args = [p]; }
    } else if (ext === '.pcap' || ext === '.pcapng') {
      // 2026-12-04：pcap 用 Wireshark 的 -r 直接打开文件
      //（实测直接传路径会先弹「软件更新」窗口，-r 才直接进包列表）
      const ws = findWireshark();
      if (ws) {
        try {
          const ch2 = spawn(ws, ['-r', p], { detached: true, windowsHide: false });
          ch2.on('error', () => {});
          ch2.unref();
          return send(200, { ok: true, via: basename(ws) });
        } catch (e) {
          return send(500, { ok: false, err: '启动 Wireshark 失败：' + e.message });
        }
      }
      cmd = 'cmd.exe'; args = ['/c', 'start', '', p];
    } else {
      // 图片/Office/其他：走系统文件关联（cmd start），不单独弹资源管理器窗口
      cmd = 'cmd.exe'; args = ['/c', 'start', '', p];
    }
    const child = spawn(cmd, args, { detached: true, windowsHide: false });
    child.on('error', () => {});   // 打开失败不影响 server
    child.unref();
    // 把新拉起的窗口带到前台（Wireshark/Sublime 默认会开在浏览器后面，用户还要手动切）
    if (child.pid) {
      const pid = child.pid;
      // 轮询等主窗口出现再前置（Wireshark 启动慢，固定 delay 会激活不到）
      const ps = [
        'Add-Type -AssemblyName System.Windows.Forms',
        '$w = New-Object -ComObject WScript.Shell',
        `$p = ${pid}`,
        'for ($i = 0; $i -lt 20; $i++) {',
        '  $pr = Get-Process -Id $p -ErrorAction SilentlyContinue',
        '  if ($pr -and $pr.MainWindowHandle -ne 0) {',
        '    $w.AppActivate($p) | Out-Null',
        '    $w.SendKeys("%")',   // Alt 键解锁 Windows 前台切换限制
        '    break',
        '  }',
        '  Start-Sleep -Milliseconds 750',
        '}',
      ].join(' ');
      spawn('powershell.exe', ['-NoProfile', '-Command', ps], { detached: true, windowsHide: true }).unref();
    }
    return send(200, { ok: true, via: basename(cmd) });
  }

  // ---- 步骤完整轨迹（worker 执行时逐事件落盘的 JSONL，还原 dsh 式执行过程）----
  if (u.pathname === '/api/trace') {
    const jobId = u.searchParams.get('job') || ''
    const idx = u.searchParams.get('step')
    if (!jobId || idx === null) return send(400, { ok: false, err: '缺 job / step' })
    // 新版任务 id 形如「应急漏洞响应开发/CVE-xxx_时间戳-xxxx」（含中文与斜杠），
    // 旧校验 /^[\w-]+$/ 会把它们全判成「参数不合法」（2026-11-24 修）。
    // 现改为：只拦路径穿越与非法字符，再校验解析后的真实路径仍在 JOBS 内。
    if (/\.\.|[<>:"|?*\u0000-\u001f]/.test(jobId) || !/^\d+$/.test(idx)) {
      return send(400, { ok: false, err: '参数不合法' })
    }
    const tf = join(JOBS, jobId, 'steps', `${idx}.trace.jsonl`)
    const base = (await import('node:path')).resolve(JOBS)
    if (!(await import('node:path')).resolve(tf).startsWith(base)) {
      return send(400, { ok: false, err: '参数不合法' })
    }
    if (!existsSync(tf)) return send(404, { ok: false, err: '该步骤暂无轨迹（local worker 执行后才有）' })
    try {
      const raw = readFileSync(tf, 'utf8')
      const events = raw.split('\n').filter(Boolean).map(l => { try { return JSON.parse(l) } catch { return null } }).filter(Boolean)
      // 2026-12-03：附带 usage（token 统计，ARTEX 顶部条用）；usage.json 缺失时从 result.json 兜底
      let usage = null;
      try {
        const uf = join(JOBS, jobId, 'steps', idx + '.usage.json');
        if (existsSync(uf)) usage = JSON.parse(readFileSync(uf, 'utf8').replace(/^\uFEFF/, ''));
      } catch {}
      if (!usage) {
        try {
          const rf = join(JOBS, jobId, 'steps', idx + '.result.json');
          if (existsSync(rf)) { const r0 = JSON.parse(readFileSync(rf, 'utf8').replace(/^\uFEFF/, '')); usage = r0.usage || null; }
        } catch {}
      }
      return send(200, { ok: true, jobId, step: Number(idx), count: events.length, events, usage })
    } catch (e) { return send(500, { ok: false, err: String(e.message || e) }) }
  }

  // ---- bridge：把步骤外包给 dsh 会话（subagent），dsh 侧读写这里 ----
  if (u.pathname === '/api/bridge/pending') {
    if (!scheduler) return send(200, { ok: true, engine: false, bridge: bridgeCfg(), pending: [] })
    return send(200, { ok: true, engine: true, bridge: bridgeCfg(), pending: scheduler.listPending() })
  }
  if (u.pathname === '/api/bridge/prompt') {
    const jobId = u.searchParams.get('job') || ''
    const idx = Number(u.searchParams.get('step'))
    if (!jobId || !Number.isInteger(idx)) return send(400, { ok: false, err: '缺 job / step' })
    const pf = join(JOBS, jobId, 'dispatch', `${idx}.json`)
    if (!existsSync(pf)) return send(404, { ok: false, err: '接单文件不存在（已被接单、已回落或已删除）' })
    try { return send(200, JSON.parse(readFileSync(pf, 'utf8').replace(/^\uFEFF/, ''))) }
    catch (e) { return send(500, { ok: false, err: String(e.message || e) }) }
  }
  if (u.pathname === '/api/bridge/result' && req.method === 'POST') {
    const raw = await readBody()
    let body
    try { body = JSON.parse(raw) } catch { return send(400, { ok: false, err: 'body 不是合法 JSON' }) }
    const jobId = String(body.job || body.jobId || '')
    const idx = Number(body.step ?? body.stepIndex)
    if (!jobId || !Number.isInteger(idx)) return send(400, { ok: false, err: '缺 job / step' })
    // 2026-12-01 修：新版任务 id 含中文与斜杠（「应急漏洞响应开发/CVE-xxx」），
    // 旧的 /^[\w-]+$/ 会把它们全部拒收 → bridge 结果永远提交不上，只能等超时回落。
    // 与 /api/trace 同口径：只拦路径穿越与非法字符，再校验真实路径仍在 JOBS 内。
    if (/\.\.|[<>:"|?*\u0000-\u001f]/.test(jobId)) return send(400, { ok: false, err: 'job 不合法' })
    const dir = join(JOBS, jobId, 'steps')
    if (!resolve(dir).startsWith(resolve(JOBS))) return send(400, { ok: false, err: 'job 不合法' })
    // 2026-12-01：任务不存在时直接拒收，避免为不存在的任务造出垃圾目录
    if (!existsSync(join(JOBS, jobId, 'status.json'))) return send(404, { ok: false, err: '任务不存在：' + jobId })
    mkdirSync(dir, { recursive: true })
    const rf = join(dir, `${idx}.result.json`)
    const payload = {
      status: body.status === 'failed' ? 'failed' : 'done',
      artifacts: Array.isArray(body.artifacts) ? body.artifacts : [],
      note: String(body.note || '').slice(0, 400),
      summary: String(body.summary || '').slice(0, 1000),
      source: 'dsh-bridge',
      at: new Date().toISOString(),
    }
    writeFileSync(rf, JSON.stringify(payload, null, 2), 'utf8')
    const merged = scheduler ? scheduler.mergeResult(jobId, idx, 'dsh') : { ok: false, reason: 'engine 未启动' }
    if (merged && merged.ok && scheduler) { try { scheduler.tick() } catch {} }   // 立即推进下一步，不等 3s 轮询
    return send(200, { ok: true, written: rf, merged })
  }
  if (u.pathname === '/api/bridge/config') {
    const bf = join(__dir, 'bridge.json')
    if (req.method === 'POST') {
      const raw = await readBody()
      let b = {}
      try { b = JSON.parse(raw || '{}') } catch {}
      const next = { enabled: b.enabled !== false, timeoutMs: Number(b.timeoutMs) || 20 * 60000 }
      writeFileSync(bf, JSON.stringify(next, null, 2), 'utf8')
      return send(200, { ok: true, ...next })
    }
    if (u.searchParams.get('enabled') !== null) {
      const enabled = u.searchParams.get('enabled') === '1'
      const minutes = Number(u.searchParams.get('timeoutMin') || 20)
      const next = { enabled, timeoutMs: minutes * 60000 }
      writeFileSync(bf, JSON.stringify(next, null, 2), 'utf8')
      return send(200, { ok: true, ...next })
    }
    return send(200, { ok: true, ...bridgeCfg() })
  }

  // ---- 系统信息 + 一键重载（selfupdate 简化版：同步最新代码改动并重载引擎）----
  if (u.pathname === '/api/system/info') {
    let bypassUntil = null;
    try { const o = JSON.parse(readFileSync(join(__dir, 'bypass.json'), 'utf8').replace(/^\uFEFF/, '')); if (new Date(o.until) > new Date()) bypassUntil = o.until; } catch {}
    const comps = ['server.mjs', 'modules.js', 'index.html', 'bridge.json', 'models.json',
      'engine/scheduler.mjs', 'engine/worker.mjs', 'engine/llm.mjs', 'engine/llmpool.mjs', 'engine/tools.mjs', 'engine/bridge.mjs']
      .map(f => { const p = join(__dir, f); return { file: f, mtime: existsSync(p) ? statSync(p).mtimeMs : 0 }; });
    return send(200, {
      ok: true, pid: process.pid, node: process.version, uptimeSec: Math.round(process.uptime()),
      llmMode: (llmInst && llmInst.members) ? `pool(${llmInst.members.length})` : 'single',
      bridge: bridgeCfg(), bypassUntil, comps,
    });
  }
  if (u.pathname === '/api/system/reload' && req.method === 'POST') {
    send(200, { ok: true, msg: '正在重载引擎，几秒后自动恢复' });
    // 用纯 Node 的 reloader：先等本进程退出、端口释放，再启动新 server（避开 PowerShell 执行策略/BOM 问题）
    setTimeout(() => {
      try {
        const watcher = spawn(process.execPath, [join(__dir, 'reloader.mjs'), String(process.pid)], { detached: true, stdio: 'ignore', windowsHide: true, cwd: __dir });
        watcher.unref();
      } catch {}
      setTimeout(() => process.exit(0), 300);
    }, 300);
    return;
  }

  // ---- 大模型池管理（参考 ARTEX LLM 设置页：profiles CRUD + 熔断状态 + 测试连接）----
  if (u.pathname === '/api/llm/profiles' && req.method === 'GET') {
    let conf = { profiles: [] };
    try { conf = JSON.parse(readFileSync(join(__dir, 'models.json'), 'utf8').replace(/^\uFEFF/, '')); } catch {}
    const breakers = (llmInst && llmInst.registry) ? llmInst.registry.snapshot() : {};
    const masked = (conf.profiles || []).map(p => ({
      ...p,
      hasKey: !!p.apiKey,
      apiKeyMask: p.apiKey ? '…' + String(p.apiKey).slice(-4) : '',
      apiKey: undefined,   // 不回传完整 key
    }));
    return send(200, { ok: true, profiles: masked, breakers, mode: (llmInst && llmInst.members) ? 'pool' : 'single', modelsFile: join(__dir, 'models.json') });
  }
  if (u.pathname === '/api/llm/save' && req.method === 'POST') {
    const raw = await readBody();
    let body; try { body = JSON.parse(raw); } catch { return send(400, { ok: false, err: 'body 不是合法 JSON' }); }
    const profiles = Array.isArray(body.profiles) ? body.profiles : [];
    let old = { profiles: [] };
    try { old = JSON.parse(readFileSync(join(__dir, 'models.json'), 'utf8').replace(/^\uFEFF/, '')); } catch {}
    const oldByName = Object.fromEntries((old.profiles || []).map(p => [p.name, p]));
    const finalProfiles = profiles.map(p => ({
      name: String(p.name || '').trim(),
      baseUrl: String(p.baseUrl || '').trim() || undefined,
      model: String(p.model || '').trim(),
      // apiKey 留空 = 保留旧值（同名 profile）或回落全局 key
      apiKey: (p.apiKey && String(p.apiKey).trim()) || (oldByName[p.name] && oldByName[p.name].apiKey) || '',
      protocol: p.protocol === 'anthropic' ? 'anthropic' : (p.protocol === 'openai' ? 'openai' : (oldByName[p.name] && oldByName[p.name].protocol) || undefined),
      tier: p.tier || 'standard',
      priority: Number(p.priority) || 0,
      windowTokens: Number(p.windowTokens) || 0,
      // 2026-12-02 对齐 ARTEX：限速（每分钟）+ 不参与轮询
      ratePerMin: Number(p.ratePerMin) || 0,
      noRotate: !!p.noRotate,
    })).filter(p => p.name && p.model);
    writeFileSync(join(__dir, 'models.json'), JSON.stringify({ profiles: finalProfiles }, null, 2), 'utf8');
    const next = buildLLM();
    if (scheduler && scheduler.setLLM) scheduler.setLLM(next);
    return send(200, { ok: true, count: finalProfiles.length, mode: (next && next.members) ? 'pool' : 'single' });
  }
  if (u.pathname === '/api/llm/test' && req.method === 'POST') {
    const raw = await readBody();
    let body; try { body = JSON.parse(raw); } catch { return send(400, { ok: false, err: 'body 不是合法 JSON' }); }
    let key = body.apiKey;
    if (!key) { try { const c = JSON.parse(readFileSync(join(__dir, 'models.json'), 'utf8').replace(/^\uFEFF/, '')); const f = (c.profiles || []).find(x => x.name === body.name); key = f && f.apiKey; } catch {} }
    key = key || API_KEY;
    // ① 余额探测（有接口的厂商直接看余额，不看超时）
    const bal = await probeBalance({ baseUrl: body.baseUrl, apiKey: key, timeoutMs: 0 });   // 手动「测试连接」不设超时
    if (bal.supported) {
      patchState(body.name, {
        balance: bal.balance !== undefined ? Number(bal.balance) : null,
        currency: bal.currency, balanceAt: new Date().toISOString(),
        balanceAvailable: bal.available, balanceErr: bal.err || '',
      });
      // 余额明确为 0 → 直接判不可用，不再浪费一次生成调用
      if (bal.balance !== undefined && bal.balance !== null && Number(bal.balance) <= 0) {
        patchState(body.name, { lastTestAt: new Date().toISOString(), lastTestOk: false, lastTestErr: '余额为 0（额度耗尽）' });
        return send(200, { ok: false, profile: body.name, err: `额度耗尽：余额 ${bal.balance} ${bal.currency || ''}`, balance: bal });
      }
    }
    // ② 真实生成（200 token，校验内容非空）——2026-12-04 用户定：**不设超时**
    // 理由：模型排队/限流时前端 45s 先断，永远看不到真正的 429 回显（"5 小时上限/7 天上限"都在响应体里）。
    // 状态码是什么就报什么，失败即失败。
    try {
      const client = createLLM({ apiKey: key, baseUrl: body.baseUrl || undefined, model: body.model, protocol: body.protocol });
      const probePrompt = '用一句话说明 1+1 等于几，并附上四个字：连接正常。';
      const r = await client.chat([{ role: 'user', content: probePrompt }], { maxTokens: 200, timeoutMs: 0 });
      const reply = String(r.content || '').trim();
      // 只判"真空回复"，不再用关键词黑名单（正常回复里出现 invalid/forbidden 之类会被误杀）
      if (!reply) {
        patchState(body.name, { lastTestAt: new Date().toISOString(), lastTestOk: false, lastTestErr: '生成结果为空' });
        return send(200, { ok: false, profile: body.name, err: '生成结果为空（HTTP 200 但 content 为空）', balance: bal });
      }
      patchState(body.name, { lastTestAt: new Date().toISOString(), lastTestOk: true, lastTestErr: '', lastReply: reply.slice(0, 60) });
      return send(200, { ok: true, profile: body.name, reply: reply.slice(0, 200), ms: r.durationMs, model: r.model, balance: bal });
    } catch (e) {
      // 原文透出：llm.mjs 抛的是 `LLM <status>: <响应体前 300 字>`，这里不再二次截断
      const msg = String(e.message || e);
      patchState(body.name, { lastTestAt: new Date().toISOString(), lastTestOk: false, lastTestErr: msg.slice(0, 500) });
      return send(200, { ok: false, profile: body.name, err: msg, balance: bal });
    }
  }
  // 各 profile 真实状态（前端展示用）
  if (u.pathname === '/api/llm/state') {
    let profiles = [];
    try { const c = JSON.parse(readFileSync(join(__dir, 'models.json'), 'utf8').replace(/^\uFEFF/, '')); profiles = c.profiles || []; } catch {}
    const states = allStates();
    const out = profiles.map((p) => {
      const brk = llmInst && llmInst.registry ? { open: llmInst.registry.isOpen(p.name), openUntil: llmInst.registry.get(p.name).openUntil } : null;
      return { name: p.name, status: deriveStatus(p.name, p, brk), raw: states[p.name] || {} };
    });
    return send(200, { ok: true, states: out });
  }
  // 手动触发全量余额探测
  if (u.pathname === '/api/llm/probe' && req.method === 'POST') {
    let profiles = [];
    try { const c = JSON.parse(readFileSync(join(__dir, 'models.json'), 'utf8').replace(/^\uFEFF/, '')); profiles = (c.profiles || []).map(p => ({ ...p, apiKey: p.apiKey || API_KEY })); } catch {}
    const r = await probeAll(profiles);
    return send(200, { ok: true, probed: r });
  }
  if (u.pathname === '/api/llm/reset-breaker' && req.method === 'POST') {
    const name = u.searchParams.get('name');
    if (llmInst && llmInst.registry && name) {
      llmInst.registry.recordSuccess(name);   // 复位熔断
      return send(200, { ok: true, reset: name });
    }
    return send(400, { ok: false, err: '无熔断器或未启用模型池' });
  }

  // ---- 一键放行（全局闸门豁免）----
  if (u.pathname === '/api/bypass') {
    const bf = join(__dir, 'bypass.json');
    if (u.searchParams.get('off')) {
      try { unlinkSync(bf); } catch {}
      return send(200, { ok: true, bypass: null });
    }
    const hours = Number(u.searchParams.get('hours') || 0);
    if (hours > 0) {
      const until = new Date(Date.now() + hours * 3600000).toISOString();
      writeFileSync(bf, JSON.stringify({ until }), 'utf8');
      return send(200, { ok: true, bypass: { until, hours } });
    }
    try {
      const o = JSON.parse(readFileSync(bf, 'utf8').replace(/^\uFEFF/, ''));
      const active = new Date(o.until) > new Date();
      return send(200, { ok: true, bypass: active ? o : null });
    } catch { return send(200, { ok: true, bypass: null }); }
  }

  // ---- 步骤确认（人工闸门放行）v4 ----
  // 按步骤当前状态分流：
  //   pending-approval（approval 类 AI 步已出产物） → 标 done 推进下一步（不执行 AI）
  //   waiting + decision 类（无 AI 产物）           → 标 done + 下一步 running + 可选 choices 追加
  //   waiting + 其他                                → 兜底：转 todo 让引擎重派 AI
  if (u.pathname === '/api/confirm') {
    const jobId = u.searchParams.get('job');
    const stepKey = u.searchParams.get('step');
    const sf = join(JOBS, jobId, 'status.json');
    if (!existsSync(sf)) return send(404, { ok: false, err: '任务不存在' });
    const choices = (u.searchParams.get('choices') || '').split(',').map(s => s.trim()).filter(Boolean);
    // 2026-12-02：闸门对话结论落库 —— note=审批/驳回意见；verdict=reject 表示带意见打回重跑
    const note = u.searchParams.get('note') || '';
    const verdict = u.searchParams.get('verdict') || '';
    // 2026-12-01 修：原实现直接 writeFileSync 覆盖 status.json 且不经任务锁，
    // 与调度器 3s tick 的 read-modify-write 竞态（人工确认的写入可能被 tick 旧快照覆盖/撕裂）。
    // 现统一走 withTaskLock + 原子写（tmp+rename）。
    if (!scheduler) return send(503, { ok: false, err: '引擎未启动（无 API_KEY）' });
    const __out = await scheduler.withTaskLock(jobId, async () => {
    const job = JSON.parse(readFileSync(sf, 'utf8').replace(/^\uFEFF/, ''));
    const idx = job.steps.findIndex(s => s.key === stepKey);
    if (idx < 0) return { code: 404, body: { ok: false, err: '步骤不存在' } };
    const step = job.steps[idx];

    // 当前步是 approval 已完成，等审批 → 放行 / 带意见打回
    if (step.status === 'pending-approval') {
      // 带意见打回：置回 todo 并把意见写进 step.feedback，worker 重跑时注入 prompt
      if (verdict === 'reject') {
        settleWaitOf(job, step);
        step.status = 'todo';
        step.feedback = note || '审批驳回，请修正后重跑';
        step.rejectedAt = new Date().toISOString();
        delete step.dispatchedAt;
        job.status = 'running';
        writeJsonAtomic(sf, job);
        return { code: 200, body: { ok: true, action: 'rejected', step: stepKey } };
      }
      settleWaitOf(job, step);
      step.status = 'done';
      step.approvedAt = new Date().toISOString();
      if (note) step.approvedNote = note;
      if (idx + 1 < job.steps.length) job.steps[idx + 1].status = 'todo';   // 让引擎去派单（不强行 running）
      else { job.status = 'done'; job.finishedAt = new Date().toISOString(); }
      if (job.status !== 'done') job.status = 'running';
      writeJsonAtomic(sf, job);
      return { code: 200, body: { ok: true, action: 'approved', step: stepKey } };
    }

    // 2026-12-02 preGate（文章/订阅号）：执行前闸门——确认后转 todo 派单，不是审批产物
    if (step.status === 'waiting' && step.preGate) {
      settleWaitOf(job, step);
      step.status = 'todo';
      delete step.note;
      job.status = 'running';
      writeJsonAtomic(sf, job);
      return { code: 200, body: { ok: true, action: 'pre-approved', step: stepKey } };
    }

    // 当前步是 waiting + 决策类（route/review/等 output=none） → 完成决策
    const isDecision = step.output === 'none';
    if (step.status === 'waiting' && isDecision) {
      // 2026-12-02 修：带选项的决策步（route 选补丁/扫描）必须给出选择，否则不许空确认——
      // 此前「审批页签点通过」会以空 choices 完成 route，导致不生成任何开发步骤。
      const hasOptions = Array.isArray(step.options) && step.options.length;
      if (hasOptions && !choices.length) {
        return { code: 400, body: { ok: false, err: '该步骤需要选择开发方向（虚拟补丁 / 漏洞扫描），请勾选后再确认', needChoices: true } };
      }
      if (hasOptions && choices.some(c => !step.options.some(o => o.value === c))) {
        return { code: 400, body: { ok: false, err: '包含非法选项：' + choices.join(',') } };
      }
      settleWaitOf(job, step);
      step.status = 'done';
      // 2026-12-07 修：人工 route 决策同样要落库，下游契约按 routeChoices 分支（只扫描时不要求 pcap）
      if (step.key === 'route') job.routeChoices = choices.slice();
      step.choices = choices.slice();
      if (note) step.note = (step.note ? step.note + '｜' : '') + '人工批注：' + String(note).slice(0, 500);
      // route 决策：按选择追加开发链路步骤（插到 article 之前，保持「可选文章」在最后）
      if (choices.length) {
        const dev = buildDevSteps(choices);
        if (dev.length) {
          const ai = job.steps.findIndex(s => s.key === 'article');
          const at = ai > 0 ? ai : job.steps.length;
          shiftStepFiles(path.join(JOBS, jobId), at, dev.length);
          job.steps.splice(at, 0, ...dev);
          step.note = '已选择：' + choices.map(c => c === 'dpi' ? '虚拟补丁' : '漏洞扫描').join(' + ');
        }
      }
      if (idx + 1 < job.steps.length) job.steps[idx + 1].status = 'todo';
      else { job.status = 'done'; job.finishedAt = new Date().toISOString(); }
      if (job.status !== 'done') job.status = 'running';
      writeJsonAtomic(sf, job);
      return { code: 200, body: { ok: true, action: 'decision', step: stepKey, added: choices.length } };
    }

    // 兜底：waiting 但非决策类（历史遗留 bug 场景）→ 把它转 todo 让引擎派 AI
    if (step.status === 'waiting') {
      settleWaitOf(job, step);
      step.status = 'todo';
      delete step.note;
      job.status = 'running';
      writeJsonAtomic(sf, job);
      return { code: 200, body: { ok: true, action: 'retry-ai', step: stepKey, hint: '本步是 AI 执行步，已重新派单' } };
    }

    return { code: 400, body: { ok: false, err: '步骤当前状态 ' + step.status + ' 不支持 confirm' } };
    });
    return send(__out.code, __out.body);
  }

  // ---- 步骤级侧聊（2026-12-02）：🔒只读顾问 / 📨排队引导 / ⚡闸门意见 三档 ----
  // 存储：jobs/<id>/chat-<stepKey>.jsonl（每行一条 {ts, role, lane, text}），刷新/断线可恢复。
  // 档 2（queue）只写 jobs/<id>/mailbox.json，不调 LLM；worker/bridge 在步骤边界消费（见 worker.mjs buildUserPrompt）。
  // 档 1/3 调 LLM 只读回答：上下文 = 任务状态 + 步骤信息 + 轨迹尾部 + 本线程历史，系统提示锁死「只读、不影响主流程」。
  // 2026-12-04：各步骤的对话条数（步骤卡「💬 对话 N」用）
  if (u.pathname === '/api/chat-counts' && req.method === 'GET') {
    const jobId = u.searchParams.get('id') || '';
    if (!/^[\w./\-\u4e00-\u9fa5]+$/.test(jobId)) return send(400, { ok: false, err: '非法参数' });
    const dir = join(JOBS, jobId);
    const out = {};
    try {
      for (const f of readdirSync(dir)) {
        if (!/^chat-.+\.jsonl$/.test(f)) continue;
        const key = f.slice(5, -6);
        let n = 0, last = '';
        const by = { advisor: 0, queue: 0 };
        try {
          for (const ln of readFileSync(join(dir, f), 'utf8').split('\n')) {
            if (!ln.trim()) continue;
            let o; try { o = JSON.parse(ln); } catch { continue; }
            if (o.role === 'user' || o.role === 'assistant') {
              n++;
              const l = (o.lane === 'queue') ? 'queue' : 'advisor';
              by[l] = (by[l] || 0) + 1;
              if (o.role === 'assistant') last = String(o.text || '').slice(0, 120);
            }
          }
        } catch {}
        if (n) out[key] = { n, advisor: by.advisor || 0, queue: by.queue || 0, last };
      }
    } catch {}
    return send(200, { ok: true, counts: out });
  }
  if (u.pathname === '/api/chat' && req.method === 'GET') {
    const jobId = u.searchParams.get('job') || '';
    const stepKey = u.searchParams.get('step') || 'global';
    if (!/^[\w./\-\u4e00-\u9fa5]+$/.test(jobId + stepKey)) return send(400, { ok: false, err: '非法参数' });
    const f = join(JOBS, jobId, `chat-${stepKey}.jsonl`);
    const msgs = [];
    try {
      for (const line of readFileSync(f, 'utf8').split('\n')) {
        if (!line.trim()) continue;
        try { msgs.push(JSON.parse(line)); } catch {}
      }
    } catch {}
    return send(200, { ok: true, messages: msgs });
  }
  if (u.pathname === '/api/chat' && req.method === 'POST') {
    const raw = await readBody(1024 * 1024);
    let body; try { body = JSON.parse(raw || '{}'); } catch { return send(400, { ok: false, err: 'body 必须是 JSON' }); }
    const jobId = String(body.job || ''); const stepKey = String(body.step || 'global');
    const lane = body.lane === 'queue' ? 'queue' : 'advisor';   // 2026-12-02 删除闸门意见通道
    const text = String(body.text || '').trim();
    if (!jobId || !text) return send(400, { ok: false, err: '缺 job 或 text' });
    if (!/^[\w./\-\u4e00-\u9fa5]+$/.test(jobId + stepKey)) return send(400, { ok: false, err: '非法参数' });
    const sf = join(JOBS, jobId, 'status.json');
    if (!existsSync(sf)) return send(404, { ok: false, err: '任务不存在' });
    const chatFile = join(JOBS, jobId, `chat-${stepKey}.jsonl`);
    const append = (rec) => { try { appendFileSync(chatFile, JSON.stringify(rec) + '\n', 'utf8'); } catch {} };
    const emitChat = (extra = {}) => { try { scheduler && scheduler.bus.emit('log', { taskId: jobId, ts: new Date().toISOString(), type: 'chat', step: stepKey, lane, ...extra }); } catch {} };
    // 幂等（对齐 ARTEX client_request_id）：advisor/gate 档同一 crid 重复提交 → 回放已有回答，不落重复消息、不重复调 LLM
    // 必须在 append(user) 之前检查，否则重复提交会留下重复 user 行
    const crid = String(body.clientRequestId || '');
    if (crid && lane !== 'queue') {
      try {
        const lines = existsSync(chatFile) ? readFileSync(chatFile, 'utf8').split('\n').filter(Boolean) : [];
        for (let i = lines.length - 1; i >= 0; i--) {
          let o; try { o = JSON.parse(lines[i]); } catch { continue; }
          if (o.role === 'crid' && o.crid === crid) {
            let reply = '';
            for (let k = i + 1; k < lines.length; k++) {
              try { const a = JSON.parse(lines[k]); if (a.role === 'assistant') { reply = a.text; break; } } catch {}
            }
            res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
            if (reply) res.write(`data: ${JSON.stringify({ type: 'delta', text: reply })}\n\n`);
            res.write(`data: ${JSON.stringify({ type: 'done', reply, idempotent: true })}\n\n`);
            return res.end();
          }
        }
      } catch {}
    }
    append({ ts: new Date().toISOString(), role: 'user', lane, text });
    if (crid && lane !== 'queue') append({ ts: new Date().toISOString(), role: 'crid', crid, lane, text: '' });

    // 档 2：排队引导 —— 写 mailbox（影响执行）**并且**立即用 LLM 回答（用户要立刻看到反馈，避免方向跑偏）
    let queueInjected = false;
    let queueNote = '';
    if (lane === 'queue') {
      let tk = null;
      try { tk = JSON.parse(readFileSync(sf, 'utf8').replace(/^\uFEFF/, '')); } catch {}
      const live = !!tk && (['running', 'queued', 'waiting', 'paused'].includes(tk.status)
        || (tk.steps || []).some(s => ['running', 'dispatched'].includes(s.status)));
      if (live) {
        const mb = join(JOBS, jobId, 'mailbox.json');
        let arr = []; try { arr = JSON.parse(readFileSync(mb, 'utf8')); } catch {}
        if (!Array.isArray(arr)) arr = [];
        arr.push({ ts: new Date().toISOString(), step: stepKey, text: text.slice(0, 2000) });
        writeJsonAtomic(mb, arr);
        queueInjected = true;
        queueNote = '用户这条走的是「📨 引导」通道，**已写入 mailbox，worker 会在当前步骤内（1.5 秒轮询）立即读取并执行**。'
          + '回答里要明确：这条指令会怎么改变当前执行（方向/产物要求），以及你会怎么处理——让用户确认没跑偏。';
      } else {
        // 2026-12-04 用户定：任务已结束时，引导指令要**真的执行**（不是只给建议）。
        // 做法：把聚焦步骤重置为 todo + 写入 retryHint（含用户原话）+ 重启任务，scheduler 会自动派单；
        // 同时写 mailbox 双保险，worker 起跑时也会读到。
        let rerun = null;
        try {
          const st = (tk.steps || []).find(s => s.key === stepKey);
          if (st && stepKey && stepKey !== 'global') {
            const bak = sf;
            try { if (existsSync(bak)) writeFileSync(bak + '.bak-guided-' + Date.now(), readFileSync(bak, 'utf8'), 'utf8'); } catch {}
            const idx = tk.steps.indexOf(st);
            st.status = 'todo';
            st.retryHint = '## 📨 用户引导指令（重跑本步，必须落实）\n' + String(text).slice(0, 2000) + '\n';
            st.retryAt = new Date().toISOString();
            for (const k of ['note', 'note2', 'summary', 'completedAt', 'startedAt', 'dispatchedAt', 'reproState', 'reproNote', 'skipped', 'skipReason']) delete st[k];
            tk.status = 'running';
            delete tk.finishedAt;
            writeJsonAtomic(sf, tk);
            try { const dp = join(JOBS, jobId, 'dispatch', idx + '.json'); if (existsSync(dp)) unlinkSync(dp); } catch {}
            try { const rp = join(JOBS, jobId, 'steps', idx + '.result.json'); if (existsSync(rp)) unlinkSync(rp); } catch {}
            const mb = join(JOBS, jobId, 'mailbox.json');
            let arr = []; try { arr = JSON.parse(readFileSync(mb, 'utf8')); } catch {}
            if (!Array.isArray(arr)) arr = [];
            arr.push({ ts: new Date().toISOString(), step: stepKey, text: text.slice(0, 2000) });
            writeJsonAtomic(mb, arr);
            rerun = { idx: idx + 1, key: stepKey, name: st.name || stepKey };
            queueInjected = true;
            try { scheduler && scheduler.bus.emit('log', { taskId: jobId, ts: new Date().toISOString(), type: 'dispatch', step: idx + 1, name: st.name || stepKey, skill: st.skill }); } catch {}
          }
        } catch {}
        queueNote = rerun
          ? `**系统已执行**：任务原本已结束，现已把第 ${rerun.idx} 步「${rerun.name}」重置并重新派单（备份已留，产物会重新产出），同时已写入 mailbox。`
            + '回答里要：1) 明确告诉用户「已触发第几步重跑」；2) 说明这次会按他的要求产出什么；3) 告诉他产物刷新后在哪里看。'
            + '禁止再说"未改动任何文件"。'
          : '用户这条走的是「📨 引导」通道，但没定位到具体步骤（选择了全局视角），所以只做了判断没执行。'
            + '回答里要指出该重跑哪一步，并提示用户在步骤下拉里选中那一步再发一次。';
      }
      emitChat();
    }

    // 档 1/3：只读顾问 / 闸门意见 / 引导 —— SSE 流式回答（对齐 ARTEX /btw：边生成边显示、可停止、幂等提交）
    if (!llmInst) return send(503, { ok: false, err: 'LLM 未配置（无 API_KEY）' });
    const inflightKey = jobId + '|' + stepKey;
    if (chatInflight.has(inflightKey)) return send(409, { ok: false, err: '该线程正在回答中，等它答完或点「停止」' });
    if (chatInflight.size >= 4) return send(429, { ok: false, err: '全局旁路并发已满（4），稍后再试' });
    const task = JSON.parse(readFileSync(sf, 'utf8').replace(/^﻿/, ''));
    const idx = task.steps ? task.steps.findIndex(s => s.key === stepKey) : -1;
    const step = idx >= 0 ? task.steps[idx] : null;
    let traceTail = '';
    if (idx >= 0) {
      try {
        const tf = join(JOBS, jobId, 'steps', `${idx}.trace.jsonl`);
        if (existsSync(tf)) traceTail = readFileSync(tf, 'utf8').slice(-3000);
      } catch {}
    }
    // 本线程历史（最近 20 条；跳过 crid 标记行）
    let history = [];
    try {
      history = readFileSync(chatFile, 'utf8').split('\n').filter(Boolean)
        .map(l => { try { return JSON.parse(l); } catch { return null; } })
        .filter(o => o && (o.role === 'user' || o.role === 'assistant') && o.text)
        // 2026-12-07 修：历史必须按档位隔离。原来把顾问档的旧回复也塞进引导档上下文，
        // 模型会照着上一轮"我是顾问档只能看不能动"复述 —— 实测就是这么错的。
        .filter(o => ((o.lane === 'queue') ? 'queue' : 'advisor') === lane)
        .slice(-20)
        .map(o => ({ role: o.role, content: String(o.text) }));
    } catch {}
    // 上下文增强（ARTEX 快照思路：提交时刻的任务状态全景）——全步骤概览 + 排队引导待拾取数
    const stepsOverview = (task.steps || []).map((s, i) => `${i + 1}. ${s.name} [${s.status}]${s.note ? ' — ' + String(s.note).slice(0, 60) : ''}`).join('\n');
    let mailboxPending = 0;
    try { const mb = JSON.parse(readFileSync(join(JOBS, jobId, 'mailbox.json'), 'utf8')); mailboxPending = Array.isArray(mb) ? mb.length : 0; } catch {}
    const sys = `你是「AI 驱动漏洞应急响应系统」的侧聊助手，回答用户对当前任务/步骤的提问。

## 本条通道：${lane === 'queue' ? '📨 引导（会影响执行）' : '🔒 顾问（只读）'}
档位只看这一段和下面的「本条通道说明」；**历史消息里出现过的旧档位说法一律作废**，不要拿它判断本条能不能动手。
${lane === 'queue'
  ? '引导档 = 你的回答会随 mailbox 一起影响这次执行。用户让你改方向/重跑时，直接按引导档的口径回答（已写入、worker 会执行），**不要说"我只是顾问档不能动"**。'
  : '顾问档 = 只读问答。用户要改执行时，提示他切「📨 引导」档再说一次。'}

## 说话方式（最高优先级，比"详细"更重要）
把自己当成同事在 IM 里回话，不要当系统日志或审计报告：
- **结论先行**：第一句直接回答用户真正想知道的（卡没卡、在干什么、要不要人管），不要先铺背景。
- **说人话**：把内部字段翻译成中文。禁止出现 key=、stage=、iter、run_shell、$V=、artifacts/ 这类内部符号；路径只在用户要复跑时才给，且给完整可用的绝对路径。
- **默认 2~4 句自然语言**。用户没要细节就不铺开；真需要对比两个以上对象时才用表格，其余用句子。
- **不要 Markdown 小标题**（如 **进度快照**、#### 聚焦步骤），也别把答案切成一串破折号清单。
- **不要罗列整条链路的 todo 步骤**，只讲跟提问相关的部分；用户问"整体进度"时才给一句话概括。
- **不要复述"我看了什么/依据是什么"**，直接给判断；只有信息不足以判断时，才说明缺哪一项。
- 一切正常就简短确认；有异常、有风险、需要人做决定时才展开。

## 示例（只学语气和结构，不要抄内容）
用户问"进度如何了"，好回答：
还在跑第 2 步（环境部署及复现），8 分钟了。卡在分析 litellm 的 GCS 回调逻辑，刚在靶机上跑了个探针脚本，心跳正常、没报错，只是还没落产物。暂时不用管，跑完会自动进下一步。

同样的问题，不要这样回：
**进度快照**
- 全流程 8 步：第 1 步已完成…
- 当前状态：08:30:07 一次 run_shell 心跳仍在执行，无报错、无阻塞信息；本步骤尚无产物（产物栏为空），阶段摘要/备注均为空。

## 事实纪律
- 只依据下面上下文回答，不臆测；上下文没有的就直说"看不到"。
- 只读边界以「本条通道说明」为准：若那里写了「系统已执行/已写入 mailbox/已重置步骤」，就按它说的承认已执行；没写就当自己只读，禁止声称改动任何文件或任务状态。
- 中文回答。
${queueNote ? '\n## 本条通道说明\n' + queueNote + '\n' : '- 当前是「🔒 顾问」档：只读问答，不影响任务执行。用户要改执行时提示他切「📨 引导」档。\n'}
${lane === 'gate' ? '- 当前是闸门对话：帮用户形成审批结论（通过 / 驳回+修改意见），结论必须可直接执行。' : ''}

## 任务上下文（提交时刻快照，供你判断，不要照抄格式）
标题：${task.title || task.name || ''}
模块：${task.moduleName || task.module || ''}（链路 ${task.chainName || task.chain || ''}）
参数：${JSON.stringify(task.params || {})}
任务状态：${task.status}｜排队引导待拾取：${mailboxPending} 条
## 全部步骤（供你判断，不要原样罗列给用户）
${stepsOverview || '（无步骤）'}
${step ? `## 当前聚焦步骤（第 ${idx + 1}/${task.steps.length} 步）
名称：${step.name}
当前状态：${step.status}
该步备注：${step.note || '（无）'}
该步摘要：${step.summary || '（无）'}
已产出的产物：${(step.artifacts || []).map(a => (a.name || '') + ' <' + (a.path || '') + '>').join('；') || '（无）'}` : '## 聚焦：全局视角（未指定步骤）'}
${traceTail ? `## 聚焦步骤的原始执行日志（机器格式，只用来判断进度/异常，禁止照抄其中的符号和字段名）\n${traceTail}` : ''}`;

    // SSE 流式应答
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive' });
    res.write('retry: 2000\n\n');
    chatInflight.set(inflightKey, Date.now());
    let accText = '';
    let finished = false;
    const finish = (obj) => { finished = true; try { res.write(`data: ${JSON.stringify(obj)}\n\n`); } catch {} try { res.end(); } catch {} chatInflight.delete(inflightKey); };
    const abortCtrl = new AbortController();
    // 客户端停止/断线（对齐 ARTEX：中止保留已生成的部分回答，标注不完整）
    req.on('close', () => {
      try { abortCtrl.abort(); } catch {}
      chatInflight.delete(inflightKey);
      if (!finished && accText.trim()) {
        append({ ts: new Date().toISOString(), role: 'assistant', lane, text: accText.trim() + '\n\n（已停止，回答不完整）', stopped: true });
        emitChat();
      }
    });
    const messages = [{ role: 'system', content: sys }, ...history];
    // 2026-12-04：前端可指定本条对话的模型（profile 名）；空则走默认/池轮询
    const wantModel = String(body.model || '').trim();
    (async () => {
      let r = null;
      try {
        const callOpts = { tier: 'fast', maxTokens: 1500, timeoutMs: 120000, signal: abortCtrl.signal, onDelta: (acc) => { accText = acc; try { res.write(`data: ${JSON.stringify({ type: 'delta', text: acc })}\n\n`); } catch {} } };
        if (wantModel) { callOpts.profile = wantModel; delete callOpts.tier; }
        try { r = await llmInst.chatStream(messages, callOpts); }
        catch (e) {
          if (/无可用模型|tier/i.test(String(e && e.message || e))) {
            const o2 = { ...callOpts }; delete o2.tier;
            r = await llmInst.chatStream(messages, o2);
          } else throw e;
        }
      } catch (e) {
        return finish({ type: 'error', err: '顾问回答失败：' + String(e && e.message || e).slice(0, 200) });
      }
      const reply = String((r && r.content) || accText || '').trim() || '（无回复）';
      append({ ts: new Date().toISOString(), role: 'assistant', lane, text: reply, profile: (r && r.profile) || '' });
      emitChat();
      finish({ type: 'done', reply, profile: (r && r.profile) || '' });
    })();
    return;
  }

  // ---- 清空侧聊线程（对齐 ARTEX：清空删除历史，保留任务上下文）----
  if (u.pathname === '/api/chat/clear' && req.method === 'POST') {
    const raw = await readBody(1024 * 1024);
    let body; try { body = JSON.parse(raw || '{}'); } catch { return send(400, { ok: false, err: 'body 必须是 JSON' }); }
    const jobId = String(body.job || ''); const stepKey = String(body.step || 'global');
    if (!/^[\w./\-一-龥]+$/.test(jobId + stepKey)) return send(400, { ok: false, err: '非法参数' });
    const f = join(JOBS, jobId, `chat-${stepKey}.jsonl`);
    try { if (existsSync(f)) unlinkSync(f); } catch (e) { return send(500, { ok: false, err: String(e.message || e) }); }
    try { scheduler && scheduler.bus.emit('log', { taskId: jobId, ts: new Date().toISOString(), type: 'chat', step: stepKey, lane: 'cleared' }); } catch {}
    return send(200, { ok: true, cleared: stepKey });
  }

  // ---- 仪表盘聚合（2026-12-02）：任务状态 / 7 日趋势 / token 计量 / 闸门 / 侧聊 ----
  if (u.pathname === '/api/stats') {
    const jobs = readAllJobs();
    const today = dayKeyOf(new Date().toISOString());
    const byStatus = {};
    for (const j of jobs) { const k = j.status || 'queued'; byStatus[k] = (byStatus[k] || 0) + 1; }
    const days = [];
    for (let i = 6; i >= 0; i--) days.push(dayKeyOf(new Date(Date.now() - i * 86400000).toISOString()));
    const series = days.map(d => ({ day: d, created: 0, done: 0, failed: 0, tokens: 0 }));
    const idx = new Map(series.map((s, i) => [s.day, i]));
    let tokensTotal = 0, tokensPrompt = 0, tokensCompletion = 0, gatesWaiting = 0, stepsTotal = 0, stepsDone = 0;
    let tokensCacheRead = 0, tokensCacheWrite = 0;   // 2026-12-09：cache 命中/写入聚合
    const byModel = {};
    const byStep = {};                 // 2026-12-03：按步骤聚合 token（找出成本黑洞）
    for (const j of jobs) {
      const c = idx.get(dayKeyOf(j.createdAt)); if (c !== undefined) series[c].created++;
      if (j.status === 'done') { const k = idx.get(dayKeyOf(j.finishedAt || j.updatedAt)); if (k !== undefined) series[k].done++; }
      if (j.status === 'failed') { const k = idx.get(dayKeyOf(j.updatedAt || j.createdAt)); if (k !== undefined) series[k].failed++; }
      for (const s of j.steps || []) {
        stepsTotal++;
        if (s.status === 'done') stepsDone++;
        if (s.status === 'waiting' || s.status === 'pending-approval') gatesWaiting++;
        const u2 = s.usage;
        if (u2 && u2.total_tokens) {
          tokensTotal += u2.total_tokens;
          tokensPrompt += u2.prompt_tokens || 0;
          tokensCompletion += u2.completion_tokens || 0;
          tokensCacheRead += u2.cache_read_tokens || 0;
          tokensCacheWrite += u2.cache_write_tokens || 0;
          const mk = u2.profile || '未知模型';
          byModel[mk] = (byModel[mk] || 0) + u2.total_tokens;
          const kd = idx.get(dayKeyOf(s.completedAt)); if (kd !== undefined) series[kd].tokens += u2.total_tokens;
          const sk = s.key || '未知步骤';
          const b = byStep[sk] || (byStep[sk] = { key: sk, name: s.name || sk, tokens: 0, calls: 1, ms: 0 });
          b.tokens += u2.total_tokens;
          b.ms += (u2.ms || 0);
          b.calls = (b.calls || 0) + 1;
          if (s.name) b.name = s.name;
        }
      }
    }
    // 同一步骤在不同任务里 key 相同，上面的 calls 需要按“出现过几次”统计而不是初始 1 → 修正
    for (const k of Object.keys(byStep)) byStep[k].calls = 0;
    for (const j of jobs) for (const s of j.steps || []) {
      const u2 = s.usage; if (!u2 || !u2.total_tokens) continue;
      const b = byStep[s.key || '未知步骤']; if (b) b.calls++;
    }
    const threads = scanChatThreads(500);
    const chatMsgs = threads.reduce((n, t) => n + t.msgs, 0);
    const chatInject = threads.reduce((n, t) => n + (t.userMsgs || 0), 0);   // 我插队注入的总次数
    const chatToday = threads.filter(t => dayKeyOf(t.lastTs) === today).length;
    // ---- 2026-12-16 汇报级 SLA 指标（用户定：突出「在做什么/做了多久/做了什么」）----
    // judge 步（研判）耗时分布：中位 / P75 / ≤5min 达标率
    const judgeMs = [];
    for (const j of jobs) for (const s of j.steps || []) {
      const u2 = s.usage;
      if (s.key === 'judge' && u2 && u2.ms) judgeMs.push(u2.ms);
    }
    judgeMs.sort((a, b) => a - b);
    const med = a => a.length ? a[Math.floor(a.length / 2)] : 0;
    const p75 = a => a.length ? a[Math.min(a.length - 1, Math.floor(a.length * 0.75))] : 0;
    // 每日完成任务的中位全流程时长（小时）：趋势图右轴折线
    const durByDay = {};
    for (const j of jobs) {
      if (j.status !== 'done' || !j.createdAt || !j.finishedAt) continue;
      const dk = dayKeyOf(j.finishedAt);
      const h = (new Date(j.finishedAt) - new Date(j.createdAt)) / 3600000;
      if (h >= 0 && h < 1000) (durByDay[dk] = durByDay[dk] || []).push(h);
    }
    for (const s of series) {
      const arr = (durByDay[s.day] || []).sort((a, b) => a - b);
      s.medianH = arr.length ? +med(arr).toFixed(2) : 0;
    }
    // 单步成本预警（>20M tokens 的单次步骤执行）
    let stepAlertN = 0, stepAlertWorst = null;
    for (const j of jobs) for (const s of j.steps || []) {
      const u2 = s.usage;
      if (u2 && u2.total_tokens > 20e6) {
        stepAlertN++;
        if (!stepAlertWorst || u2.total_tokens > stepAlertWorst.tokens)
          stepAlertWorst = { job: j.id, step: s.name || s.key, tokens: u2.total_tokens };
      }
    }
    let valueStats = null;
    try { valueStats = JSON.parse(readFileSync(join(ROOT, 'launcher', 'state', 'value-stats.json'), 'utf8').replace(/^\uFEFF/, '')); } catch {}
    // 2026-12-17：披露→规则最快 实时计算（覆盖静态快照字段，随新任务完成自动变化）
    try {
      const fastest = computeFastestDisclosureRule(jobs);
      if (fastest) valueStats = Object.assign({}, valueStats || {}, { fastestDisclosureRule: fastest });
    } catch {}
    return send(200, {
      ok: true, jobs: jobs.length, byStatus, series,
      tokens: { total: tokensTotal, prompt: tokensPrompt, completion: tokensCompletion,
                cacheRead: tokensCacheRead, cacheWrite: tokensCacheWrite, byModel,
                byStep: Object.values(byStep).sort((a, b) => b.tokens - a.tokens).slice(0, 12) },
      gatesWaiting, stepsTotal, stepsDone,
      chat: { threads: threads.length, msgs: chatMsgs, inject: chatInject, today: chatToday },
      sla: {
        judgeMedianMs: med(judgeMs), judgeP75Ms: p75(judgeMs),
        judgeUnder5min: judgeMs.length ? +(judgeMs.filter(x => x <= 300000).length / judgeMs.length * 100).toFixed(0) : 0,
        stepAlertN, stepAlertWorst,
        value: valueStats,
      },
      watch: (() => { try { return !!JSON.parse(readFileSync(join(WSTATE_DIR, 'watchd-enabled.json'), 'utf8')).enabled; } catch { return false; } })(),
    });
  }
  // ---- 对话页：全部侧聊线程（跨任务） ----
  if (u.pathname === '/api/chats') {
    const threads = scanChatThreads(500);
    return send(200, { ok: true, threads });
  }
  // ---- 对话页（2026-12-03 用户定）：Agent 调用会话 —— 每步执行 = 一次 agent 调用，按 agent 分组 ----
  // 与「侧聊线程」区分：这里是 worker/agent 的真实调用记录（prompt 快照 + 工具调用 + 输出），
  // 侧聊是人在步骤里插队注入。前端默认展示本接口。
  if (u.pathname === '/api/sessions') {
    const AGENT_CN = {
      'vul-verify': '漏洞验证',
      'cloud-security-vuln-judge-skill': '漏洞研判',
      'ds-dpi-rule-create': '规则开发',
      'dpi-dsm-cve-deploy': 'DSM 平台验证',
      'vulscan-script': '漏扫脚本',
      'emergency-vulnerability-article': '报告撰写',
      'aistip': '情报采集',
    };
    const sessions = [];
    const pushJobDir = (rel, dir) => {
      let st;
      try { st = JSON.parse(readFileSync(join(dir, 'status.json'), 'utf8').replace(/^\uFEFF/, '')); } catch { return; }
      const steps = Array.isArray(st.steps) ? st.steps : [];
      steps.forEach((s, i) => {
        const agent = s.skill || 'engine';
        let hasTrace = false, traceSize = 0;
        try {
          const tf = join(dir, 'steps', `${i}.trace.jsonl`);
          if (existsSync(tf)) { hasTrace = true; traceSize = statSync(tf).size; }
        } catch {}
        const u0 = s.usage || {};
        sessions.push({
          agent,
          agentName: AGENT_CN[agent] || (agent === 'engine' ? '引擎/脚本步' : agent),
          job: rel,
          jobTitle: st.title || rel,
          step: i,
          stepNo: i + 1,
          stepKey: s.key || '',
          stepName: s.name || s.key || '',
          status: s.status || '',
          ts: Date.parse(s.completedAt || s.startedAt || st.createdAt || '') || 0,
          hasTrace,
          traceKB: Math.round(traceSize / 1024),
          tokens: u0.total_tokens || 0,
          ms: u0.ms || 0,
          llmCalls: u0.llmCalls || 0,
          profile: u0.profile || '',
          via: s.forceLocal ? 'local' : (hasTrace ? 'local' : 'bridge'),
        });
      });
    };
    try {
      for (const d of readdirSync(JOBS, { withFileTypes: true })) {
        if (!d.isDirectory()) continue;
        const base = join(JOBS, d.name);
        if (existsSync(join(base, 'status.json'))) pushJobDir(d.name, base);
        else {
          let subs = [];
          try { subs = readdirSync(base, { withFileTypes: true }); } catch { continue; }
          for (const s2 of subs) if (s2.isDirectory()) pushJobDir(d.name + '/' + s2.name, join(base, s2.name));
        }
      }
    } catch {}
    sessions.sort((a, b) => b.ts - a.ts);
    const byAgent = {};
    for (const s of sessions) byAgent[s.agentName] = (byAgent[s.agentName] || 0) + 1;
    return send(200, {
      ok: true,
      total: sessions.length,
      agents: Object.entries(byAgent).map(([k, v]) => ({ name: k, n: v })).sort((a, b) => b.n - a.n),
      sessions: sessions.slice(0, 400),
    });
  }
  // ---- 通知推送页：飞书推送量 / 送达状态 / 近期记录（watchd outbox + results） ----
  if (u.pathname === '/api/notify') {
    const WSTATE = WSTATE_DIR;
    const rd = (f, dft) => { try { return JSON.parse(readFileSync(f, 'utf8')); } catch { return dft; } };
    let lines = [];
    try { lines = readFileSync(join(WSTATE, 'outbox.jsonl'), 'utf8').split('\n').filter(Boolean); } catch {}
    const ack = rd(join(WSTATE, 'outbox-ack.json'), {});
    let sent = 0, dead = 0, pending = 0;
    const byDay = {}, recent = [];
    for (const l of lines) {
      let o; try { o = JSON.parse(l); } catch { continue; }
      const a = ack[o.id] || {};
      const st = a.state || 'pending';
      if (st === 'sent') sent++; else if (st === 'dead') dead++; else pending++;
      // 2026-12-04：outbox 记录的字段是 created（秒级时间戳）+ cve + kind，不是 ts/title
      const rawTs = o.ts || o.createdAt || o.created || a.at || '';
      const ts = /^\d+$/.test(String(rawTs)) ? (Number(rawTs) < 1e12 ? Number(rawTs) * 1000 : Number(rawTs)) : (Date.parse(String(rawTs)) || '');
      const day = ts ? new Date(Number(ts) - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 10) : '';
      if (day) byDay[day] = (byDay[day] || 0) + 1;
      const title = o.cve ? (o.kind === 'p0' ? '🚨 P0 预警 · ' : '') + o.cve : String(o.title || o.text || o.summary || '').slice(0, 120);
      recent.push({ id: o.id || '', ts: ts || '', title, kind: o.kind || 'brief', state: st, tries: Number(a.tries || 0), err: String(a.err || '').slice(0, 300) });
    }
    let results = 0;
    try { results = readFileSync(join(WSTATE, 'results.jsonl'), 'utf8').split('\n').filter(Boolean).length; } catch {}
    recent.sort((a, b) => String(b.ts).localeCompare(String(a.ts)));
    // 2026-12-03：失败/重试聚合 —— outbox-ack 只有 state/tries，没有 error 字段，
    // 所以这里给「重试≥2 次的条目 + 最老待发条目卡了多久」，比干看 dead=0 有用
    const retry = [], oldestPending = [];
    for (const l of lines) {
      let o; try { o = JSON.parse(l); } catch { continue; }
      const a = ack[o.id] || {};
      const st = a.state || 'pending';
      const tries = Number(a.tries || 0);
      const rawTs2 = o.ts || o.createdAt || o.created || a.at || 0;
      const ts2 = /^\d+$/.test(String(rawTs2)) ? (Number(rawTs2) < 1e12 ? Number(rawTs2) * 1000 : Number(rawTs2)) : (Date.parse(String(rawTs2)) || 0);
      if (tries >= 2) retry.push({ id: o.id, kind: o.kind || '', cve: o.cve || '', tries, state: st, ts: ts2, err: String(a.err || '').slice(0, 200) });
      if (st !== 'sent') oldestPending.push({ id: o.id, kind: o.kind || '', cve: o.cve || '', state: st, ts: ts2, tries });
    }
    retry.sort((x, y) => y.tries - x.tries);
    oldestPending.sort((x, y) => (Number(x.ts) || 0) - (Number(y.ts) || 0));
    // 2026-12-15：推送记录不再只看 outbox——真实推送分散在三个渠道，单看 outbox
    // （12-08 被清空过）页面就是空的。这里把「每日简报」和「KEV/满分日更」的推送
    // 也并进 recent，并给各渠道汇总。死信（dead-letter）作为失败记录也进列表。
    try {
      // 死信台账（发送失败历史）
      try {
        const dl = join(WSTATE, 'dead-letter.jsonl');
        if (existsSync(dl)) {
          for (const l of readFileSync(dl, 'utf8').split('\n').filter(Boolean)) {
            let o; try { o = JSON.parse(l); } catch { continue; }
            const rawTs = o.ts || o.createdAt || o.created || '';
            const ts = /^\d+$/.test(String(rawTs)) ? (Number(rawTs) < 1e12 ? Number(rawTs) * 1000 : Number(rawTs)) : (Date.parse(String(rawTs)) || '');
            recent.push({ id: o.id || '', ts: ts || '', title: (o.cve ? '❌ ' + o.cve : String(o.title || '').slice(0, 120)), kind: o.kind || 'brief', state: 'dead', tries: Number(o.tries || 0), err: String(o.err || '').slice(0, 300) });
          }
        }
      } catch {}
      // 每日简报（每天 09:0x 推送飞书本人）
      // ts 用文件名里的日期而非 mtime——git checkout 会把整批文件 mtime 刷成同一时刻
      try {
        const bd = join(WROOT_DIR, 'daily-brief');
        if (existsSync(bd)) {
          for (const f of readdirSync(bd)) {
            const m = f.match(/^(\d{4}-\d{2}-\d{2})\.md$/);
            if (!m) continue;
            const ts = Date.parse(m[1] + 'T09:05:00+08:00');
            recent.push({ id: 'brief-' + m[1], ts, title: '📨 每日简报 · ' + m[1], kind: 'brief', state: 'sent', tries: 0, err: '' });
          }
        }
      } catch {}
      // KEV/满分日更（每天上午采集+研判+推送，回执在 state/last-run.json）
      try {
        const kd = join(SKILLS_DIR, 'kev-fullscore-daily', 'daily');
        if (existsSync(kd)) {
          for (const f of readdirSync(kd)) {
            const m = f.match(/^(\d{4}-\d{2}-\d{2})\.md$/);
            if (!m) continue;
            const ts = Date.parse(m[1] + 'T09:40:00+08:00');
            recent.push({ id: 'kev-' + m[1], ts, title: '📊 KEV/满分日更 · ' + m[1], kind: 'kev', state: 'sent', tries: 0, err: '' });
          }
        }
      } catch {}
      recent.sort((a, b) => String(b.ts).localeCompare(String(a.ts)));
    } catch {}
    return send(200, {
      ok: true, total: lines.length, sent, dead, pending, byDay, results, recent: recent.slice(0, 30),
      retry: retry.slice(0, 10),
      oldest: oldestPending.slice(0, 5).map(x => ({ ...x, ageMin: x.ts ? Math.round((Date.now() - Number(x.ts)) / 60000) : null })),
      ackCount: Object.keys(ack).length,
      // 2026-12-15：分渠道汇总（outbox 只是卡片渠道，不是全部推送）
      channels: [
        { name: '情报预警卡片（watchd outbox）', total: lines.length, sent, dead, pending,
          note: '12-08 台账被清空过；12-09 分诊第三版后多数消息进观察池，卡片量本就很少' },
        { name: 'P0 预警登记（p0_notified）', total: (rd(join(WSTATE, 'p0_notified.json'), []) || []).length,
          note: '判 P0 即登记的预警集合' },
        { name: '每日简报（daily-vuln-brief）', total: recent.filter(x => x.kind === 'brief' && String(x.id).startsWith('brief-')).length,
          note: '每天 09:0x 推送飞书本人' },
        { name: 'KEV/满分日更（kev-fullscore-daily）', total: recent.filter(x => x.kind === 'kev').length,
          note: '每天上午采集+研判+推送；回执在 state/last-run.json' },
      ],
    });
  }
  // ---- 系统页：已安装 skill 清单（名称 + SKILL.md 描述首行） ----
  if (u.pathname === '/api/system/skills') {
    const SK = SKILLS_DIR;
    // 2026-12-04：skill 调用流水（worker 派单时上报）→ 累计调用次数
    const callStat = new Map();          // skill -> { n, last, modes:Set }
    try {
      const cf = join(__dir, 'state', 'skill-calls.jsonl');
      if (existsSync(cf)) {
        for (const ln of readFileSync(cf, 'utf8').split('\n')) {
          if (!ln.trim()) continue;
          let o; try { o = JSON.parse(ln); } catch { continue; }
          const k = String(o.skill || '');
          if (!k) continue;
          const cur = callStat.get(k) || { n: 0, last: '', modes: new Set(), lastJob: '' };
          cur.n++;
          if (o.ts && (!cur.last || o.ts > cur.last)) { cur.last = o.ts; cur.lastJob = o.jobTitle || o.job || ''; }
          if (o.mode) cur.modes.add(o.mode);
          callStat.set(k, cur);
        }
      }
    } catch {}
    const out = [];
    try {
      for (const d of readdirSync(SK, { withFileTypes: true })) {
        if (!d.isDirectory()) continue;
        const f = join(SK, d.name, 'SKILL.md');
        let desc = '', hasSkill = existsSync(f);
        if (hasSkill) { try { const c = readFileSync(f, 'utf8'); const m = c.match(/description:\s*(.+)/); desc = m ? m[1].trim().slice(0, 180) : ''; } catch {} }
        const cs = callStat.get(d.name);
        out.push({
          name: d.name, hasSkill, desc,
          calls: cs ? cs.n : 0,
          lastCallAt: cs ? cs.last : '',
          lastCallJob: cs ? cs.lastJob : '',
          callModes: cs ? [...cs.modes] : [],
        });
      }
    } catch {}
    out.sort((a, b) => a.name.localeCompare(b.name));
    // 2026-12-15：不是所有 skill 都经工作台派单——守护进程/定时任务/DSH 侧技能在
    // skill-calls.jsonl 里永远计数为 0，但不代表「从未使用」。按活证据标注真实渠道，
    // 前端把带 channel 的从「从未被调用」里挪出来单独展示。
    const CHANNEL_EVIDENCE = {
      'daily-vuln-brief': () => {
        try {
          const hb = JSON.parse(readFileSync(join(WSTATE_DIR, 'watchd-heartbeat.json'), 'utf8'));
          const ageMin = Math.round((Date.now() / 1000 - Number(hb.ts || 0)) / 60);
          return { channel: '守护进程（watchd 每 30 分钟一轮：采集→分诊→研判→推送）', live: ageMin <= 45, liveAt: hb.ts_h || '', detail: '心跳 ' + (hb.ts_h || '?') + (ageMin > 45 ? '（超 45 分钟未更新，daemon 可能停了）' : '') };
        } catch { return null; }
      },
      'kev-fullscore-daily': () => {
        try {
          const lr = JSON.parse(readFileSync(join(SKILLS_DIR, 'kev-fullscore-daily', 'state', 'last-run.json'), 'utf8'));
          const at = lr.ran_at || lr.at || lr.ts || lr.time || '';
          return { channel: '定时任务（每日 KEV/满分情报 → 研判 → 应急建单）', live: true, liveAt: at, detail: '最近运行 ' + (at || '?') };
        } catch { return null; }
      },
      'cloudeyes-detection': () => ({ channel: 'DSH 技能渠道（云眼检测下发+截图，由 agent 会话直接调用，不经工作台派单统计）', live: true, liveAt: '', detail: '' }),
      'emergency-vuln-response': () => ({ channel: 'DSH 技能渠道（应急编排入口：用户给编号 → 拆解 E0-E6 → 建工作台任务）', live: true, liveAt: '', detail: '' }),
    };
    for (const s of out) {
      const f = CHANNEL_EVIDENCE[s.name];
      if (!f) continue;
      try { const ev = f(); if (ev) s.channel = ev; } catch {}
    }
    // 2026-12-04：全量调用统计（含不在 skills 目录里的 skill，如 .agents\skills 下的 vulscan-script/vul-verify）
    const callsBySkill = {};
    const lastBySkill = {};
    for (const [k, v] of callStat) { callsBySkill[k] = v.n; lastBySkill[k] = v.last; }
    return send(200, {
      ok: true, skills: out,
      totalCalls: [...callStat.values()].reduce((s, v) => s + v.n, 0),
      callsBySkill, lastBySkill,
    });
  }

  // ---- Agent 角色注册表（2026-12-02）：从链路步骤的 skill 派生角色 + 运行中实例 ----
  // 本系统没有常驻多 Agent：角色 = 「步骤 skill + 步骤专属提示词(STEP_GUIDES)」，
  // 运行时每个 running/dispatched 步骤就是一个 dsh subagent 实例（bridge 派单）。
  if (u.pathname === '/api/agents') {
    const ROLE_NAMES = {
      'cloud-security-vuln-judge-skill': ['研判官', '🧭', 'KEV/EPSS/在野四源情报 + DS 三表覆盖 + 双维可增补判定 + P0-P3 定级'],
      'aistip': ['情报官', '🛰️', '漏洞信息 / POC / 影响版本 / 修复版本情报采集'],
      'ds-dpi-rule-create': ['规则工程师', '🧱', '根因分析 → 误报漏报对抗 → 造包 → 规则 XML → 本地校验'],
      'dpi-dsm-cve-deploy': ['平台验证员', '🎯', 'DSM 导入复核 + 真实发包 + 事件截图 + poc_report.docx'],
      'vul-verify': ['复现工程师', '🔬', '环境部署 → 漏洞复现 → 真实 pcap 流量 + 截图取证'],
      'vulscan-script': ['扫描脚本工程师', '📜', 'Linux/Windows 双平台 vuls.py + 环境验证'],
      'emergency-vulnerability-article': ['应急文章撰写', '✍️', '应急文章 + 飞书文档 + 发群文字'],
    };
    const roles = new Map();
    // 角色来源：全量 STEPS 目录（含各模块链路会复用的开发/发版步骤，比只扫 MODULES 链更完整）
    let allSteps = 0, gateSteps = 0;
    const addStep = (s, moduleName) => {
      if (!s) return;
      allSteps++;
      if (s.gate) gateSteps++;
      if (!s.skill) return;
      let r = roles.get(s.skill);
      if (!r) {
        const [name, icon, desc] = ROLE_NAMES[s.skill] || [s.skill, '🤖', ''];
        r = { skill: s.skill, name, icon, desc, steps: [], gates: 0, chains: new Set(), artifacts: new Set() };
        roles.set(s.skill, r);
      }
      r.steps.push({ key: s.key, name: s.name, module: moduleName || '', gate: !!s.gate, artifact: s.artifact || '' });
      if (s.gate) r.gates++;
      if (moduleName) r.chains.add(moduleName);
      if (s.artifact) r.artifacts.add(String(s.artifact).slice(0, 40));
    };
    for (const s of Object.values(STEPS || {})) addStep(s, '');
    for (const m of MODULES) {
      for (const c of m.chains) {
        for (const s of expandChain(c)) {
          if (!s) continue;
          const r = s.skill ? roles.get(s.skill) : null;
          if (r && !r.chains.has(m.name)) { r.chains.add(m.name); }
        }
      }
    }
    // 2026-12-03：补齐「已配置但没接线到任何步骤」的自定义 Agent（对齐 ARTEX 的 Agent 清单）
    try {
      const conf = JSON.parse(readFileSync(join(__dir, 'agents.json'), 'utf8').replace(/^\uFEFF/, ''));
      for (const [skill, cfg] of Object.entries(conf.roles || {})) {
        if (roles.has(skill)) continue;
        roles.set(skill, {
          skill, name: cfg.name || ROLE_NAMES[skill]?.[0] || skill, icon: cfg.icon || ROLE_NAMES[skill]?.[1] || '🤖',
          desc: cfg.desc || '（自定义 Agent · 尚未接线到任何步骤）',
          steps: [], gates: 0, chains: new Set(), artifacts: new Set(), unwired: true,
        });
      }
    } catch {}
    const live = [];
    for (const j of readAllJobs()) {
      for (const s of (j.steps || [])) {
        if (!['running', 'dispatched', 'waiting', 'pending-approval'].includes(s.status)) continue;
        live.push({
          job: j.id, title: j.title || j.name || '', stepKey: s.key, stepName: s.name,
          skill: s.skill || '', status: s.status, since: s.dispatchedAt || s.completedAt || '',
          icon: j.icon || '📋',
        });
      }
    }
    return send(200, {
      ok: true,
      // 2026-12-03：一次读出 agents.json，避免每个角色重复读盘；并补 skills/tools 计量（对齐 ARTEX 卡片的 MCP/Skill/工具）
      roles: (() => {
        let conf = { roles: {} };
        try { conf = JSON.parse(readFileSync(join(__dir, 'agents.json'), 'utf8').replace(/^\uFEFF/, '')); } catch {}
        return [...roles.values()].map(r => {
          const c = (conf.roles || {})[r.skill] || {};
          return {
            ...r,
            chains: [...r.chains],
            artifacts: [...r.artifacts].slice(0, 4),
            stepCount: r.steps.length,
            mcp: c.mcp || [],
            skills: c.skills || [],                 // 保持数组（renderSkillPage 等旧代码按数组用）
            tools: c.tools || [],
            skillsCount: (c.skills || []).length,
            toolsCount: (c.tools || []).length,
            model: c.model || '',
            hasCustomPrompt: !!(c.prompt || '').trim(),
            configured: Object.keys(c).length > 0,
          };
        });
      })(),
      live, totals: { steps: allSteps, gates: gateSteps, roles: roles.size },
    });
  }

  // ---- MCP 清单（2026-12-02）：从 dsh profile 的 cordis.patch.yml 解析 MCP 服务器 ----
  // ---- 任务产物清单（2026-12-03）：扫盘返回真实文件（名/大小/类型/分组），供前端清晰展示 ----
  if (u.pathname === '/api/artifacts') {
    const id = u.searchParams.get('id') || '';
    if (!id) return send(400, { ok: false, err: '缺 id' });
    const jobDir = join(JOBS, id);
    const artRoot = join(jobDir, 'artifacts');
    if (!existsSync(artRoot)) return send(404, { ok: false, err: '任务无 artifacts 目录' });
    const KIND = [
      [/.md$/i, 'doc', '文档'],
      [/.(png|jpe?g|webp|gif)$/i, 'img', '截图'],
      [/.pcap(ng)?$/i, 'pcap', '流量包'],
      [/.(xml|rulexml)$/i, 'rule', '规则'],
      [/.(py|sh|ps1|mjs|js)$/i, 'code', '脚本'],
      [/.(json|ya?ml|csv|txt|log)$/i, 'data', '数据'],
    ];
    const kindOf = (n) => { for (const [re,k,c2] of KIND) if (re.test(n)) return [k,c2]; return ['other','其它']; };
    // 2026-12-08 修：产物目录编号（01-judge / 02-dpi_deploy）与步骤序号可能错位 ——
    // 例如 145672 补了 judge 步后 dpi_deploy 变成第 3 步，目录仍是 02-。
    // 前端按「步骤序号」找产物，直接用目录前缀会整块丢失。这里以 status.json 的
    // step.key → 真实序号 建映射，目录名里的 key 才是权威索引。
    const stepNoOfKey = {};
    try {
      const st0 = JSON.parse(readFileSync(join(jobDir, 'status.json'), 'utf8').replace(/^\uFEFF/, ''));
      (st0.steps || []).forEach((s, i) => {
        stepNoOfKey[s.key] = String(i + 1).padStart(2, '0');
        if (s.dirName) {
          const m = String(s.dirName).match(/^(\d\d)-(.+)$/);
          if (m) stepNoOfKey[m[2]] = String(i + 1).padStart(2, '0');
        }
      });
    } catch {}
    const out = [];
    for (const d of readdirSync(artRoot, { withFileTypes: true })) {
      if (!d.isDirectory() || !/^\d\d-/.test(d.name)) continue;
      const dirNo = d.name.slice(0, 2);
      const stepKey = d.name.slice(3);
      // 优先用 key 反查真实步骤序号；查不到才退回目录前缀
      const stepNo = stepNoOfKey[stepKey] || dirNo;
      const stepDir = join(artRoot, d.name);
      const walk = (base) => {
        for (const e of readdirSync(base, { withFileTypes: true })) {
          const full = join(base, e.name);
          if (e.isDirectory()) { if (e.name !== '过程') walk(full); continue; }
          const [kind, kindName] = kindOf(e.name);
          let size = 0; try { size = statSync(full).size; } catch {}
          out.push({
            stepNo, stepKey, kind, kindName,
            name: e.name,
            path: full,
            rel: full.slice(artRoot.length + 1).replace(/\\/g, '/'),
            size,
            sizeText: size > 1048576 ? (size/1048576).toFixed(1)+'MB' : Math.max(1, Math.round(size/1024))+'KB',
          });
        }
      };
      walk(stepDir);
    }
    // 按步骤 → 类型 排序
    out.sort((a,b) => a.stepNo.localeCompare(b.stepNo) || a.kind.localeCompare(b.kind) || a.name.localeCompare(b.name));
    return send(200, { ok: true, id, total: out.length, files: out });
  }

  // ---- 情报监听（2026-12-03 用户定：watch 研判结果与队列上看板/仪表盘）----
  if (u.pathname === '/api/intel') {
    const WROOT = WROOT_DIR;
    const S = join(WROOT, 'watch', 'state');
    const out = { ok: true, pending: [], results: [], briefs: [], meta: {} };
    try {
      const pj = JSON.parse(readFileSync(join(S, 'pending.json'), 'utf8').replace(/^\uFEFF/, ''));
      const raw = (pj.msgs || []).map(m => ({
        id: (m.ids || [])[0] || '', source: m.source || 'group', vendor: m.vendor || '',
        cvss: m.cvss ?? null, text: String(m.text || '').slice(0, 300), at: m.create_time || 0,
      })).sort((a, b) => b.at - a.at);
      // 同一编号可能同时被 nvd 与厂商通告采到 → 按 id 去重，优先保留带厂商信息的条目（cvss 取大）
      const byId = new Map();
      for (const it of raw) {
        const k = it.id || ('#' + byId.size);
        const prev = byId.get(k);
        if (!prev) { byId.set(k, { ...it }); continue; }
        const keepNew = it.vendor && !prev.vendor;
        const base = keepNew ? it : prev;
        const other = keepNew ? prev : it;
        byId.set(k, { ...base, cvss: Math.max(base.cvss ?? 0, other.cvss ?? 0) || null });
      }
      out.pending = [...byId.values()].sort((a, b) => b.at - a.at);
    } catch {}
    try {
      const lines = readFileSync(join(S, 'results.jsonl'), 'utf8').split('\n').filter(Boolean);
      const items = [];
      for (const ln of lines) {
        try {
          const o = JSON.parse(ln);
          const r = o.result || {};
          items.push({
            id: r.cve_id || (o.ids || [])[0] || '', name: r.vuln_name || '',
            product: r.vendor_product || '', priority: r.priority || '',
            severity: r.severity || '', vp: !!r.vp_addable, scan: !!r.scan_addable,
            poc: !!r.has_poc, wild: !!r.in_wild, cvss: r.cvss ?? (r.cvss31 ?? null),
            at: o.create_time || 0, source: String(o.message_id || '').split(':')[0] || '',
          });
        } catch {}
      }
      // 同一编号可能被重复研判 → 按 id 取最新一条；再按 优先级 → 时间 排序，让 P0/P1 浮到前面
      const latest = new Map();
      for (const r of items) {
        if (!r.id) continue;
        const p = latest.get(r.id);
        if (!p || r.at >= p.at) latest.set(r.id, r);
      }
      const RANK = { P0: 0, P1: 1, P2: 2, P3: 3 };
      out.results = [...latest.values()]
        .sort((a, b) => ((RANK[a.priority] ?? 9) - (RANK[b.priority] ?? 9)) || (b.at - a.at))
        .slice(0, 150);
    } catch {}
    try {
      const seen = JSON.parse(readFileSync(join(S, 'seen_ids.json'), 'utf8').replace(/^\uFEFF/, ''));
      out.meta.seenCount = Object.keys(seen).length;
    } catch {}
    try { out.meta.lastCollect = JSON.parse(readFileSync(join(S, 'last_collect.json'), 'utf8')); } catch {}
    try {
      const hb = JSON.parse(readFileSync(join(S, 'watchd-heartbeat.json'), 'utf8'));
      out.meta.heartbeat = hb;
    } catch {}
    // 2026-12-03：watchd 心跳 ts 是「秒」，且可能落后于采集产物 → 取 max(心跳, pending/sync_offset/_facts_round mtime)
    {
      let newest = 0;
      for (const f of ['pending.json', 'sync_offset.json', '_facts_round.json']) {
        try { const t = statSync(join(S, f)).mtimeMs; if (t > newest) newest = t; } catch {}
      }
      const hb = out.meta.heartbeat || {};
      let ht = Number(hb.ts) || 0;
      if (ht && ht < 1e12) ht *= 1000;                 // 秒 → 毫秒
      const best = Math.max(ht, newest);
      if (best) out.meta.heartbeat = { ...hb, ts: best, tsMs: best, derived: best !== ht };
    }
    if (out.meta.lastCollect && out.meta.heartbeat && out.meta.heartbeat.ts > (out.meta.lastCollect.create_time || 0))
      out.meta.lastCollect = { ...out.meta.lastCollect, create_time: out.meta.heartbeat.ts, derived: true };
    try {
      const bd = join(WROOT, 'daily-brief');
      out.briefs = readdirSync(bd).filter(f => f.endsWith('.md')).sort().slice(-7).reverse()
        .map(f => ({ name: f, path: join(bd, f), size: statSync(join(bd, f)).size, mtime: statSync(join(bd, f)).mtimeMs }));
    } catch {}
    return send(200, out);
  }

  // ---- 情报页表格化（2026-12-03 用户定）：在 /api/intel 基础上补齐「决策要用的字段」----
  //   ① NVD 披露时间：pending.json 采集时就存了 nvd_published（100% 覆盖），
  //      历史/KEV 行缺失的用本地缓存 + 后台补 NVD（限速 6.5s/条，只补一次）
  //   ② 前端不再用 alert 弹窗，改右侧详情抽屉（信息一次看全）
  // 目标：前端一次拿到可排序/可筛选/可分组的行，不用自己拼 guess 逻辑
  //   rows[]: id / vendor(推断) / cvss / sig(在野|poc|待研判|已研判) / judged(研判结论) / jobId(已立任务) / violations(契约违规数) / published(NVD 披露)
  if (u.pathname === '/api/intel2') {
    const WROOT = WROOT_DIR;
    const S = join(WROOT, 'watch', 'state');
    const out = { ok: true, rows: [], briefs: [], meta: {}, stats: {} };
    const vendorGuess = (text, vendor) => {
      if (vendor) return vendor;
      const t = String(text || '');
      const BAD = new Set(['The', 'A', 'An', 'This', 'Missing', 'Multiple', 'Various', 'All', 'Some', 'It', 'In', 'There', 'An', 'CVE', 'NVD']);
      const ok = w => w && w.length >= 3 && !BAD.has(w) && !/^(CVE|AVE|CNVD|CNNVD|GHSA)$/i.test(w) && !/^(CVE|AVE|CNVD|CNNVD|GHSA)-/i.test(w);
      let m = t.match(/\b(?:The|the)\s+([A-Z][\w.+-]{2,}(?:\s+[A-Z][\w.+-]+)?)\s+(?:plugin|module|theme|library|server|app)\b/);
      if (m && ok(m[1].split(' ')[0])) return m[1];
      m = t.match(/\bin\s+([A-Z][\w.+-]{2,}(?:\s+[A-Z][\w.+-]+)?)\b/);
      if (m && ok(m[1].split(' ')[0])) return m[1];
      const tag = t.match(/\[([A-Z][A-Z0-9 _.+-]{2,})\]/);            // "[WORDPRESS]" / "[MICROSOFT]"
      if (tag) return tag[1].toLowerCase();
      m = t.match(/^([A-Z][\w.+-]{2,})/);
      return (m && ok(m[1])) ? m[1] : '—';
    };

    // ① 任务索引：CVE → { jobId, title, violations }（违规 = note 以「产物不符合契约」开头 或 审计警告）
    const jobIndex = new Map();
    try {
      const walkJobs = (rel, dir) => {
        let st; try { st = JSON.parse(readFileSync(join(dir, 'status.json'), 'utf8').replace(/^\uFEFF/, '')); } catch { return; }
        const cve = String((st.params && st.params.id) || (String(st.title || '').match(/(?:CVE|AVE|CNVD|CNNVD|GHSA)-\d{4,}[-.\d]*/i) || [''])[0]).toUpperCase();
        if (!cve) return;
        let violations = 0, envReady = 0;
        for (const s of (st.steps || [])) {
          if (/产物不符合契约/.test(String(s.note || ''))) violations++;
          if (s.reproState === 'env-ready') envReady++;
        }
        violations += (Array.isArray(st.__auditWarns) ? st.__auditWarns.length : 0);
        jobIndex.set(cve, { jobId: rel, title: st.title || rel, status: st.status || '', violations, envReady, dir });
      };
      for (const d of readdirSync(JOBS, { withFileTypes: true })) {
        if (!d.isDirectory()) continue;
        const base = join(JOBS, d.name);
        if (existsSync(join(base, 'status.json'))) walkJobs(d.name, base);
        else {
          let subs = []; try { subs = readdirSync(base, { withFileTypes: true }); } catch { continue; }
          for (const s2 of subs) if (s2.isDirectory()) walkJobs(d.name + '/' + s2.name, join(base, s2.name));
        }
      }
    } catch {}

    // 2026-12-04 用户定：**以任务为准** —— 任务内研判（01-judge/verdict.json）优先于 watch 侧研判结论。
    // 任务里重判过的（如 CVE-2026-134135 从「可增补」改判「不可增补」）必须覆盖情报页展示。
    const taskVerdict = new Map();   // CVE → {priority, vp, scan, at, why}
    try {
      for (const [cve, ji] of jobIndex) {
        // 2026-12-04：judge 产物目录名不统一（01-judge / 01-judge1 / 01-judge2…），按前缀扫
        let vf = '', intf = '';
        try {
          for (const d of readdirSync(join(ji.dir, 'artifacts'), { withFileTypes: true })) {
            if (!d.isDirectory() || !/^01-judge/i.test(d.name)) continue;
            const vp2 = join(ji.dir, 'artifacts', d.name, 'verdict.json');
            const ip2 = join(ji.dir, 'artifacts', d.name, 'intel.json');
            if (!vf && existsSync(vp2)) vf = vp2;
            if (!intf && existsSync(ip2)) intf = ip2;
          }
        } catch {}
        if (!vf && !intf) continue;
        let v = {};
        try { if (vf) v = JSON.parse(readFileSync(vf, 'utf8').replace(/^\uFEFF/, '')); } catch {}
        // 2026-12-04：verdict 不带 CVSS 时，从同目录 intel.json 的 cvss.baseScore 补（研判底稿才有分值）
        let cvss = Number.isFinite(Number(v.cvss)) ? Number(v.cvss)
          : Number.isFinite(Number(v.cvss40)) ? Number(v.cvss40) : null;
        if (cvss == null) {
          try {
            if (intf) {
              const it = JSON.parse(readFileSync(intf, 'utf8').replace(/^\uFEFF/, ''));
              const bs = Number(((it.cvss || {}).baseScore));
              if (Number.isFinite(bs)) cvss = bs;
            }
          } catch {}
        }
        const hasVp = typeof v.vp_addable === 'boolean' || typeof v.scan_addable === 'boolean';
        if (!hasVp && !v.priority && cvss == null) continue;
        taskVerdict.set(cve, {
          priority: String(v.priority || ''),
          vp: !!v.vp_addable,
          scan: !!v.scan_addable,
          cvss,
          at: v.judged_at || '',
          reason: String(v.vp_reason || '').slice(0, 400),
        });
      }
    } catch {}

    // ② 已研判结论（同编号取最新一条）
    const judged = new Map();
    try {
      for (const ln of readFileSync(join(S, 'results.jsonl'), 'utf8').split('\n')) {
        if (!ln.trim()) continue;
        let o; try { o = JSON.parse(ln); } catch { continue; }
        const r = o.result || {};
        const id = String(r.cve_id || (o.ids || [])[0] || '').toUpperCase();
        if (!id) continue;
        const item = {
          name: r.vuln_name || '', product: r.vendor_product || '', priority: r.priority || '',
          severity: r.severity || '', vp: !!r.vp_addable, scan: !!r.scan_addable,
          poc: !!r.has_poc, wild: !!r.in_wild, cvss: r.cvss ?? (r.cvss31 ?? null),
          at: o.create_time || 0, source: String(o.message_id || '').split(':')[0] || '',
          published: r.nvd_published || o.nvd_published || '',
          // 2026-12-04：留下研判理由原文，供 CVSS/在野等字段缺失时做文本兜底（priority_reason 里几乎都写分值）
          reason: String(r.priority_reason || r.vp_reason || r.scan_reason || '').slice(0, 800),
          // 2026-12-04：国内云上影响面（wide/narrow/unknown）—— 决定 P0 是否自动跑流水线
          cn: (r.cn_exposure || '').toLowerCase(),
          cnReason: String(r.cn_exposure_reason || '').slice(0, 300),
        };
        const prev = judged.get(id);
        if (!prev || item.at >= prev.at) judged.set(id, item);
      }
    } catch {}

    // ③ 待研判队列（去重，优先厂商来源）
    const pendingMap = new Map();
    try {
      const pj = JSON.parse(readFileSync(join(S, 'pending.json'), 'utf8').replace(/^\uFEFF/, ''));
      for (const m of (pj.msgs || [])) {
        const id = String((m.ids || [])[0] || '').toUpperCase();
        if (!id) continue;
        const it = { id, source: m.source || 'group', vendor: m.vendor || '', cvss: m.cvss ?? null,
                     text: String(m.text || '').slice(0, 300), at: m.create_time || 0,
                     published: m.nvd_published || '',   // 2026-12-03：NVD 披露时间（采集时就存下来了）
                     feed: m.feed || '', risk: m.risk || '', xve_id: m.xve_id || '' };
        const prev = pendingMap.get(id);
        if (!prev) { pendingMap.set(id, it); continue; }
        const keepNew = it.vendor && !prev.vendor;
        const base = keepNew ? it : prev, other = keepNew ? prev : it;
        pendingMap.set(id, { ...base, cvss: Math.max(base.cvss ?? 0, other.cvss ?? 0) || null });
      }
    } catch {}

    // ④ 合成 rows（待研判 + 已研判但已不在队列的历史）
    const mk = (id, base, state) => {
      const j = judged.get(id);
      const jb = jobIndex.get(id);
      const tv = taskVerdict.get(id);
      // 2026-12-04：CVSS 依次回落 —— 已研判 verdict → 任务研判（含 intel.json）→ 待研判队列 → 文本正则 → NVD 缓存（后补）
      let cvss = (j && j.cvss != null) ? j.cvss : null;
      if (cvss == null && tv && tv.cvss != null) cvss = tv.cvss;
      if (cvss == null) cvss = (base && base.cvss != null) ? base.cvss : null;
      // 文本兜底：情报原文/研判理由里几乎都会带「CVSS 4.0 9.3」这类写法，直接抽出来，
      // 免得几百条历史记录排队等 NVD（公共限速 6.5s/条）
      if (cvss == null) {
        const hay = [base && base.text, j && j.reason, tv && tv.reason, base && base.title, j && j.name]
          .filter(Boolean).join(' ');
        const m2 = hay.match(/CVSS[^0-9]{0,20}((?:\d\.\d[^0-9]{0,4}){1,3})/i);
        if (m2) {
          const nums = (m2[1].match(/\d\.\d/g) || []).map(Number).filter(n => n > 0 && n <= 10);
          const verLike = new Set([2, 3, 3.1, 4]);
          const real = nums.filter(n => !verLike.has(n));
          if (real.length) cvss = Math.max(...real);
          else if (nums.length) cvss = nums[nums.length - 1];
        }
      }
      const sig = j ? (j.wild ? 'wild' : j.poc ? 'poc' : 'judged') : 'unknown';
      const raw = base.text || '';
      const m = raw.match(/\|\s*CVSS[^|]*\|\s*([\s\S]+)$/i);
      // 2026-12-03 用户定：最早公开时间以 NVD 披露时间为准（采集时就存在 nvd_published 里）
      const pub = String(base.published || (j && j.published) || '');
      const pubMs = pub ? (Date.parse(pub.replace(' ', 'T')) || 0) : 0;
      // 2026-12-04：任务研判（verdict.json）优先，watch 侧只作 fallback
      let judgedOut = j ? { priority: j.priority, severity: j.severity, vp: j.vp, scan: j.scan, poc: j.poc, wild: j.wild, product: j.product, name: j.name, at: j.at, cn: j.cn || '', cnReason: j.cnReason || '' } : null;
      if (tv) {
        const w = judgedOut ? { priority: judgedOut.priority, vp: judgedOut.vp, scan: judgedOut.scan } : null;
        judgedOut = {
          ...(judgedOut || {}),
          priority: tv.priority || (judgedOut && judgedOut.priority) || '',
          vp: tv.vp,
          scan: tv.scan,
          from: 'task',
          taskAt: tv.at,
          taskReason: tv.reason,
          watch: w,          // 保留 watch 侧原判，便于对账
        };
      }
      return {
        id, state,
        vendor: vendorGuess(raw, base.vendor),
        cvss,
        at: base.at || (j ? j.at : 0),
        published: pub,
        publishedMs: pubMs,
        major: majorSet().has(String(id).toUpperCase()),   // ⭐ 命中《DS规则重点漏洞响应》161 条基线
        // 2026-12-04 用户定：研判准入按披露时效 —— ≤7 天一律判；>7 天仅 CVSS≥9.8 才判；KEV（在野）永远判。
        // 不满足的进「观察池」：只记录、不研判、不自动建任务。
        judgeIn: (() => {
          const src2 = String(base.source || (j && j.source) || '').toLowerCase();
          if (src2 === 'kev') return true;
          if (!pubMs) return true;                       // 时间不明，保守判
          const ageD = (Date.now() - pubMs) / 86400000;
          if (ageD <= 7) return true;
          return cvss != null && cvss >= 9.8;
        })(),
        source: base.source || (j && j.source) || '',
        feed: base.feed || '',
        risk: base.risk || '',
        xve: base.xve_id || '',
        title: String(base.title || (m ? m[1] : raw) || (j && j.name) || '').replace(/\s+/g, ' ').trim().slice(0, 160),
        sig,
        judged: judgedOut,
        jobId: jb ? jb.jobId : '',
        jobStatus: jb ? jb.status : '',
        violations: jb ? jb.violations : 0,
        envReady: jb ? (jb.envReady || 0) : 0,
      };
    };
    const rows = [];
    for (const [id, base] of pendingMap) rows.push(mk(id, base, 'pending'));
    for (const [id, j] of judged) {
      if (pendingMap.has(id)) continue;
      // 2026-12-04：历史条目也带上厂商（results.jsonl 的 vendor_product），让「来源·厂商」可读
      rows.push(mk(id, { title: j.name, at: j.at, source: j.source, vendor: j.product || '' }, 'judged'));
    }
    out.rows = rows;
    // 缺 NVD 披露时间 / 缺 CVSS 的行 → 用本地缓存补，仍缺的丢给后台补（只补一次，缓存 30 天）
    const _cache = cveMetaLoad();
    const _need = [];
    for (const r of out.rows) {
      const e = _cache[r.id];
      if (!r.published) {
        if (e && e.published) { r.published = e.published; r.publishedMs = Date.parse(e.published) || 0; }
      }
      // 2026-12-04：CVSS 缺失时也走缓存/后台补齐（KEV/VulnCheck 源本身不带 CVSS，历史研判 verdict 也没存）
      if (r.cvss == null && e && e.cvss != null) r.cvss = e.cvss;
      // judgeIn 必须在 published/cvss 补齐之后再算一次 —— mk() 里算的时候这两个字段可能还是空的
      {
        const src2 = String(r.source || '').toLowerCase();
        const ageD = r.publishedMs ? (Date.now() - r.publishedMs) / 86400000 : null;
        r.judgeIn = (src2 === 'kev') ? true
          : (ageD === null) ? true
          : (ageD <= 7) ? true
          : (r.cvss != null && r.cvss >= 9.8);
      }
      if ((!r.published || r.cvss == null) && !cveMetaUsable(e)) _need.push(r.id);
    }
    out.meta.publishedPending = cveMetaBackfill(_need);
    // 统计（前端分档条直接用）
    const band = c => c == null ? 'na' : c >= 9 ? 'crit' : c >= 7 ? 'high' : 'mid';
    const st = { crit: 0, high: 0, mid: 0, na: 0, pending: 0, judged: 0, wild: 0, poc: 0, withJob: 0, violations: 0 };
    for (const r of rows) {
      st[band(r.cvss)]++;
      st[r.state]++;
      if (r.sig === 'wild') st.wild++;
      if (r.sig === 'wild' || r.sig === 'poc') st.poc += (r.sig === 'poc' ? 1 : 0);
      if (r.jobId) { st.withJob++; st.violations += r.violations; }
    }
    out.stats = st;
    try {
      const seen = JSON.parse(readFileSync(join(S, 'seen_ids.json'), 'utf8').replace(/^\uFEFF/, ''));
      out.meta.seenCount = Object.keys(seen).length;
      // 2026-12-07 修：seen_ids 里有一部分编号「见过但没产出结论、也不在待研判队列」，
      // 之前这个差额不说清（页面「已见 1275」但只有 1212 条）。现在显式算出来给前端提示。
      const rowIdSet = new Set(out.rows.map(r => String(r.id || '').toUpperCase()));
      out.meta.unjudgedSeen = Object.keys(seen).filter(k => !rowIdSet.has(String(k).toUpperCase())).length;
    } catch {}
    try { out.meta.lastCollect = JSON.parse(readFileSync(join(S, 'last_collect.json'), 'utf8')); } catch {}
    try { out.meta.heartbeat = JSON.parse(readFileSync(join(S, 'watchd-heartbeat.json'), 'utf8')); } catch {}
    {
      let newest = 0;
      for (const f of ['pending.json', 'sync_offset.json', '_facts_round.json']) {
        try { const t = statSync(join(S, f)).mtimeMs; if (t > newest) newest = t; } catch {}
      }
      const hb = out.meta.heartbeat || {};
      let ht = Number(hb.ts) || 0;
      if (ht && ht < 1e12) ht *= 1000;
      const best = Math.max(ht, newest);
      if (best) out.meta.heartbeat = { ...hb, ts: best, derived: best !== ht };
    }
    try {
      const bd = join(WROOT, 'daily-brief');
      out.briefs = readdirSync(bd).filter(f => f.endsWith('.md')).sort().slice(-7).reverse()
        .map(f => ({ name: f, path: join(bd, f), size: statSync(join(bd, f)).size, mtime: statSync(join(bd, f)).mtimeMs }));
    } catch {}
    return send(200, out);
  }

  // 2026-12-04：情报源授权状态（AVD cookie 是否过期 / 微步·奇安信 key 是否配置）
  // 2026-12-04：AVD cookie 手动粘贴保存（前端弹窗提交），保存后自动跑一次采集验证
  if (u.pathname === '/api/intel-auth/avd-cookie' && req.method === 'POST') {
    const raw = await readBody(64 * 1024);
    let body; try { body = JSON.parse(raw || '{}'); } catch { return send(400, { ok: false, err: 'body 必须是 JSON' }); }
    const val = String(body.cookie || '').trim();
    // 2026-12-07：阿里云 WAF 改版，不再下发 acw_sc__v3（改 acw_tc + ssxmod_itna 系列），
    // 故改为接受**整段 Cookie 字符串**；只有裸 hex（老用法）才补成 acw_sc__v3=xxx。
    const norm = (() => {
      const v = val.replace(/^["']|["']$/g, '');
      if (!v) return '';
      if (v.includes('=')) return v;                                   // 整段，原样
      if (/^[a-fA-F0-9]{16,128}$/.test(v)) return 'acw_sc__v3=' + v;   // 裸 hex 兼容
      return v;
    })();
    if (!norm || norm.length < 8) return send(400, { ok: false, err: 'Cookie 太短：请复制整段（形如 acw_tc=xxx; ssxmod_itna=yyy; ...）' });
    const AVD_DIR2 = WSTATE_DIR;
    const file = join(AVD_DIR2, 'avd-cookie.json');
    let rec = {};
    try { rec = JSON.parse(readFileSync(file, 'utf8').replace(/^\uFEFF/, '')); } catch {}
    const now = new Date(Date.now() + 8 * 3600e3).toISOString().slice(0, 19).replace('T', ' ');
    const names = norm.split(';').map(s => s.trim()).filter(s => s.includes('=')).map(s => s.split('=')[0].trim());
    rec.cookie = norm;
    rec.cookie_names = names;
    rec.saved_at = now;
    rec.note = 'AVD 过滑块后整段 Cookie（前端弹窗提交，含 ' + (names.join(', ') || '单值') + '）';
    // 保留老字段便于回滚，但不再作为读取口径
    if (!names.length && /^acw_sc__v3=/.test(norm)) rec.acw_sc__v3 = norm.slice(11);
    delete rec.last_fail_at; delete rec.last_fail_reason; delete rec.last_attempt_at;
    try { writeFileSync(file, JSON.stringify(rec, null, 1), 'utf8'); } catch (e) { return send(500, { ok: false, err: '写配置失败：' + e.message }); }
    // 异步跑一次采集，验证 cookie 并立刻入池
    const py = PYTHON;
    const script = join(WSTATE_DIR, '..', 'scripts', 'collect_avd.py');
    try {
      if (existsSync(py) && existsSync(script)) {
        const ch = spawn(py, [script, '--pages', '1'], { cwd: join(WSTATE_DIR, '..', 'scripts'), detached: true, stdio: 'ignore', env: { ...process.env, PYTHONIOENCODING: 'utf-8' } });
        ch.unref();
      }
    } catch {}
    return send(200, { ok: true, saved_at: now, len: val.length });
  }

  // 2026-12-04：AVD cookie 自动刷新 —— 起一个有头浏览器让用户过滑块，过完脚本自动写回 cookie
  if (u.pathname === '/api/intel-auth/avd-refresh' && req.method === 'POST') {
    const script = P('tmp', 'avd_refresh.mjs');
    if (!existsSync(script)) return send(404, { ok: false, err: '找不到刷新脚本' });
    try {
      const child = spawn(process.execPath, [script, '300'], { detached: true, stdio: 'ignore' });
      child.unref();
      return send(200, { ok: true, started: true, hint: '浏览器已打开，请过一次滑块（最长等 5 分钟）' });
    } catch (e) { return send(500, { ok: false, err: '启动失败：' + e.message }); }
  }

  if (u.pathname === '/api/intel-auth') {
    const AVD_DIR = WSTATE_DIR;
    const now = Date.now();
    const dayMs = 86400000;
    const ageDays = (s) => {
      if (!s) return null;
      const t = Date.parse(String(s).replace(' ', 'T'));
      return Number.isFinite(t) ? (now - t) / dayMs : null;
    };
    const sources = {};

    // AVD：整段 Cookie（2026-12-07 起；老记录 acw_sc__v3 仍兼容）
    let avdCfg = null;
    try { avdCfg = JSON.parse(readFileSync(join(AVD_DIR, 'avd-cookie.json'), 'utf8').replace(/^\uFEFF/, '')); } catch {}
    if (!avdCfg || !(avdCfg.cookie || avdCfg.acw_sc__v3)) {
      sources.avd = { name: '阿里云 AVD', configured: false, state: 'unconfigured',
        hint: '未配置 AVD Cookie（可选）：采集已走浏览器内核自动过 JS 挑战，此值仅在自动失败时兜底' };
    } else {
      const okAge = ageDays(avdCfg.last_ok_at);
      const saveAge = ageDays(avdCfg.saved_at);
      const failAge = ageDays(avdCfg.last_fail_at);
      const base = okAge != null ? okAge : saveAge;
      let state = 'ok';
      let hint = '';
      if (failAge != null && (okAge == null || failAge < okAge)) {
        state = 'expired';
        hint = '最近一次抓取失败：' + (avdCfg.last_fail_reason || 'cookie 失效') + '，需重新过滑块';
      } else if (base == null) {
        state = 'unknown'; hint = '无抓取记录';
      } else if (base > 7) {
        state = 'expired'; hint = '超过 7 天未成功抓取，cookie 很可能已失效';
      } else if (base > 5) {
        state = 'expiring'; hint = '接近有效期，建议提前刷新 cookie';
      } else {
        hint = '正常';
      }
      sources.avd = {
        name: '阿里云 AVD', configured: true, state,
        saved_at: avdCfg.saved_at || '', last_ok_at: avdCfg.last_ok_at || '',
        last_fail_at: avdCfg.last_fail_at || '', last_fail_reason: avdCfg.last_fail_reason || '',
        age_days: base == null ? null : Math.round(base * 10) / 10,
        hint,
      };
    }

    // 2026-12-04：微步 / 公众号 也按实际采集状态判，不再硬编码 ok（假绿会掩盖采集中断）
    let cstat = {};
    try { cstat = JSON.parse(readFileSync(join(AVD_DIR, 'collect-status.json'), 'utf8').replace(/^\uFEFF/, '')); } catch {}
    const ageH = (t) => {
      if (!t) return null;
      const ms = Date.now() - Date.parse(String(t).replace(' ', 'T'));
      return Number.isFinite(ms) ? ms / 3600000 : null;
    };
    // watchd 每 30 分钟一轮；放宽到 3 小时内算正常（容忍 5 轮内的抖动/失败）
    const STATE_OF = (t) => { const h = ageH(t); return h == null ? 'unknown' : (h <= 3 ? 'ok' : 'expired'); };
    let feedCfg = null;
    try { feedCfg = JSON.parse(readFileSync(join(AVD_DIR, 'wechat-feeds.json'), 'utf8').replace(/^\uFEFF/, '')); } catch {}
    const builtin = [
      ['group', '预警群', '飞书预警群消息采集'],
      ['kev', 'CISA KEV', '在野利用目录增量'],
      ['nvd', 'NVD', 'CVSS 10.0 / 新收录增量'],
      ['vendor', '重点厂商通告', '15 家关注厂商 NVD 关键词检索'],
      ['threatbook', '微步在线', '公开接口 vul_module/notice/next（无需密钥）'],
      ['wechat', '安全公众号', 'wechat2rss：' + ((feedCfg && feedCfg.feeds) ? feedCfg.feeds.length : 3) + ' 个源'],
    ];
    for (const [k, label, hint] of builtin) {
      const c = cstat[k] || {};
      const state = STATE_OF(c.ok_at);
      sources[k] = {
        name: label, configured: true, state,
        ok_at: c.ok_at || '', new_count: c.new || 0,
        hint: hint + (c.ok_at ? (state === 'ok' ? '｜最近一轮正常' : '｜已 ' + Math.round(ageH(c.ok_at)) + ' 小时未成功') : '（本轮还没采集记录）'),
      };
    }
    // 采集总开关被关时，所有源一起标红并说明原因
    let watchOn = true;
    try { watchOn = !!JSON.parse(readFileSync(join(AVD_DIR, 'watchd-enabled.json'), 'utf8').replace(/^\uFEFF/, '')).enabled; } catch {}
    if (!watchOn) {
      for (const k of Object.keys(sources)) {
        if (k === 'avd') continue;
        sources[k].state = 'expired';
        sources[k].hint = '监听已关闭（watchd-enabled=false）→ 采集停止，打开开关后自动恢复';
      }
    }

    // 奇安信 TI：仍需商务开通 API Key
    let qx = null;
    try { qx = JSON.parse(readFileSync(join(AVD_DIR, 'qianxin-key.json'), 'utf8').replace(/^\uFEFF/, '')); } catch {}
    sources.qianxin = qx && (qx.apikey || qx.key)
      ? { name: '奇安信 TI', configured: true, state: 'ok', hint: '已配置（客户端待接入）' }
      : { name: '奇安信 TI', configured: false, state: 'unconfigured', hint: '需商务开通（ti_support@qianxin.com）' };
    // 内置源也标记 configured，前端只渲染 configured=true
    return send(200, { ok: true, at: new Date().toISOString(), sources });
  }

  // 2026-12-04：添加 MCP 服务器 → 追加到 dsh profile 的 cordis.patch.yml（- insert: 列表末尾）
  if (u.pathname === '/api/mcp/add' && req.method === 'POST') {
    const raw = await readBody(256 * 1024);
    let body; try { body = JSON.parse(raw || '{}'); } catch { return send(400, { ok: false, err: 'body 必须是 JSON' }); }
    const name = String(body.name || '').trim();
    if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,40}$/.test(name)) return send(400, { ok: false, err: '名称仅允许字母数字 . _ -（1-41 位）' });
    const transport = String(body.transport || 'stdio');
    if (!['stdio', 'streamable-httphttp', 'streamable-http', 'sse', 'http'].includes(transport)) {
      return send(400, { ok: false, err: 'transport 只支持 stdio / streamable-http / sse' });
    }
    const tr = transport === 'http' ? 'streamable-http' : transport;
    const file = join(HOME, '.dsh', 'profiles', 'desktop', 'cordis.patch.yml');
    if (!existsSync(file)) return send(404, { ok: false, err: '找不到 cordis.patch.yml' });
    let txt = '';
    try { txt = readFileSync(file, 'utf8'); } catch (e) { return send(500, { ok: false, err: '读配置失败：' + e.message }); }
    if (new RegExp('serverName:\\s*' + name + '\\b').test(txt) || new RegExp('- id:\\s*mcp-' + name + '\\b').test(txt)) {
      return send(409, { ok: false, err: '已存在同名 MCP：' + name });
    }
    const q = (s) => '"' + String(s).replace(/"/g, '\\"') + '"';
    const lines = [];
    lines.push('    - id: mcp-' + name);
    lines.push('      name: "@deepseek-ai/dsh-mcp-client"');
    lines.push('      config:');
    lines.push('        serverName: ' + name);
    lines.push('        transport: ' + tr);
    if (tr === 'stdio') {
      const cmd = String(body.command || '').trim();
      if (!cmd) return send(400, { ok: false, err: 'stdio 需要 command' });
      lines.push('        command: ' + cmd);
      const args = Array.isArray(body.args) ? body.args : [];
      if (args.length) {
        lines.push('        args:');
        for (const a of args) lines.push('          - ' + q(a));
      }
      const env = body.env && typeof body.env === 'object' ? body.env : null;
      if (env && Object.keys(env).length) {
        lines.push('        env:');
        for (const [k, v] of Object.entries(env)) lines.push('          ' + k + ': ' + q(v));
      }
      lines.push('        failOnStartupError: true');
    } else {
      const url = String(body.url || '').trim();
      if (!/^https?:\/\//i.test(url)) return send(400, { ok: false, err: 'http/sse 需要 http(s) URL' });
      lines.push('        url: ' + url);
      const hd = body.headers && typeof body.headers === 'object' ? body.headers : null;
      if (hd && Object.keys(hd).length) {
        lines.push('        headers:');
        for (const [k, v] of Object.entries(hd)) lines.push('          ' + k + ': ' + q(v));
      }
    }
    // 2026-12-04：跳过 TLS 证书校验（自签证书）—— stdio 走 env 变量；http 走配置项（客户端认则生效）
    if (body.skipTls) {
      lines.push('        skipTlsVerify: true');
    }
    // 追加到文件末尾（insert 列表在末尾，保持 4 空格缩进）
    const stamp = new Date().toISOString();
    const block = '\n' + lines.join('\n') + '\n';
    try {
      writeFileSync(file, txt.replace(/\s*$/, '\n') + block, 'utf8');
      writeFileSync(file + '.bak-mcpadd', txt, 'utf8');
    } catch (e) { return send(500, { ok: false, err: '写配置失败：' + e.message }); }
    return send(200, { ok: true, name, transport: tr, path: file, at: stamp, restart: true });
  }

  if (u.pathname === '/api/mcp') {
    const DSH = join(HOME, '.dsh', 'profiles');
    const entries = [];
    const readFileEntries = (file, profile) => {
      let txt = '';
      try { txt = readFileSync(file, 'utf8'); } catch { return; }
      // 2026-12-02：同时支持两种写法——裸块（- id: X，patch 已存在实例）与 insert 列表（- insert: 下的新实例）
      let cur = null;
      let inInsert = false;
      const flush = () => { if (cur) entries.push(cur); cur = null; };
      for (const line of txt.split('\n')) {
        if (/^- insert:\s*$/.test(line)) { flush(); inInsert = true; continue; }
        const m = line.match(/^(\s*)- id:\s*(\S+)/);
        if (m) {
          const indent = m[1].length;
          if (indent === 0 && !inInsert) { flush(); cur = { id: m[2], profile, body: '' }; continue; }
          if (indent > 0 && inInsert) { flush(); cur = { id: m[2], profile, body: '' }; continue; }
        }
        if (cur) cur.body += line + '\n';
      }
      flush();
    };
    for (const p of ['desktop', 'web']) for (const f of ['cordis.patch.yml', 'cordis.yml']) readFileEntries(join(DSH, p, f), p);
    const servers = [];
    for (const e of entries) {
      const nameM = e.body.match(/name:\s*"([^"]+)"/) || e.body.match(/name:\s*(\S+)/);
      const plugin = nameM ? nameM[1] : '';
      if (!/mcp/i.test(e.id + ' ' + plugin)) continue;
      const getk = (k) => {
        const m = e.body.match(new RegExp('^\\s*' + k + ':\\s*(.+)$', 'm'));
        return m ? m[1].trim().replace(/^["']|["']$/g, '') : '';
      };
      const url = getk('url');
      const serverName = getk('serverName') || e.id.replace(/^mcp-/, '');
      const transport = getk('transport') || (url ? 'streamable-http' : 'stdio');
      // headers：取 config.headers 下的键值（本地服务，编辑需要真值；与 models.json 的 apiKey 同等可见性）
      const hdrs = {};
      try {
        const hm = e.body.match(/\n\s*headers:\s*\n((?:\s{4,}[^\n]*\n?)+)/);
        if (hm) for (const ln of hm[1].split('\n')) {
          const mm = ln.match(/^\s+([\w-]+):\s*(.+)$/);
          if (mm) hdrs[mm[1]] = mm[2].trim().replace(/^["']|["']$/g, '');
        }
      } catch {}
      servers.push({
        id: e.id, plugin, profile: e.profile, serverName, transport,
        url, command: getk('command'), headers: hdrs,
        hasAuth: /x-api-key|authorization|apiKey/i.test(e.body),
        enabled: !/^\s*disabled:\s*true/m.test(e.body),
      });
    }
    const seen = new Set();
    const uniq = servers.filter(s => { const k = s.profile + '|' + s.serverName; if (seen.has(k)) return false; seen.add(k); return true; });
    return send(200, { ok: true, servers: uniq });
  }

  // ---- MCP 保存/删除（2026-12-02 真写：改 dsh profile 的 cordis.patch.yml，带备份 + 块级替换）----
  const MCP_PROFILES = ['desktop', 'web'];
  const mcpFile = (profile) => join(HOME, '.dsh', 'profiles', profile, 'cordis.patch.yml');
  const yamlEscape = (v) => {
    const s = String(v);
    // 仅当会被 YAML 误解析时才加引号（URL 里的 : 不需要；": "、开头的特殊字符、行内 # 需要）
    return /^[\[{&*!|>'"%@`#-]|: |\s#/.test(s) ? '"' + s.replace(/"/g, '\\"') + '"' : s;
  };
  function splitYamlBlocks(txt) {
    const lines = txt.split('\n');
    const blocks = []; const prefix = []; let cur = null;
    for (const ln of lines) {
      const m = ln.match(/^- id:\s*(\S+)/);
      if (m) { if (cur) blocks.push(cur); cur = { id: m[1], lines: [ln] }; }
      else if (cur) cur.lines.push(ln);
      else prefix.push(ln);
    }
    if (cur) blocks.push(cur);
    return { prefix, blocks: blocks.map(b => ({ id: b.id, text: b.lines.join('\n') })) };
  }
  function buildMcpBlock(o) {
    const tr = o.transport || (o.url ? 'streamable-http' : 'stdio');
    const out = [
      `- id: mcp-${o.serverName}`,
      `  name: "${o.plugin || '@deepseek-ai/dsh-mcp-client'}"`,
      '  config:',
      `    serverName: ${yamlEscape(o.serverName)}`,
      `    transport: ${tr}`,
    ];
    if (o.url) out.push(`    url: ${yamlEscape(o.url)}`);
    else if (o.command) out.push(`    command: ${yamlEscape(o.command)}`);
    const hs = String(o.headers || '').split('\n').map(x => x.trim()).filter(Boolean)
      .map(x => { const i = x.indexOf('='); return i > 0 ? [x.slice(0, i).trim(), x.slice(i + 1).trim()] : null; })
      .filter(Boolean);
    if (hs.length) { out.push('    headers:'); for (const [k, v] of hs) out.push(`      ${k}: ${yamlEscape(v)}`); }
    if (o.enabled === false) out.push('  disabled: true');
    return out.join('\n');
  }
  if (u.pathname === '/api/mcp/save' && req.method === 'POST') {
    let body; try { body = JSON.parse(await readBody()); } catch { return send(400, { ok: false, err: 'body 不是合法 JSON' }); }
    const profile = MCP_PROFILES.includes(String(body.profile)) ? String(body.profile) : 'desktop';
    const serverName = String(body.serverName || '').trim();
    if (!serverName || !/^[\w.-]{1,64}$/.test(serverName)) return send(400, { ok: false, err: 'serverName 只能是字母/数字/_.-（1-64）' });
    const file = mcpFile(profile);
    if (!existsSync(file)) return send(404, { ok: false, err: '找不到 profile 文件：' + file });
    const txt = readFileSync(file, 'utf8');
    const { prefix, blocks } = splitYamlBlocks(txt);
    const targetId = String(body.id || '').trim();
    let idx = -1;
    if (targetId) idx = blocks.findIndex(b => b.id === targetId);
    if (idx < 0) idx = blocks.findIndex(b => /mcp/i.test(b.id) && b.text.includes('serverName: ' + serverName));
    const newBlock = buildMcpBlock({ ...body, serverName });
    if (idx >= 0) blocks[idx] = { id: 'mcp-' + serverName, text: newBlock };
    else blocks.push({ id: 'mcp-' + serverName, text: newBlock });
    const stamp = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19);
    const bak = file + '.bak-' + stamp;
    try { writeFileSync(bak, txt, 'utf8'); } catch {}
    const head = prefix.join('\n').replace(/\n+$/, '');
    const outTxt = (head ? head + '\n' : '') + blocks.map(b => b.text.replace(/\n+$/, '')).join('\n') + '\n';
    try { writeFileSync(file, outTxt, 'utf8'); } catch (e) { return send(500, { ok: false, err: '写入失败：' + e.message }); }
    return send(200, { ok: true, action: idx >= 0 ? 'updated' : 'created', file, backup: bak, restartHint: '需重启 dsh 生效' });
  }
  // ---- 重启 dsh（2026-12-02 用户定：MCP 保存后自动重启使配置生效）----
  // 由 launcher 独立进程发起（不在 dsh 进程树里），用延时 cmd 脚本 kill 主进程再拉起，避免自杀
  if (u.pathname === '/api/mcp/restart-dsh' && req.method === 'POST') {
    try {
      const { execSync } = await import('node:child_process');
      // 只认「命令行仅 exe 路径」的 Electron 主进程（subprocess runner 也是同名 exe，--type= 子进程要排除）
      // 用 -EncodedCommand 传 PS 脚本，彻底避开 cmd.exe 的引号解析
      const psScript = "Get-CimInstance Win32_Process -Filter \"Name='DeepSeek Harness.exe'\" | Where-Object { $_.CommandLine -match '^\\s*\"?[^\"]*DeepSeek Harness\\.exe\"?\\s*$' } | Select-Object -ExpandProperty ProcessId";
      const encoded = Buffer.from(psScript, 'utf16le').toString('base64');
      const psOut = execSync(`powershell -NoProfile -EncodedCommand ${encoded}`, { encoding: 'utf8', timeout: 15000 });
      const pids = String(psOut).split(/\s+/).map(x => x.trim()).filter(Boolean);
      if (!pids.length) return send(404, { ok: false, err: '没找到 dsh 主进程（DeepSeek Harness.exe）' });
      const exe = 'D:\\deepseek\\DeepSeek Harness.exe';
      if (!existsSync(exe)) return send(404, { ok: false, err: '找不到 dsh 可执行文件：' + exe });
      const bat = join(__dir, '..', 'tmp', 'restart-dsh.cmd');
      const batBody = [
        '@echo off',
        'timeout /t 2 /nobreak >nul',
        ...pids.map(pid => `taskkill /PID ${pid} /F >nul 2>&1`),
        'timeout /t 3 /nobreak >nul',
        `start "" "${exe}"`,
      ].join('\r\n');
      writeFileSync(bat, batBody, 'utf8');
      // detached 启动：脚本独立于本进程，杀掉 dsh 后仍能继续拉起
      spawn('cmd.exe', ['/c', bat], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
      return send(200, { ok: true, restarting: true, killedPids: pids, exe, hint: '2 秒后结束 dsh，3 秒后自动拉起；当前对话会中断' });
    } catch (e) {
      return send(500, { ok: false, err: '重启失败：' + String(e.message || e).slice(0, 200) });
    }
  }

  if (u.pathname === '/api/mcp/delete' && req.method === 'POST') {
    let body; try { body = JSON.parse(await readBody()); } catch { return send(400, { ok: false, err: 'body 不是合法 JSON' }); }
    const profile = MCP_PROFILES.includes(String(body.profile)) ? String(body.profile) : 'desktop';
    const id = String(body.id || '').trim();
    if (!id || !/^mcp/.test(id)) return send(400, { ok: false, err: '只允许删除 mcp-* 条目' });
    const file = mcpFile(profile);
    if (!existsSync(file)) return send(404, { ok: false, err: '找不到 profile 文件' });
    const txt = readFileSync(file, 'utf8');
    const { prefix, blocks } = splitYamlBlocks(txt);
    const kept = blocks.filter(b => b.id !== id);
    if (kept.length === blocks.length) return send(404, { ok: false, err: '未找到条目：' + id });
    const stamp = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19);
    const bak = file + '.bak-' + stamp;
    try { writeFileSync(bak, txt, 'utf8'); } catch {}
    const head = prefix.join('\n').replace(/\n+$/, '');
    const outTxt = (head ? head + '\n' : '') + kept.map(b => b.text.replace(/\n+$/, '')).join('\n') + '\n';
    try { writeFileSync(file, outTxt, 'utf8'); } catch (e) { return send(500, { ok: false, err: '写入失败：' + e.message }); }
    return send(200, { ok: true, deleted: id, file, backup: bak, restartHint: '需重启 dsh 生效' });
  }

  // ---- Agent 角色详情/保存（2026-12-02 对齐 ARTEX：可编辑提示词 + 模型绑定 + MCP 授权 + 版本历史）----
  if (u.pathname === '/api/agents/detail') {
    const skill = String(u.searchParams.get('skill') || '');
    let conf = { roles: {} };
    try { conf = JSON.parse(readFileSync(join(__dir, 'agents.json'), 'utf8').replace(/^\uFEFF/, '')); } catch {}
    const role = (conf.roles || {})[skill] || {};
    const steps = Object.values(STEPS || {}).filter(s => s && s.skill === skill)
      .map(s => ({ key: s.key, name: s.name, gate: !!s.gate, artifact: s.artifact || '' }));
    let history = [];
    try {
      history = readFileSync(join(__dir, 'agents-prompts.jsonl'), 'utf8').split('\n').filter(Boolean)
        .map(l => { try { return JSON.parse(l); } catch { return null; } })
        .filter(o => o && o.skill === skill).slice(-20);
    } catch {}
    return send(200, {
      ok: true, skill, steps,
      prompt: role.prompt || '', model: role.model || '', mcp: role.mcp || [],
      closePrompt: role.closePrompt || '', tools: role.tools || [], skills: role.skills || [],
      skillMode: role.skillMode || 'summary',
      toolsCatalog: TOOL_DEFS.map(t => ({ name: t.function.name, desc: String(t.function.description || '').slice(0, 120) })),
      updatedAt: role.updatedAt || '', history,
    });
  }
  if (u.pathname === '/api/agents/save' && req.method === 'POST') {
    const raw = await readBody(1024 * 1024);
    let body; try { body = JSON.parse(raw || '{}'); } catch { return send(400, { ok: false, err: 'body 必须是 JSON' }); }
    const skill = String(body.skill || '').trim();
    if (!skill) return send(400, { ok: false, err: '缺 skill' });
    let conf = { roles: {} };
    try { conf = JSON.parse(readFileSync(join(__dir, 'agents.json'), 'utf8').replace(/^\uFEFF/, '')); } catch {}
    if (!conf.roles) conf.roles = {};
    const prev = conf.roles[skill] || {};
    const next = { ...prev };
    if (typeof body.prompt === 'string') next.prompt = body.prompt;
    if (typeof body.closePrompt === 'string') next.closePrompt = body.closePrompt;
    if (typeof body.model === 'string') next.model = body.model;
    if (Array.isArray(body.mcp)) next.mcp = body.mcp;
    if (Array.isArray(body.tools)) next.tools = body.tools;
    if (typeof body.skills === 'string') next.skills = body.skills.split(',').map(x => x.trim()).filter(Boolean);
    if (typeof body.name === 'string' && body.name.trim()) next.name = body.name.trim().slice(0, 40);
    if (typeof body.icon === 'string' && body.icon.trim()) next.icon = body.icon.trim().slice(0, 8);
    if (typeof body.desc === 'string') next.desc = body.desc.slice(0, 200);
    if (typeof body.skillMode === 'string') next.skillMode = ['full', 'summary', 'manifest'].includes(body.skillMode) ? body.skillMode : next.skillMode;
    next.updatedAt = new Date().toISOString();
    if (body.reset) { delete next.prompt; delete next.closePrompt; }
    conf.roles[skill] = next;
    writeJsonAtomic(join(__dir, 'agents.json'), conf);
    try {
      appendFileSync(join(__dir, 'agents-prompts.jsonl'), JSON.stringify({
        ts: next.updatedAt, skill, model: next.model || '', mcp: next.mcp || [],
        promptLen: (next.prompt || '').length, closeLen: (next.closePrompt || '').length,
        tools: (next.tools || []).length, skills: (next.skills || []).length,
        action: body.reset ? 'reset' : 'save',
      }) + '\n', 'utf8');
    } catch {}
    return send(200, { ok: true, skill, model: next.model || '', hasPrompt: !!(next.prompt || '').trim() });
  }
  // ---- Skill 详情：目录树 + SKILL.md 预览 + 使用它的步骤 ----
  // 2026-12-04：新建 Skill（建目录 + SKILL.md 模板）
  if (u.pathname === '/api/system/skill/create' && req.method === 'POST') {
    const raw = await readBody(1024 * 64);
    let body; try { body = JSON.parse(raw || '{}'); } catch { return send(400, { ok: false, err: 'body 必须是 JSON' }); }
    const name = String(body.name || '').trim();
    if (!name) return send(400, { ok: false, err: '缺 name' });
    if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,60}$/.test(name)) return send(400, { ok: false, err: '名称需 2-61 位，仅字母数字 . _ -，且以字母/数字开头' });
    const root = SKILLS_DIR;
    const dir = join(root, name);
    if (existsSync(dir)) return send(409, { ok: false, err: '已存在同名目录：' + name });
    try { mkdirSync(dir, { recursive: true }); } catch (e) { return send(500, { ok: false, err: '建目录失败：' + e.message }); }
    const desc = String(body.desc || '').replace(/\s+/g, ' ').trim() || name;
    const md = [
      '---',
      'name: ' + name,
      'description: ' + desc,
      'metadata:',
      '  version: "0.1"',
      '  author: ' + (body.author || 'YG'),
      '  created: "' + new Date().toISOString().slice(0, 10) + '"',
      '---',
      '',
      '# ' + name,
      '',
      '> ' + desc,
      '',
      '## When to use / 何时使用',
      '',
      '- ',
      '',
      '## Steps / 详细步骤',
      '',
      '1. ',
      '',
    ].join('\n');
    try { writeFileSync(join(dir, 'SKILL.md'), md, 'utf8'); } catch (e) { return send(500, { ok: false, err: '写 SKILL.md 失败：' + e.message }); }
    return send(200, { ok: true, name, dir });
  }

  // 2026-12-04：上传 Skill 压缩包（前端 base64 传 zip，用系统 tar(bsdtar) 解压）
  if (u.pathname === '/api/system/skill/upload' && req.method === 'POST') {
    const { spawnSync } = await import('node:child_process');
    const { cpSync, rmSync } = await import('node:fs');
    const raw = await readBody(60 * 1024 * 1024);
    let body; try { body = JSON.parse(raw || '{}'); } catch { return send(400, { ok: false, err: 'body 必须是 JSON' }); }
    const b64 = String(body.data || '');
    if (!b64) return send(400, { ok: false, err: '缺 data（base64）' });
    const buf = Buffer.from(b64, 'base64');
    if (!buf.length) return send(400, { ok: false, err: '空文件' });
    if (buf[0] !== 0x50 || buf[1] !== 0x4b) return send(400, { ok: false, err: '不是 zip（PK 头不对）' });
    const root = SKILLS_DIR;
    const tmpDir = join(__dir, '_tmp');
    try { mkdirSync(tmpDir, { recursive: true }); } catch {}
    const stamp = Date.now();
    const zipPath = join(tmpDir, 'sk-' + stamp + '.zip');
    const outDir = join(tmpDir, 'sk-' + stamp);
    try { writeFileSync(zipPath, buf); } catch (e) { return send(500, { ok: false, err: '写临时文件失败：' + e.message }); }
    try { mkdirSync(outDir, { recursive: true }); } catch {}
    const r = spawnSync('tar', ['-xf', zipPath, '-C', outDir], { encoding: 'utf8', windowsHide: true });
    if (r.status !== 0) {
      try { unlinkSync(zipPath); } catch {}
      return send(500, { ok: false, err: '解压失败：' + String(r.stderr || r.error || '').slice(0, 200) });
    }
    // 找出含 SKILL.md 的目录（压缩包可能多套一层）
    const found = [];
    const scan = (d, depth) => {
      if (depth > 3) return;
      let ents = [];
      try { ents = readdirSync(d, { withFileTypes: true }); } catch { return; }
      if (ents.some(e => e.isFile() && e.name.toLowerCase() === 'skill.md')) { found.push(d); return; }
      for (const e of ents) if (e.isDirectory()) scan(join(d, e.name), depth + 1);
    };
    scan(outDir, 0);
    if (!found.length) {
      try { unlinkSync(zipPath); } catch {}
      return send(400, { ok: false, err: '压缩包里没找到 SKILL.md（需至少一个目录含 SKILL.md）' });
    }
    const names = [];
    const fails = [];
    for (const src of found) {
      const nm = basename(src).replace(/[^a-zA-Z0-9._-]/g, '_') || ('skill-' + stamp);
      const dst = join(root, nm);
      if (existsSync(dst)) { fails.push(nm + '(同名已存在)'); continue; }
      try {
        cpSync(src, dst, { recursive: true });
        names.push(nm);
      } catch (e) { fails.push(nm + '(' + e.message.slice(0, 60) + ')'); }
    }
    try { unlinkSync(zipPath); } catch {}
    try { rmSync(outDir, { recursive: true, force: true }); } catch {}
    return send(200, { ok: names.length > 0, names, fails });
  }

  if (u.pathname === '/api/system/skill') {
    const name = String(u.searchParams.get('name') || '').trim();
    if (!name || /[\\/:*?"<>|]/.test(name)) return send(400, { ok: false, err: '非法名称' });
    const roots = [AGENT_SKILLS, SKILLS_DIR, ROOT];
    let dir = null;
    for (const r of roots) {
      const p = join(r, name);
      if (existsSync(p) && statSync(p).isDirectory()) { dir = p; break; }
    }
    if (!dir) return send(404, { ok: false, err: '未找到 skill 目录：' + name });
    const tree = [];
    const walk = (d, depth, prefix) => {
      if (depth > 5 || tree.length > 800) return;   // 2026-12-02：深度 5、总量 800，取消每目录 40 条限制（daily-vuln-brief 曾漏 36 条）
      let ents = [];
      try { ents = readdirSync(d, { withFileTypes: true }); } catch { return; }
      for (const e of ents) {
        if (tree.length > 800) return;
        tree.push({ path: prefix + e.name, dir: e.isDirectory() });
        if (e.isDirectory()) walk(join(d, e.name), depth + 1, prefix + e.name + '/');
      }
    };
    walk(dir, 0, '');
    let md = '';
    const mdPath = join(dir, 'SKILL.md');
    if (existsSync(mdPath)) { try { md = readFileSync(mdPath, 'utf8'); } catch {} }   // 2026-12-02：SKILL.md 全文（原 slice 4000 显示不全）
    // 2026-12-02：读 skill 目录内任意文件（树节点点开看内容），限目录内 + 文本 + 8k 截断
    const fileArg = String(u.searchParams.get('file') || '').trim();
    if (fileArg) {
      if (/\.\.|[<>:"|?*\u0000-\u001f]/.test(fileArg)) return send(400, { ok: false, err: '非法文件路径' });
      const fp = join(dir, fileArg);
      if (!resolve(fp).startsWith(resolve(dir))) return send(400, { ok: false, err: '越界路径' });
      if (!existsSync(fp) || statSync(fp).isDirectory()) return send(404, { ok: false, err: '文件不存在' });
      const st2 = statSync(fp);
      if (st2.size > 2 * 1024 * 1024) return send(400, { ok: false, err: '文件过大（>2MB）' });
      let body = '';
      try { body = readFileSync(fp, 'utf8'); } catch (e) { return send(400, { ok: false, err: '非文本文件或读取失败：' + e.message }); }
      return send(200, { ok: true, name, file: fileArg, path: fp, size: st2.size, content: body, truncated: false });   // 2026-12-02：全文返回，前端滚动查看
    }
    const steps = Object.values(STEPS || {}).filter(s => s && s.skill === name).map(s => ({ key: s.key, name: s.name }));
    let conf = { roles: {} };
    try { conf = JSON.parse(readFileSync(join(__dir, 'agents.json'), 'utf8').replace(/^\uFEFF/, '')); } catch {}
    return send(200, { ok: true, name, dir, tree, md, steps, mcp: ((conf.roles || {})[name] || {}).mcp || [] });
  }

  if (u.pathname === '/start') {
    const ref = req.headers.referer || ''
    if (ref && !ref.startsWith(`http://${HOST}:${PORT}`)) return send(403, { ok: false, err: '来源不允许' })

    const t = TASKS.find(x => x.id === u.searchParams.get('task'))
    if (!t) return send(404, { ok: false, err: '未知任务' })
    const params = {}
    for (const f of t.fields || []) params[f.k] = u.searchParams.get(f.k) || ''
    const bad = validate(t, params)
    if (bad) return send(400, { ok: false, err: bad })

    if (t.action === 'open') {
      const r = openPath(t.target)
      return send(r.ok ? 200 : 500, r)
    }

    const text = t.build(params)
    const id = nextId()
    const job = { id, task: t.id, name: t.name, icon: t.icon, params, text, status: 'queued', createdAt: new Date().toISOString() }
    writeFileSync(join(QUEUE, id + '.json'), JSON.stringify(job, null, 2), 'utf8')
    await copyToClipboard(text)   // 顺手进剪贴板，方便手动加速
    return send(200, { ok: true, queued: true, id, text })
  }

  send(404, { ok: false, err: 'not found' })
})

// ---- tmp 定期清理（2026-12-01 用户定：缓存/临时文件统一进 E:\AI-应急响应\tmp，定期清理）----
// 启动时 + 每 24h 扫一次：删除 tmp 下 mtime 超过 7 天的文件，并清掉空目录。
function janitorTmp() {
  const TMP = P('tmp');
  const cutoff = Date.now() - 7 * 24 * 3600 * 1000;
  let removed = 0;
  const walk = (d) => {
    let ents;
    try { ents = readdirSync(d, { withFileTypes: true }); } catch { return true; }
    let empty = true;
    for (const e of ents) {
      const fp = join(d, e.name);
      if (e.isDirectory()) { if (!walk(fp)) empty = false; continue; }
      try {
        if (statSync(fp).mtimeMs < cutoff) { unlinkSync(fp); removed++; }
        else empty = false;
      } catch {}
    }
    if (empty && d !== TMP) { try { rmdirSync(d) } catch {} }
    return empty;
  };
  try { walk(TMP); if (removed) console.log(`[janitor] tmp 清理 ${removed} 个过期文件`); } catch {}
}
janitorTmp();
// 知识索引每日重建：新 CASES/KNOWLEDGE 变化自动入库（scan 条目全量重建，手写/复盘条目保留）
async function kbDailyRebuild() {
  try {
    const { scan, writeIndexMd } = await import('./engine/kb-scan.mjs');
    const r = scan(); writeIndexMd();
    console.log(`[kb] 每日重建：扫描 ${r.scanned} + 保留 ${r.kept} = ${r.total} 条`);
  } catch (e) { console.warn('[kb] 每日重建失败:', e.message); }
}
kbDailyRebuild();
setInterval(() => { janitorTmp(); kbDailyRebuild(); }, 24 * 3600 * 1000).unref();

// 2026-12-03 启动后台余额探测（异步，不阻塞）
try {
  const mf2 = join(__dir, 'models.json');
  if (existsSync(mf2)) {
    const cf = JSON.parse(readFileSync(mf2, 'utf8').replace(/^\uFEFF/, ''));
    const ps = (cf.profiles || []).map(p => ({ ...p, apiKey: p.apiKey || API_KEY }));
    setTimeout(() => { probeAll(ps).then(r => console.log('[modelstate] 余额探测完成:', r.map(x => x.name + ':' + (x.supported ? (x.balance ?? (x.err || '?')) : 'n/a')).join(', '))).catch(() => {}); }, 3000);
  }
} catch {}

// 2026-12-08 启动自检：扫「作用域里没有的调用/引用」。
// 这类问题 `node --check` 查不出（语法合法），但一执行就把整个进程打死 ——
// 已经踩过三次（settleWait、path、fs、log）。发现只告警不阻断，避免误报卡住启动。
try {
  const scanner = join(__dir, 'scripts', 'scan-undefined.mjs');
  if (existsSync(scanner)) {
    const r = spawnSync(process.execPath, [scanner, '.'], { cwd: __dir, encoding: 'utf8', timeout: 45000, windowsHide: true });
    const out = String(r.stdout || '');
    const m = out.match(/合计可疑调用：(\d+)/);
    const n = m ? Number(m[1]) : 0;
    if (n > 0) {
      const lines = out.split('\n').filter((l) => /^\s+L\d+\s/.test(l)).slice(0, 20);
      console.warn(`[selfcheck] ⚠ 发现 ${n} 处未定义的调用/引用，触发到就会崩进程：`);
      for (const l of lines) console.warn('[selfcheck]   ' + l.trim());
      console.warn('[selfcheck] 详情：node scripts/scan-undefined.mjs .');
    } else {
      console.log('[selfcheck] 作用域检查通过（0 处未定义调用/引用）');
    }
  }
} catch (e) { console.warn('[selfcheck] 跳过：' + (e && e.message)); }

server.listen(PORT, HOST, () => {
  console.log(`[launcher] http://${HOST}:${PORT} ready, tasks=${TASKS.length}`)
})
