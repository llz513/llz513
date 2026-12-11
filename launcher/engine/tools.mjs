// worker 可用的工具执行器（OpenAI tool calling 格式）v2
// 对齐 dsh 常用能力：read/write/edit/grep/glob/list/shell/fetch
// 读允许 E:\AI + skills 目录；写仅 E:\AI；shell 统一 UTF-8 输出，超时与输出截断
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { search as kbSearch, addEntry as kbAdd, touch as kbTouch, KB_DIR } from './kb.mjs';
import { checkCommand } from './sandbox.mjs';
import { ROOT, HOME, AGENT_SKILLS, which } from './paths.mjs';

// 2026-12-11：项目根由 paths.mjs 按本文件位置推导，不再写死盘符；搬到任何目录都能读写自己的产物。
const AI_ROOT = ROOT;
const SKILL_ROOTS = [
  AGENT_SKILLS,
  path.join(HOME, '.kimi-code'),
].filter(Boolean);
const ALLOWED_ROOTS = [AI_ROOT, ...SKILL_ROOTS];
const SHELL_TIMEOUT = 600000;   // 10 分钟（长任务：部署/扫描/发版脚本）
const MAX_OUT = 30000;          // shell 输出上限
const MAX_READ = 60000;         // 单次读文件上限
// rg 优先用环境变量/RPATH，其次随包目录，最后退回内置扫描（不写死用户名）
const RG = process.env.RG_PATH || which(['rg']) || path.join(HOME, '.kimi-code', 'bin', 'rg.exe');
const PY = process.env.LAUNCHER_PYTHON || which(['python', 'python3']) || 'python'
const INTEL_SCRIPT = path.join(ROOT, 'launcher', 'scripts', 'intel_query.py')
const INTEL_DB = process.env.LOCAL_INTEL_DB || ''

// 2026-12-04 安全审计：前缀匹配必须带路径分隔符边界（否则 E:\AI-backup、E:\AIevil 也会通过），
// 并解析 junction/符号链接后再校验（worker 有 shell 能力，可先建 junction 再绕过）。
function _insideRoot(abs, root) {
  const a = abs.toLowerCase().replace(/[\\/]+$/, '');
  const r = path.resolve(root).toLowerCase().replace(/[\\/]+$/, '');
  return a === r || a.startsWith(r + path.sep);
}
function _realOrSelf(p) {
  try { return fs.realpathSync.native ? fs.realpathSync.native(p) : fs.realpathSync(p); } catch { return p; }
}
// 2026-12-11：相对路径一律按项目根解析（不再依赖服务进程的 cwd），与提示词里的「路径基准」一致
function toAbs(p) {
  return path.isAbsolute(String(p)) ? path.resolve(String(p)) : path.resolve(AI_ROOT, String(p));
}
function runIntelQuery(args) {
  const cve = String((args && args.cve) || '').trim().toUpperCase()
  if (!cve) return Promise.resolve({ ok: false, error: 'local_intel_query 参数缺失：需要 {"cve":"CVE-xxxx-xxxx"}' })
  const cmdArgs = [INTEL_SCRIPT, '--cve', cve]
  if (args.limit !== undefined) cmdArgs.push('--limit', String(Math.max(1, Math.min(Number(args.limit) || 10, 30))))
  cmdArgs.push('--content-bytes', String(Math.max(0, Math.min(Number(args.content_bytes ?? 2000) || 0, 20000))))
  if (INTEL_DB) cmdArgs.push('--db', INTEL_DB)
  return new Promise((resolve) => {
    execFile(PY, cmdArgs, { timeout: 30000, windowsHide: true, maxBuffer: 16 * 1024 * 1024, encoding: 'utf8' },
      (err, stdout, stderr) => {
        const txt = String(stdout || '').trim()
        let j = null
        try { j = JSON.parse(txt) } catch {}
        if (!j) {
          return resolve({ ok: false, error: '本地情报库查询失败：' + String((err && err.message) || stderr || txt || '无输出').slice(0, 300) })
        }
        resolve(j)
      })
  })
}
function resolveRead(p) {
  const abs = toAbs(p);
  const real = _realOrSelf(abs);
  for (const root of ALLOWED_ROOTS) {
    if (_insideRoot(abs, root) || _insideRoot(real, root)) return abs;
  }
  throw new Error(`路径越界（读仅允许 ${ALLOWED_ROOTS.join(' / ')}）: ${abs}`);
}
// 2026-12-01：项目根目录禁止落散文件（用户定的整洁红线）。
// 临时脚本/缓存/中间产物一律进 <项目根>\tmp，任务产物进任务目录 artifacts。
// 白名单仅放三个长期文件；目录本身（resolve 后就在根上的子目录）不受影响。
const ROOT_WRITE_WHITELIST = new Set(['readme.md', '.gitignore', '技能全局约束.md']);
function resolveWrite(p) {
  const abs = toAbs(p);
  const real = _realOrSelf(path.dirname(abs));
  const okRoot = ALLOWED_ROOTS.some(r => _insideRoot(abs, r) || _insideRoot(real, r));
  if (!okRoot) {
    throw new Error(`路径越界（写仅允许 ${ALLOWED_ROOTS.join(' / ')}）: ${abs}`);
  }
  if (path.dirname(abs).toLowerCase() === AI_ROOT.toLowerCase() && !ROOT_WRITE_WHITELIST.has(path.basename(abs).toLowerCase())) {
    throw new Error(`项目根目录禁止写散文件。临时/缓存文件请写 ${AI_ROOT}\\tmp\\，任务产物请写任务目录 artifacts\\：${abs}`);
  }
  return abs;
}

export const TOOL_DEFS = [
  {
    type: 'function',
    function: {
      name: 'read_file',
      description: '读取 UTF-8 文本文件（支持 offset/limit 分页读大文件）。返回带行号的内容。',
      parameters: {
        type: 'object',
        properties: {
          path: { type: 'string', description: '绝对路径' },
          offset: { type: 'integer', description: '从第几行开始（1 基，默认 1）' },
          limit: { type: 'integer', description: '最多读多少行（默认 800）' },
        },
        required: ['path'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'local_intel_query',
      description: '查询本地漏洞情报库（离线 SQLite：NVD 全量 / CISA KEV / exploitdb / metasploit / nuclei / GitHub PoC，0 网络、毫秒级）。研判与写规则前必须先查；命中就以本地为准（含本地 POC 文件路径与正文片段），缺字段再联网。',
      parameters: {
        type: 'object',
        properties: {
          cve: { type: 'string', description: '漏洞编号，如 CVE-2021-44228 / AVE-2026-069083' },
          limit: { type: 'integer', description: '最多返回多少条 POC 制品（默认 10，最多 30）' },
          content_bytes: { type: 'integer', description: '每条 POC 返回的正文片段字节数（默认 2000，0=不返回正文）' },
        },
        required: ['cve'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'write_file',
      description: '写入文本到文件（自动建目录）。整篇覆盖，改局部请用 edit。',
      parameters: {
        type: 'object',
        properties: { path: { type: 'string' }, content: { type: 'string' } },
        required: ['path', 'content'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'edit',
      description: '对文件做精确文本替换（改局部内容首选，避免整篇重写丢内容）。old_string 必须唯一出现，除非 replace_all=true。',
      parameters: {
        type: 'object',
        properties: {
          path: { type: 'string' },
          old_string: { type: 'string', description: '要被替换的原文片段（含足够上下文保证唯一）' },
          new_string: { type: 'string', description: '替换后的内容，空串表示删除' },
          replace_all: { type: 'boolean', description: '替换所有匹配，默认 false' },
        },
        required: ['path', 'old_string', 'new_string'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'grep',
      description: '按正则搜索文件内容，返回 文件:行号:内容。找函数/配置/关键字首选，比 list_dir 一层层翻快得多。',
      parameters: {
        type: 'object',
        properties: {
          pattern: { type: 'string', description: 'ripgrep 正则' },
          path: { type: 'string', description: '搜索目录或文件，默认 E:\\AI' },
          include: { type: 'string', description: '文件类型过滤，如 *.py / *.{js,mjs}' },
          max_results: { type: 'integer', description: '最多返回条数，默认 120' },
        },
        required: ['pattern'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'glob',
      description: '按路径模式查找文件（如 **/*.py、reference/pcaps/*.pcap），返回路径列表。',
      parameters: {
        type: 'object',
        properties: {
          pattern: { type: 'string', description: 'glob 模式，支持 ** 与 *' },
          path: { type: 'string', description: '起始目录，默认 E:\\AI' },
        },
        required: ['pattern'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'list_dir',
      description: '列出目录内容（目录带 / 后缀）',
      parameters: {
        type: 'object',
        properties: { path: { type: 'string' } },
        required: ['path'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'run_shell',
      description: '执行一条 PowerShell 命令（默认 5 分钟超时，UTF-8 输出；长任务显式传 timeout_ms）。注意是 Windows PowerShell 5.1：不支持 && ，串联用 ; 或 if ($?) { }。',
      parameters: {
        type: 'object',
        properties: {
          command: { type: 'string', description: 'PowerShell 命令' },
          workdir: { type: 'string', description: '工作目录（限 E:\\AI 下）' },
          timeout_ms: { type: 'integer', description: '超时毫秒，默认 300000' },
        },
        required: ['command'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'fetch_url',
      description: '抓取一个 HTTP(S) 链接的文本内容（抓情报/公告/POC 用），返回前 20000 字符。',
      parameters: {
        type: 'object',
        properties: { url: { type: 'string' } },
        required: ['url'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'kb_search',
      description: '检索知识中枢（E:\\AI-应急响应\\knowledge 统一索引：铁律/套路/案例/坑/技能指针）。动手前先查，避免重复踩坑。',
      parameters: {
        type: 'object',
        properties: {
          query: { type: 'string', description: '检索词，如「DPI 规则 校验」「Windows 通道」「扫描脚本 双平台」' },
          type: { type: 'string', description: '可选：rule/pattern/case/pitfall/skill-ref' },
          top_k: { type: 'integer', description: '返回条数，默认 5' },
        },
        required: ['query'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'kb_write',
      description: '把本轮踩坑/套路结构化回写知识中枢（自主学习闭环）。只在有「下次还会用上」的洞察时调用；同 title 自动合并更新。',
      parameters: {
        type: 'object',
        properties: {
          type: { type: 'string', description: 'rule（铁律）/pattern（套路）/case（案例）/pitfall（坑）' },
          title: { type: 'string', description: '一句话标题（≤40 字），同标题合并' },
          lesson: { type: 'string', description: '可复用的结论/做法（≤300 字）' },
          tags: { type: 'array', items: { type: 'string' }, description: '标签，如 ["DPI","pcap"]' },
          confidence: { type: 'string', description: 'proven（已验证）/observed（观察到）/hypothesis（推测），默认 observed' },
        },
        required: ['type', 'title', 'lesson'],
      },
    },
  },
];

// PowerShell 5.1 输出默认走 ANSI 代码页，先切 UTF-8 再跑，避免中文乱码
function wrapUtf8(command) {
  return `[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $OutputEncoding=[System.Text.Encoding]::UTF8; ${command}`;
}

// 2026-12-02 token 治理：shell 大输出落盘化——>8KB 的输出写 tmp 文件，上下文只留头尾 + 路径，
// 需要完整内容时用 read_file 分段读（分段读完整文件 = 完整读取，优于塞上下文后被 trim 截断）
const SHELL_SPILL = 8000;
const SPILL_DIR = 'E:\\AI-应急响应\\tmp\\toolout';
function spillOutput(out) {
  try {
    fs.mkdirSync(SPILL_DIR, { recursive: true });
    const f = path.join(SPILL_DIR, `sh-${Date.now()}-${Math.random().toString(36).slice(2, 7)}.log`);
    fs.writeFileSync(f, out, 'utf8');
    return f;
  } catch { return null; }
}

function runShell(command, workdir, timeoutMs) {
  const wd = workdir ? resolveWrite(workdir) : AI_ROOT;
  const to = Number.isFinite(timeoutMs) && timeoutMs > 0 ? Math.min(timeoutMs, 1800000) : SHELL_TIMEOUT;
  return new Promise((resolve) => {
    // 2026-12-04 安全审计：execFile 的 timeout 只杀 powershell.exe 本身，
    // 长任务（nmap/python 采集/发版脚本）的子进程会变成幽灵继续跑，还占着同一个输出文件。
    // 用 spawn + 自管定时器，超时走 taskkill /T 杀整棵树。
    const child = spawn('powershell.exe',
      ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', wrapUtf8(command)],
      { cwd: wd, windowsHide: true });
    let stdout = '', stderr = '', killedByTimeout = false, done = false;
    const killer = setTimeout(() => {
      killedByTimeout = true;
      try { spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true }); } catch {}
      try { child.kill('SIGKILL'); } catch {}
      // 2026-12-07 修（CVE-2026-145672 挂死 4 分钟的根因）：
      // taskkill /T 有时打不掉 ssh 这类孙进程，孙进程还继承着 stdout 管道 →
      // 'close' 永远不触发，Promise 永不 resolve，整步就这么吊死（心跳还在写，看门狗也不会报）。
      // 兜底：杀掉后 5 秒无论如何强制收尾，并主动断开管道。
      setTimeout(() => {
        try { child.stdout && child.stdout.destroy(); } catch {}
        try { child.stderr && child.stderr.destroy(); } catch {}
        try { child.unref && child.unref(); } catch {}
        finish(124, '超时（子进程未退出，已强制收尾）');
      }, 5000);
    }, to);
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d) => { if (stdout.length < 32 * 1024 * 1024) stdout += d; });
    child.stderr.on('data', (d) => { if (stderr.length < 4 * 1024 * 1024) stderr += d; });
    const finish = (code, errMsg) => {
      if (done) return; done = true;
      clearTimeout(killer);
      let out = stdout + (stderr ? '\n[stderr]\n' + stderr : '');
      if (killedByTimeout) out = `[超时 ${to}ms（已终止整棵进程树）]\n` + out;
      else if (errMsg && !out) out = errMsg;
      let truncated = false, spilled = null;
      if (out.length > SHELL_SPILL) {
        spilled = spillOutput(out);
        const totalLines = out.split('\n').length;
        const head = out.slice(0, 6000), tail = out.slice(-1200);
        out = head
          + `\n…[中间省略：共 ${totalLines} 行 / ${(out.length / 1024).toFixed(1)}KB`
          + (spilled ? `，完整输出已落盘 ${spilled}（需要细节用 read_file 分段读，offset/limit）` : '')
          + ']…\n' + tail;
        truncated = true;
      }
      resolve({ ok: !killedByTimeout && code === 0, exitCode: killedByTimeout ? 124 : (typeof code === 'number' ? code : 1), output: out, truncated, ...(spilled ? { fullOutputPath: spilled } : {}) });
    };
    child.on('error', (e) => finish(1, String(e.message || e)));
    child.on('close', (code) => finish(code));
  });
}

function readText(abs, offset, limit) {
  const raw = fs.readFileSync(abs, 'utf8');
  const lines = raw.split(/\r?\n/);
  const off = Math.max(1, Number(offset) || 1);
  const lim = Math.max(1, Math.min(Number(limit) || 800, 4000));
  const slice = lines.slice(off - 1, off - 1 + lim);
  const numbered = slice.map((l, i) => `${off + i}\t${l}`).join('\n');
  return {
    ok: true,
    path: abs,
    totalLines: lines.length,
    from: off,
    to: off + slice.length - 1,
    content: numbered.length > MAX_READ ? numbered.slice(0, MAX_READ) + '\n...[截断]' : numbered,
  };
}

function globToRegExp(pattern) {
  let re = '';
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === '*') {
      if (pattern[i + 1] === '*') { re += '.*'; i++; if (pattern[i + 1] === '/') i++; }
      else re += '[^/\\\\]*';
    } else if (c === '?') re += '.';
    else if ('\\^$.|+()[]{}'.includes(c)) re += '\\' + c;
    else if (c === '/') re += '[\\\\/]';
    else re += c;
  }
  return new RegExp('^' + re + '$', 'i');
}

function walk(root, maxFiles = 20000) {
  const out = [];
  const stack = [root];
  while (stack.length && out.length < maxFiles) {
    const dir = stack.pop();
    let ents;
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of ents) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (['node_modules', '.git', '.venv', '__pycache__', 'dist', '.cache'].includes(e.name)) continue;
        stack.push(p);
      } else if (e.isFile()) out.push(p);
    }
  }
  return out;
}

async function doGrep(args) {
  const pattern = String(args.pattern || '');
  if (!pattern) return { ok: false, error: '缺 pattern' };
  const root = args.path ? resolveRead(args.path) : AI_ROOT;
  const max = Math.max(1, Math.min(Number(args.max_results) || 120, 500));
  const include = args.include ? String(args.include) : '';

  // 优先 ripgrep（快），失败回落 node 扫描
  if (fs.existsSync(RG)) {
    const cmdArgs = ['--line-number', '--no-heading', '--color', 'never', '--max-count', '200', '--max-filesize', '8M', pattern, root];
    if (include) cmdArgs.push('-g', include);
    const r = await new Promise(res => {
      execFile(RG, cmdArgs, { timeout: 60000, windowsHide: true, maxBuffer: 16 * 1024 * 1024, encoding: 'utf8' },
        (err, stdout) => res(stdout || ''));
    });
    const lines = r.split(/\r?\n/).filter(Boolean).slice(0, max);
    return { ok: true, tool: 'rg', count: lines.length, matches: lines };
  }

  // 回落：node 递归 + 正则
  let re;
  try { re = new RegExp(pattern, 'i'); } catch (e) { return { ok: false, error: '正则非法: ' + e.message }; }
  const filter = include ? globToRegExp(include.replace(/^\*\*\//, '**/')) : null;
  const hits = [];
  for (const f of walk(root)) {
    if (hits.length >= max) break;
    if (filter && !filter.test(path.basename(f)) && !filter.test(f)) continue;
    let txt;
    try {
      if (fs.statSync(f).size > 8 * 1024 * 1024) continue;
      txt = fs.readFileSync(f, 'utf8');
    } catch { continue; }
    const ls = txt.split(/\r?\n/);
    for (let i = 0; i < ls.length && hits.length < max; i++) {
      if (re.test(ls[i])) hits.push(`${f}:${i + 1}:${ls[i].slice(0, 300)}`);
    }
  }
  return { ok: true, tool: 'node', count: hits.length, matches: hits };
}

function doGlob(args) {
  const pattern = String(args.pattern || '');
  if (!pattern) return { ok: false, error: '缺 pattern' };
  const root = args.path ? resolveRead(args.path) : AI_ROOT;
  const re = globToRegExp(pattern);
  const hits = [];
  const base = pattern.includes('/') || pattern.includes('\\') ? root : root;
  for (const f of walk(base)) {
    const rel = path.relative(root, f).replace(/\\/g, '/');
    if (re.test(rel) || re.test(path.basename(f))) hits.push(f);
    if (hits.length >= 300) break;
  }
  return { ok: true, count: hits.length, files: hits };
}

export async function executeTool(name, args, onAudit) {
  try {
    switch (name) {
      case 'read_file': {
        if (typeof args.path !== 'string' || !args.path) {
          return { ok: false, error: 'read_file 参数缺失：需要顶层 {"path":"绝对路径"}；参数不要嵌套在 arguments 键里' };
        }
        const p = resolveRead(args.path);
        if (!fs.existsSync(p)) return { ok: false, error: '文件不存在: ' + p };
        if (fs.statSync(p).isDirectory()) return { ok: false, error: '这是目录，请用 list_dir: ' + p };
        return readText(p, args.offset, args.limit);
      }
      case 'local_intel_query': {
        return await runIntelQuery(args || {});
      }
      case 'write_file': {
        if (typeof args.path !== 'string' || !args.path) {
          return { ok: false, error: 'write_file 参数缺失：需要顶层 {"path":"绝对路径","content":"内容"}；参数不要嵌套在 arguments 键里' };
        }
        const p = resolveWrite(args.path);
        fs.mkdirSync(path.dirname(p), { recursive: true });
        fs.writeFileSync(p, String(args.content ?? ''), 'utf8');
        return { ok: true, path: p, bytes: Buffer.byteLength(String(args.content ?? '')) };
      }
      case 'edit': {
        if (typeof args.path !== 'string' || !args.path) {
          return { ok: false, error: 'edit 参数缺失：需要顶层 {"path":"绝对路径","old_string":"原文","new_string":"新文"}；参数不要嵌套在 arguments 键里' };
        }
        const p = resolveWrite(args.path);
        if (!fs.existsSync(p)) return { ok: false, error: '文件不存在: ' + p };
        const oldS = String(args.old_string ?? '');
        const newS = String(args.new_string ?? '');
        if (!oldS) return { ok: false, error: 'old_string 不能为空' };
        const txt = fs.readFileSync(p, 'utf8');
        const count = txt.split(oldS).length - 1;
        if (count === 0) return { ok: false, error: 'old_string 未匹配到内容（请核对空格/换行/缩进）' };
        if (count > 1 && !args.replace_all) {
          return { ok: false, error: `old_string 出现 ${count} 次，不唯一。请带更多上下文，或设 replace_all=true`, occurrences: count };
        }
        // 2026-12-04 安全审计：单替换必须用函数式 replace —— 字符串 form 会解释
        // $$ $& $` $' 等模式，worker 写 JS/awk/perl 片段时会把 new_string 静默改写
        const next = args.replace_all ? txt.split(oldS).join(newS) : txt.replace(oldS, () => newS);
        fs.writeFileSync(p, next, 'utf8');
        return { ok: true, path: p, replaced: args.replace_all ? count : 1, bytes: Buffer.byteLength(next) };
      }
      case 'grep':
        return await doGrep(args);
      case 'glob':
        return doGlob(args);
      case 'list_dir': {
        if (typeof args.path !== 'string' || !args.path) {
          return { ok: false, error: 'list_dir 参数缺失：需要顶层 {"path":"绝对路径"}；参数不要嵌套在 arguments 键里' };
        }
        const p = resolveRead(args.path);
        if (!fs.existsSync(p)) return { ok: false, error: '目录不存在: ' + p };
        const items = fs.readdirSync(p, { withFileTypes: true }).map(d => (d.isDirectory() ? d.name + '/' : d.name));
        return { ok: true, path: p, count: items.length, items: items.slice(0, 500) };
      }
      case 'run_shell': {
        // 2026-12-08 护栏：危险命令/越界目录直接拒绝（护栏不是 OS 沙箱，详见 engine/sandbox.mjs）
        const cmdStr = String(args.command || '');
        const wdStr = args.workdir ? String(args.workdir) : AI_ROOT;
        const verdict = checkCommand(cmdStr, wdStr);
        if (!verdict.allow) {
          onAudit && onAudit({ type: 'shell-denied', rule: verdict.rule, reason: verdict.reason, command: cmdStr.slice(0, 300) });
          return {
            ok: false,
            error: `命令被安全护栏拒绝（${verdict.rule}）：${verdict.reason}。请改用执行器等价的非破坏性写法，或把操作范围限制在任务产物目录内。`,
            blocked: true,
          };
        }
        if (verdict.notices && verdict.notices.length) {
          onAudit && onAudit({ type: 'shell-notice', notices: verdict.notices, command: cmdStr.slice(0, 300) });
        }
        return await runShell(cmdStr, args.workdir, args.timeout_ms);
      }
      case 'fetch_url': {
        const url = String(args.url || '');
        if (!/^https?:\/\//i.test(url)) return { ok: false, error: '仅支持 http(s) URL' };
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 30000);
        try {
          const r = await fetch(url, { signal: ctrl.signal, headers: { 'User-Agent': 'Mozilla/5.0 launcher-worker' } });
          const txt = await r.text();
          return { ok: r.ok, status: r.status, url, content: txt.slice(0, 20000), truncated: txt.length > 20000 };
        } finally { clearTimeout(t); }
      }
      case 'kb_search': {
        const hits = kbSearch(String(args.query || ''), { type: args.type || null, k: Number(args.top_k) || 5 });
        kbTouch(hits.map(h => h.id));
        return { ok: true, count: hits.length, hits: hits.map(h => ({ type: h.type, title: h.title, lesson: h.lesson, path: h.path, confidence: h.confidence, hits: h.hits || 0 })) };
      }
      case 'kb_write': {
        const r = kbAdd({
          type: args.type, title: args.title, lesson: args.lesson,
          tags: args.tags, confidence: args.confidence,
          scope: 'global', source: 'worker',
        });
        return r.ok ? { ok: true, id: r.entry.id, updated: r.updated } : r;
      }
      default:
        return { ok: false, error: '未知工具: ' + name };
    }
  } catch (e) {
    return { ok: false, error: String(e.message || e) };
  }
}
