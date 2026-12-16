// 调度器 v3：事件驱动闭环 —— 扫描任务 → 派 worker/bridge → SSE 广播 → 完成触发下一步
// v3 变化：
//   ① 结果从 steps/<i>.result.json 合并，status.json 只由调度器写（消除 worker 覆盖竞态）
//   ② 支持 bridge 模式：把步骤外包给 dsh 会话，超时回落内置 worker
//   ③ output:'none' 的决策/复核步骤不再因「没有文件」被判失败
//   ④ 登记产物做存在性校验，假产物剔除
import fs from 'node:fs';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { createLLM } from './llm.mjs';
// 2026-12-08：worker 改由独立子进程执行（父进程重启不影响在跑步骤）
import { spawnWorker, reattach, pidAlive, readProc, readExit, readEventsFrom, clearProc, shiftStepFiles, dropProc } from './wproc.mjs';
import { bridgeConfig, writeDispatch, clearDispatch, readResult, resultPath, listPending } from './bridge.mjs';
import { checkContract, displayKeepOf } from './contract.mjs';
import { buildDevSteps } from '../modules.js';
import { canonArtifacts } from './canon.mjs';
import { addEntry as kbAdd } from './kb.mjs';

export function createScheduler({ jobsDir, apiKey, model, llm, bypassFile, maxConcurrent = 3, launcherRoot, hooks = {} }) {
  const root = launcherRoot || path.dirname(jobsDir);
  const bus = new EventEmitter();
  bus.setMaxListeners(50);
  // 外部可注入多模型池（llmpool）；否则退回单模型；let 声明支持热替换
  let llmClient = llm || createLLM({ apiKey, model: model || 'deepseek-chat' });
  function setLLM(next) { llmClient = next; emit('-', { type: 'llm-switched', model: next && next.model ? next.model : 'pool' }); }
  const inflight = new Set();   // 正在跑内置 worker 的 taskId
  const MAX_CONCURRENT = maxConcurrent;

  function emit(taskId, ev) {
    const rec = { taskId, ts: new Date().toISOString(), ...ev };
    if (ev.type !== 'think') console.log('[emit]', String(taskId).slice(-4), ev.type);
    bus.emit('log', rec);
  }

  // 2026-12-08 修（静态扫描发现）：全文件有 4 处 `log && log({...})`，但 log 从未定义 ——
  // 执行到即 ReferenceError。两处被外层 try/catch 吞掉，后果是：
  //   ① tidyArtifacts 移走第一个中间件后就中断，该步剩下的中间件不再清理；
  //   ② 契约失败分支在 return 之前抛出 → 写盘了却没 return，mergeResult 继续按成功路径走。
  // 现在给它真实实现：进事件总线（前端日志页可见）+ 服务端日志。
  function log(ev) {
    try { emit('-', ev && typeof ev === 'object' ? ev : { type: String(ev) }); } catch {}
  }

  function isBypassed() {
    try {
      const o = JSON.parse(fs.readFileSync(bypassFile, 'utf8').replace(/^\uFEFF/, ''));
      return new Date(o.until) > new Date();
    } catch { return false; }
  }

  function readTask(id) {
    const sf = path.join(jobsDir, id, 'status.json');
    if (!fs.existsSync(sf)) return null;
    try {
      const raw = fs.readFileSync(sf, 'utf8').replace(/^\uFEFF/, '');
      return JSON.parse(raw);
    } catch { return null; }
  }
  // 原子写（2026-11-24 竞态教训）：tmp + rename，杜绝撕裂读；
  // 同一进程的 read-modify-write 用 withTaskLock 串行化（HTTP 操作 vs 3s tick 竞态根因）
  function writeTask(task) {
    fs.mkdirSync(path.join(jobsDir, task.id), { recursive: true });
    const target = path.join(jobsDir, task.id, 'status.json');
    const tmp = target + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(task, null, 2), 'utf8');
    fs.renameSync(tmp, target);
  }

  const taskQueues = new Map();
  function withTaskLock(id, fn) {
    const prev = taskQueues.get(id) || Promise.resolve();
    // 2026-12-01 修：队列尾 promise 执行完后自清，避免 Map 随任务数无限增长（内存泄漏）
    const next = prev.then(() => fn(), () => fn());
    const stored = next.catch(() => {});
    taskQueues.set(id, stored);
    stored.then(() => { if (taskQueues.get(id) === stored) taskQueues.delete(id); }, () => {});
    return next;
  }

  function listActive() {
    const out = [];
    if (!fs.existsSync(jobsDir)) return out;
    for (const d of fs.readdirSync(jobsDir, { withFileTypes: true })) {
      if (!d.isDirectory()) continue;
      // 旧版根级任务目录（含 status.json）直接读
      const t = readTask(d.name);
      if (t) { if (t.status === 'running' || t.status === 'waiting') out.push(t); continue; }
      // 新版：任务/<模块>/<任务目录>，id 自带模块前缀（如 emergency/2026...-xxxx_CVE-...）
      let sub = [];
      try { sub = fs.readdirSync(path.join(jobsDir, d.name), { withFileTypes: true }); } catch { continue; }
      for (const d2 of sub) {
        if (!d2.isDirectory()) continue;
        const t2 = readTask(d.name + '/' + d2.name);
        if (t2 && (t2.status === 'running' || t2.status === 'waiting')) out.push(t2);
      }
    }
    return out;
  }

  function upstreamArtifacts(task, stepIndex) {
    const arts = [];
    // fork 子任务注入的父任务产物（reproduce pcap / judge 报告等），排最前
    for (const a of (task.preArtifacts || [])) arts.push(a);
    for (let i = 0; i < stepIndex; i++) for (const a of (task.steps[i].artifacts || [])) arts.push(a);
    return arts;
  }

  // ---- 步骤类型判定（v4 gate 语义分化）----
  //   decision  = 人工决策/复核步，无 AI 产物（gate=true + output='none'）
  //                → tick 直接 waiting，等 /api/confirm 推进
  //   approval  = AI 执行步 + 写前审批（gate=true + 有产物）
  //                → tick 派 AI 执行，mergeResult 完成后标 pending-approval
  //                  等 /api/confirm 推进
  //   ai        = AI 自动步（gate=false）
  //                → tick 派 AI，mergeResult 完成后直接推进下一步
  function stepKind(step) {
    if (step.select) return 'select';        // 人工多选步（2026-11-25）：等前端提交勾选
    if (step.preGate) return 'preapproval';  // 2026-12-02：执行前闸门（文章/订阅号：先确认再跑）
    if (step.output === 'none') return 'decision';
    if (step.gate) return 'approval';
    return 'ai';
  }

  // ---- 产物结构治理：散在 artifacts 根目录的文件收进步骤子目录；每次合并后刷新 README 索引 ----
  // 2026-12-08 用户定：研判步一旦拿到 POC 清单，就随 verdict.json 一起落盘 ——
  // 避免出现「结论说有公开 POC，但证据链里没地址」的缺口。
  // 引擎侧兜底（不依赖 LLM 是否记得写）：intel.json 的 exploit.poc_list → verdict.poc_links。
  function persistJudgePoc(stepKey, stepDir) {
    if (!/^(judge|judge1|judge_b)$/.test(String(stepKey || ''))) return;
    const vpath = path.join(stepDir, 'verdict.json');
    if (!fs.existsSync(vpath)) return;
    let v = null;
    try { v = JSON.parse(fs.readFileSync(vpath, 'utf8').replace(/^\uFEFF/, '')); } catch { return; }
    if (!v || typeof v !== 'object') return;
    const vv = (v.verdict && typeof v.verdict === 'object') ? v.verdict : v;

    const normalize = (raw) => {
      const s = String(raw || '').trim();
      const m = s.match(/^(https?:\/\/\S+?)(?:\s*\(([^)]*)\))?$/);
      const url = m ? m[1] : s;
      return /^https?:\/\//i.test(url) ? { url, at: (m && m[2]) ? m[2] : '' } : null;
    };
    // 已有（LLM 或上次兜底写的）优先，其次 intel.json
    let links = [];
    const prev = vv.poc_links || vv.pocLinks || vv.pocs;
    if (Array.isArray(prev)) {
      for (const p of prev) {
        const n = (p && typeof p === 'object') ? (p.url ? { url: String(p.url), at: String(p.at || '') } : null) : normalize(p);
        if (n) links.push(n);
      }
    }
    if (!links.length) {
      const ipath = path.join(stepDir, 'intel.json');
      if (fs.existsSync(ipath)) {
        try {
          const it = JSON.parse(fs.readFileSync(ipath, 'utf8').replace(/^\uFEFF/, ''));
          const list = (it.exploit && it.exploit.poc_list) || [];
          for (const raw of list) { const n = normalize(raw); if (n) links.push(n); }
        } catch { /* intel 读不出来就跳过 */ }
      }
    }
    if (!links.length) return;
    // 去重
    const seen = new Set();
    links = links.filter((p) => (seen.has(p.url) ? false : (seen.add(p.url), true)));
    const same = JSON.stringify(vv.poc_links || []) === JSON.stringify(links);
    if (same) return;
    vv.poc_links = links;
    if (vv.has_poc !== true) vv.has_poc = true;
    try { fs.writeFileSync(vpath, JSON.stringify(v, null, 2), 'utf8'); } catch { return; }
    emit('-', { type: 'judge-poc-saved', count: links.length });
  }

  function stepArtifactDir(t, idx) {
    const s = t.steps[idx];
    // 2026-12-08：步骤数组可能被回填（如补 judge 步）导致序号变化，
    // dirName 一旦写死就沿用原目录名，避免历史 artifacts 目录错位。
    const name = s.dirName || `${String(idx + 1).padStart(2, '0')}-${s.key}`;
    return path.join(jobsDir, t.id, 'artifacts', name);
  }
  // 2026-12-02 产物治理：展示层只留「交付物」，中间件统一进 过程/
  // 交付物白名单：文档(md) / 截图(png,jpg) / 流量(pcap) / 规则(xml,rulexml) / 扫描脚本(vuls*.py) / 复现脚本(repro_*.py)
  //               / 校验(SHA256SUMS) / 元数据(meta.json,*report.json,*manifest.json,matrix.json)
  const KEEP_RE = [
    /\.md$/i, /\.(png|jpe?g|webp)$/i, /\.pcap(ng)?$/i, /\.(rulexml|xml)$/i,
    /^vuls.*\.py$/i, /^repro_.*\.py$/i,
    /^sha256sums/i, /^meta\.json$/i, /report\.json$/i, /manifest\.json$/i, /^matrix\.json$/i,
  ];
  // 中间件黑名单（命中即移入 过程/，并从展示层登记里摘掉）
  const JUNK_RE = [
    /^probe/i, /^gen_/i, /^build_/i, /^run_/i, /^capture\.sh$/i, /^deploy\.sh$/i,
    /^pcap_(check|dump)\.py$/i, /^selftest_version_logic\.py$/i, /^win_selftest_run\.py$/i,
    /\.log$/i, /-txns-.*\.txt$/i, /_run_out\.txt$/i,
    /^(attack|benign|fixed)\.json$/i,      // 造包数据（单份就几百 KB）
    /^benign.*\.(sh|txt)$/i,               // 良性流量生成脚本 */

    /^patch-.*\.diff$/i,                   // 补丁原文
  ];
  function isJunkName(name) {
    if (KEEP_RE.some(r => r.test(name))) return false;
    return JUNK_RE.some(r => r.test(name));
  }
  // 2026-12-03 用户定：按步的展示白名单 —— 前端只列用户要看的那几类，其余一律进「过程/」
  // 白名单定义在 contract.mjs（DISPLAY_KEEP），与契约的"必须有/不能有"分开：契约管合规，这里管展示。
  function displayFilterOf(key) { return displayKeepOf(key); }
  function tidyArtifacts(t, idx) {
    const artRoot = path.join(jobsDir, t.id, 'artifacts');
    const s = t.steps[idx];
    const stepDir = stepArtifactDir(t, idx);
    const procDir = path.join(stepDir, '过程');
    const keepList = displayFilterOf(s.key);   // 该步的展示白名单（可为空 → 走通用规则）
    const moveTo = (src, dstDir) => {
      fs.mkdirSync(dstDir, { recursive: true });
      let dst = path.join(dstDir, path.basename(src));
      if (fs.existsSync(dst)) {
        const e = path.extname(dst), b = path.basename(dst, e);
        dst = path.join(dstDir, `${b}-${Date.now() % 100000}${e}`);
      }
      fs.renameSync(src, dst);
      return dst;
    };
    // ① 已登记产物：散在 artifacts 根的收进步目录
    for (const a of (s.artifacts || [])) {
      try {
        if (!a || !a.path || a.type === 'link' || /^https?:/i.test(a.path)) continue;
        if (!fs.existsSync(a.path)) continue;
        if (fs.statSync(a.path).isFile() && path.dirname(a.path) === artRoot) a.path = moveTo(a.path, stepDir);
      } catch { /* 单个失败不阻塞 */ }
    }
    // ② 步目录内的中间件 → 过程/，并从展示层登记里摘掉
    //    2026-12-03：配了展示白名单的步，白名单外的**文件**一律移走（子目录如 scripts/ 保持不动）
    try {
      if (fs.existsSync(stepDir)) {
        for (const ent of fs.readdirSync(stepDir, { withFileTypes: true })) {
          if (!ent.isFile()) continue;
          const allowed = keepList ? keepList.some(r => r.test(ent.name)) : !isJunkName(ent.name);
          if (allowed) continue;
          const src = path.join(stepDir, ent.name);
          const dst = moveTo(src, procDir);
          // 从展示层摘掉（路径被移动的登记项）
          s.artifacts = (s.artifacts || []).filter(a => a.path !== src);
          log && log({ type: 'artifact-junk', step: idx + 1, name: ent.name, movedTo: dst });
        }
      }
    } catch { /* 扫描失败不阻塞 */ }
  }
  // 2026-12-02 产物治理②：跨步同名文档 —— 冗余拷贝移入过程/，有意义变体加来源后缀
  function dedupeCrossStepDocs(t) {
    try {
      const byName = new Map();   // basename -> [{ idx, path, size }]
      for (let i = 0; i < t.steps.length; i++) {
        for (const a of (t.steps[i].artifacts || [])) {
          if (!a || !a.path || !fs.existsSync(a.path)) continue;
          if (!/\.md$/i.test(a.path)) continue;
          const base = path.basename(a.path);
          if (!byName.has(base)) byName.set(base, []);
          byName.get(base).push({ idx: i, path: a.path, size: fs.statSync(a.path).size });
        }
      }
      for (const [base, list] of byName) {
        if (list.length < 2) continue;
        list.sort((x, y) => x.idx - y.idx);
        const first = list[0];
        const firstHash = (() => { try { return require('node:crypto').createHash('md5').update(fs.readFileSync(first.path)).digest('hex'); } catch { return ''; } })();
        for (const later of list.slice(1)) {
          try {
            const hash = (() => { try { return require('node:crypto').createHash('md5').update(fs.readFileSync(later.path)).digest('hex'); } catch { return ''; } })();
            const stepDir = stepArtifactDir(t, later.idx);
            const procDir = path.join(stepDir, '过程');
            const art = (t.steps[later.idx].artifacts || []).find(a => a.path === later.path);
            if (firstHash && hash === firstHash) {
              // 完全相同的拷贝 → 移入过程/，展示层改为引用首版
              fs.mkdirSync(procDir, { recursive: true });
              let dst = path.join(procDir, base);
              if (fs.existsSync(dst)) dst = path.join(procDir, `dup-${Date.now() % 100000}-${base}`);
              fs.renameSync(later.path, dst);
              if (art) { art.path = first.path; art.name = (art.name || base.replace(/\.md$/i, '')) + '（引用首版）'; }
            } else if (later.size < first.size * 0.5) {
              // 明显更短 → 视为摘要变体，加步骤来源后缀
              const suffix = `-${t.steps[later.idx].key}`;
              const dst = path.join(path.dirname(later.path), base.replace(/\.md$/i, suffix + '.md'));
              fs.renameSync(later.path, dst);
              if (art) art.path = dst;
            } else {
              // 大小接近但内容不同 → 也可能被误读为权威版，同样加来源后缀
              const dst = path.join(path.dirname(later.path), base.replace(/\.md$/i, `-${t.steps[later.idx].key}.md`));
              if (!fs.existsSync(dst)) { fs.renameSync(later.path, dst); if (art) art.path = dst; }
            }
          } catch { /* 单个失败不阻塞 */ }
        }
      }
    } catch { /* 去重失败不阻塞 */ }
  }

  // 2026-12-02 产物治理③：内容自检 —— 重复章节 / 失效相对路径 / 截图重复
  function auditArtifacts(t) {
    const warns = [];
    for (let i = 0; i < t.steps.length; i++) {
      const s = t.steps[i];
      const stepDir = stepArtifactDir(t, i);
      const pngHashes = new Map();
      for (const a of (s.artifacts || [])) {
        try {
          if (!a || !a.path || !fs.existsSync(a.path)) continue;
          const base = path.basename(a.path);
          if (/\.md$/i.test(a.path)) {
            const txt = fs.readFileSync(a.path, 'utf8');
            // a) 重复章节
            const heads = txt.split('\n').filter(l => /^##\s+/.test(l)).map(l => l.trim());
            const seen = new Set();
            for (const h of heads) {
              if (seen.has(h)) warns.push(`[步骤${i + 1}] ${base}：重复章节 ${h}`);
              seen.add(h);
            }
            // b) 引用的相对路径是否存在（限 截图/ pcap/ 目录与同目录文件）
            // 2026-12-07 修（误报）：此前把报告里的 URL 端点伪路径也当文件引用，
            // 例 `…/autodiscover/autodiscover.xml`（OWA 接口）、`references/cn_exposure_baseline.md`（skill 参考文档）
            // 都被判「引用路径不存在」→ 每份报告都挂警告，真问题反而被淹没。
            const refs = [...txt.matchAll(/([\w\u4e00-\u9fa5.-]+\/[\w\u4e00-\u9fa5.-]+\.(?:png|jpe?g|pcap|md|xml|rulexml))/g)]
              .map(m => ({ r: m[1], pre: txt[m.index - 1] || '' }))
              .filter(x => !/\.\.|[\(\)\[\]<>*?]|^\d+-\d+\./.test(x.r))          // 排除 A01..A18 这段范围写法与通配
              .filter(x => x.pre !== '/' && x.pre !== '\\')                      // 前面还有分隔符 → 是 URL/端点路径，不是文件引用
              .filter(x => !/^(references|skills|assets|node_modules)\//i.test(x.r))  // skill/依赖目录，不是本任务产物
              .map(x => x.r);
            for (const r of new Set(refs)) {
              const cand = [path.join(stepDir, r), path.join(path.dirname(a.path), r), path.join(jobsDir, t.id, 'artifacts', r)];
              if (!cand.some(p2 => fs.existsSync(p2))) warns.push(`[步骤${i + 1}] ${base}：引用路径不存在 ${r}`);
            }
          } else if (/\\.(png|jpe?g)$/i.test(a.path)) {
            const h = (() => { try { return require('node:crypto').createHash('md5').update(fs.readFileSync(a.path)).digest('hex'); } catch { return ''; } })();
            if (h && pngHashes.has(h)) warns.push(`[步骤${i + 1}] 截图重复：${base} 与 ${pngHashes.get(h)} 内容相同`);
            else if (h) pngHashes.set(h, base);
          }
        } catch { /* 单个失败不阻塞 */ }
      }
    }
    return warns;
  }

  function writeArtifactsIndex(t) {
    try {
      const artRoot = path.join(jobsDir, t.id, 'artifacts');
      fs.mkdirSync(artRoot, { recursive: true });
      const sizeOf = (f) => { try { const b = fs.statSync(f).size; return b > 1024 * 1024 ? (b / 1048576).toFixed(1) + 'MB' : Math.max(1, Math.round(b / 1024)) + 'KB'; } catch { return '?'; } };
      const notes = t.__auditWarns || [];
      const lines = [
        `# 产物索引 · ${t.title || t.id}`,
        '',
        `- 任务状态：**${t.status}**`,
        `- 任务目录：\`${path.join(jobsDir, t.id)}\``,
        `- 生成时间：${new Date().toLocaleString('zh-CN')}`,
        `- 步骤进度：${(t.steps || []).filter(x => ['done', 'skipped', 'failed'].includes(x.status)).length}/${(t.steps || []).length}`,
        '',
      ];
      if (notes.length) {
        lines.push('## ⚠️ 自检警告（' + notes.length + '）', '');
        for (const w of notes) lines.push('- ' + w);
        lines.push('');
      }
      lines.push('## 各步交付物', '');
      for (let i = 0; i < t.steps.length; i++) {
        const s = t.steps[i];
        const verdict = s.note ? String(s.note).split('｜')[0].slice(0, 120) : '';
        lines.push(`### ${String(i + 1).padStart(2, '0')} · ${s.name}  \`${s.status}\``);
        if (verdict) lines.push(`> ${verdict}`);
        const DIR_CN = { '截图': '实机截图', 'screenshots': '实机截图', 'pcap': '流量包', '流量': '流量包', 'evidence': '运行日志/证据', '脚本': '可执行脚本', 'scripts': '可执行脚本', 'code': '可执行脚本', 'rule': '规则文件', 'probe': '探测脚本与日志', 'validate': '校验输出', '_import': '导入产物', 'linux': 'Linux 版', 'windows': 'Windows 版' };
        const arts = (s.artifacts || []);
        if (!arts.length) lines.push('- （无登记产物）');
        for (const a of arts) {
          const sz = a.type === 'link' || /^https?:/i.test(a.path || '') ? '' : ` · ${sizeOf(a.path)}`;
          const rel = a.path ? String(a.path).replace(path.join(jobsDir, t.id) + path.sep, '') : '';
          // pcap 来源标注：同名 attack.pcap 在多步出现时，指明是哪一份
          let origin = '';
          if (/\.pcap(ng)?$/i.test(a.path || '')) {
            origin = { dpi_deploy: '原始抓包', dpi_rulegen: '根因用', dpi_rulecreate: '规则造包', dpi_adversarial: '对抗造包', dpi_create: '规则造包', dpi_ruleverify: '回放用' }[s.key] || '';
          }
          const label = (a.name || '产物') + (origin ? ` · ${origin}` : '');
          lines.push(`- **${label}**${sz} — \`${rel || a.path}\``);
        }
        // 子目录汇总（未登记但存在的交付物目录）
        try {
          const sd = stepArtifactDir(t, i);
          if (fs.existsSync(sd)) {
            for (const ent of fs.readdirSync(sd, { withFileTypes: true })) {
              if (!ent.isDirectory() || ent.name === '过程') continue;
              const sub = path.join(sd, ent.name);
              const cnt = fs.readdirSync(sub, { withFileTypes: true }).filter(e => e.isFile()).length;
              const cn = DIR_CN[ent.name] ? `（${DIR_CN[ent.name]}）` : '';
              lines.push(`- **${ent.name}/**${cn} · ${cnt} 个文件`);
            }
          }
        } catch { /* 目录汇总失败不阻塞 */ }
        lines.push('');
      }
      fs.writeFileSync(path.join(artRoot, 'README.md'), lines.join('\n'), 'utf8');
    } catch { /* 索引失败不阻塞 */ }
  }

  // ---- 合并 worker/bridge 写出的 result.json ----

  // ===== 自检触发：素材/规则步发现「复用包与判据不匹配/假阴性风险」→ 登记补插意图（下一轮 tick 应用）=====
  function maybeAddAnalysisSteps(taskId, idx) {
    try {
      const t = readTask(taskId);
      if (!t || t.module !== 'dpi-release') return;
      const step = t.steps[idx] || {};
      const key = String(step.key || '');
      if (!/^(pcap_|rule_)/.test(key)) return;
      const rp = path.join(jobsDir, taskId, 'steps', `${idx + 1}.result.json`);
      let res = null;
      try { res = JSON.parse(fs.readFileSync(rp, 'utf8')); } catch { return; }
      if (!res) return;
      const needAdv = !!(res.needAdversarial || res.need_adversarial);
      const needRc = !!(res.needRootcause || res.need_rootcause);
      if (!needAdv && !needRc) return;
      const short = key.replace(/^(pcap_|rule_)/, '');
      const has = k => t.steps.some(x => x.key === k);
      const want = [];
      if (needRc && !has('rc_' + short)) want.push('rc_' + short);
      if (needAdv && !has('adv_' + short)) want.push('adv_' + short);
      // 已被登记过就不重复
      const pend = t.pendingInserts || [];
      if (want.every(k => pend.some(p => p.key === k))) return;
      const list = want.filter(k => !pend.some(p => p.key === k)).map(k => ({
        key: k,
        afterKey: 'rule_' + short,          // 插到该泳道规则步之后（不打断已开始执行的顺序）
        name: k.startsWith('adv_') ? `误报漏报对抗 · ${short}` : `根因分析 · ${short}`,
        skill: k.startsWith('adv_') ? '误报漏报分析' : 'ds-dpi-rule-create',
        lane: 'cve-' + short,
        cve: short,
        artifact: k.startsWith('adv_') ? '误报漏报对抗分析.md（自检触发补跑）' : '根因分析.md（自检触发补跑）',
        reason: res.needReason || res.need_reason || '自检发现复用包与判据不匹配/假阴性风险',
      }));
      if (!list.length) return;
      t.pendingInserts = pend.concat(list);
      t.updatedAt = new Date().toISOString();
      writeTask(t);
      emit(taskId, { type: 'auto-analysis-pending', step: idx + 1, pending: list.map(x => x.key) });
      console.log('[auto-analysis] 登记待插入:', list.map(x => x.key).join(','), '原因:', list[0].reason);
    } catch (e) {
      console.log('[auto-analysis] 登记失败:', e.message);
    }
  }

  // 应用待插入（在 tick 取步之前执行，按 key 定位，避免索引漂移）
  function applyPendingInserts(task) {
    if (!task || !Array.isArray(task.pendingInserts) || !task.pendingInserts.length) return task;
    let changed = false;
    const deferred = [];
    for (const p of task.pendingInserts) {
      if (task.steps.some(x => x.key === p.key)) continue;
      let at = task.steps.findIndex(x => x.key === p.afterKey);
      at = at >= 0 ? at + 1 : task.steps.length;
      // 2026-12-15 根治「结果文件过期（索引错位）」：
      // ① 插入点之后有在跑/已派单步骤 → 本轮不插（留在队列，下个 tick 再试）。
      //    活 worker 的 steps/<i>.* 与 _workers/<i>.proc.json 正被写，后移会把文件从它脚下抽走。
      // ② 安静时先 shiftStepFiles 把 steps/dispatch/_workers/artifacts 整体后移，再 splice——
      //    原实现只 splice 不动文件，老结果文件留在旧索引，stale 闸门必然误杀。
      const busy = (task.steps || []).slice(at).some(x => x.status === 'running' || x.status === 'dispatched');
      if (busy) { deferred.push(p); continue; }
      shiftStepFiles(path.join(jobsDir, task.id), at, 1);
      task.steps.splice(at, 0, {
        key: p.key, name: p.name, skill: p.skill, gate: false, optional: false,
        status: 'todo', artifacts: [], lane: p.lane, cve: p.cve, artifact: p.artifact,
        note: '自检触发补跑：' + p.reason,
      });
      changed = true;
      emit(task.id, { type: 'auto-analysis', added: p.key, reason: p.reason });
      console.log('[auto-analysis] 已插入:', p.key, '原因:', p.reason);
    }
    task.pendingInserts = deferred;
    if (changed) writeTask(task);
    return changed ? readTask(task.id) : task;
  }


  function mergeResult(taskId, idx, source = 'worker') {
    const t = readTask(taskId);
    if (!t) return { ok: false, reason: '任务已删除' };
  // rel_fetch 完成后：用 manifest 把标题补成「DPI 发版 · <发版日期> · N 个漏洞」（2026-11-25）
  // 2026-12-01 修：原实现引用未定义的 task（参数名是 taskId），ReferenceError 被 try/catch 吞掉，从未生效
  try {
    if (t && t.module === 'dpi-release') {
      const st = (t.steps || [])[idx] || {};
      if (st.key === 'rel_fetch') {
        const mfPath = path.join(jobsDir, t.id, 'artifacts', `${String(idx + 1).padStart(2, '0')}-rel_fetch`, 'batch-manifest.json');
        if (fs.existsSync(mfPath)) {
          const mf = JSON.parse(fs.readFileSync(mfPath, 'utf8'));
          const wk = mf.week || '';
          const n = mf.count || (mf.rows || []).length;
          t.title = `DPI 发版 · ${wk}${n ? ' · ' + n + ' 个漏洞' : ''}`;
        }
      }
    }
  } catch { /* 标题增强失败不影响流程 */ }

    const jobDir = path.join(jobsDir, taskId);
    const r = readResult(jobDir, idx);
    if (!r) return { ok: false, reason: '无 result.json' };
    const s = t.steps[idx];
    if (!s) return { ok: false, reason: '步骤不存在' };

    // 2026-12-15 根治「结果文件过期」反复误杀（28363/41948/7020 三连复盘）：
    // 已终态的步骤（done/skipped/disabled）说明结果早已合并、下游已消费。
    // 任何迟到的二次合并（adopt 残留监听、重启后 reap、dispatchedAt 被某路径刷新后
    // 重读旧 result）都必须直接丢弃——没有这层拦截时，stale 闸门会把已 done 的步骤
    // 用「索引错位」为由打回 failed，任务看板出现「下游全 done、上游挂着 failed」的假相。
    if (['done', 'skipped', 'disabled'].includes(s.status)) {
      return { ok: false, reason: 'already-merged' };
    }

    // 2026-12-02：结果文件比本次派单还旧 → 步骤插入前的遗留文件，禁止合并（否则串到别的步）
    try {
      const mtime = fs.statSync(resultPath(jobDir, idx)).mtimeMs;
      if (s.dispatchedAt && mtime < Date.parse(s.dispatchedAt) - 2000) {
        // 2026-12-15 修（CVE-2026-7020 实测）：步骤还有活 worker 子进程时，旧 result
        // 不是「过期」而是「上一次执行的真产物、本次派单尚未落盘」——resume 误清 running 步
        // 触发重派后，stale 闸门会把先到的真结果连同步骤打死。活进程在 → 本轮不合并不判死，
        // 等子进程写新结果；子进程死了才走原来的拦截。
        const _pr = readProc(jobDir, idx);
        if (_pr && pidAlive(_pr.pid)) return { ok: false, reason: 'stale-result-live-worker' };
        s.status = 'failed';
        s.note = '结果文件过期（步骤插入导致索引错位），已拦截；请重试本步';
        t.status = 'failed';
        writeTask(t);
        clearDispatch(jobDir, idx);
        emit(taskId, { type: 'stale-result', step: idx + 1 });
        return { ok: false, reason: 'stale-result' };
      }
    } catch {}
    // 通过 stale 闸门、确定要合并（或判死）了 → 本步旧 proc.json 使命结束，删掉。
    // 不删的话，Windows PID 复用后 pidAlive(旧pid)=true，自愈会把已完成步骤「复活」
    // 成 running 再触发二次合并（86793 实测：16:00 复活、16:02 被 stale 误杀）。
    // 注意必须在 stale 闸门之后删——闸门里的「活 worker 豁免」要靠 proc 文件判活。
    dropProc(jobDir, idx);

    const declared = Array.isArray(r.artifacts) ? r.artifacts : [];
    const kept = [];
    const dropped = [];
    for (const a of declared) {
      if (!a) continue;
      // 2026-11-30：text 产物可以只带 content、不带 path；带 path 的把文件读进 content，前端才显示“发群文字”
      if (a.type === 'text' && a.content) { kept.push(a); continue; }
      if (!a.path) continue;
      if (a.type === 'link' || /^https?:\/\//i.test(a.path)) { kept.push(a); continue; }
      if (fs.existsSync(a.path)) {
        if (a.type === 'text' && !a.content) {
          try { a.content = fs.readFileSync(a.path, 'utf8'); } catch {}
        }
        kept.push(a);
      } else dropped.push(a.path);
    }
    const needArtifact = s.output !== 'none';

    if (r.status === 'done' && needArtifact && kept.length === 0) {
      s.status = 'failed';
      s.note = '标 done 但无有效文件产物，判定假完成：' + String(r.note || r.summary || '无说明').slice(0, 80)
        + (dropped.length ? `（登记了 ${dropped.length} 个不存在的路径）` : '');
      t.status = 'failed';
      writeTask(t);
      clearDispatch(jobDir, idx);
      emit(taskId, { type: 'step-failed-no-product', step: idx + 1, dropped });
      return { ok: false, reason: '假完成' };
    }

    if (r.status === 'failed') {
      s.status = 'failed';
      s.artifacts = kept;
      s.note = String(r.note || '执行失败').slice(0, 2000);
      // 2026-12-15（CVE-2026-42138 复盘）：dpi_deploy 的环境类失败（靶机不可达 / 镜像拉取超时 /
      // 同机并发拉取占满带宽）是**瞬时外部故障**，不是产物质量问题——worker 如实报 failed 时
      // 走不到下面 done 路径的 env-ready 分支，任务被直接打死。与 141353 同一口径：
      // 改判 paused 等人工/环境恢复，恢复后点「继续」重跑本步即可。
      // 2026-12-15 借鉴 DeltaGuard 退出码语义：优先认 worker 显式写的 error_kind 字段，正则兜底。
      const _envFail = t.steps[idx].key === 'dpi_deploy'
        && (r.error_kind === 'env'
          || /靶机|不可达|Connection (?:timed out|refused|closed)|环境未就绪|未达成（环境|镜像拉取|拉取卡|docker pull|带宽|Pulling fs layer|no route|ssh: connect/i.test(s.note));
      if (_envFail) {
        t.status = 'paused';
        t.pausedAt = new Date().toISOString();
        t.pauseReason = '环境类失败：' + s.note.slice(0, 120) + ' —— 环境恢复后点「继续」重跑本步（不自动重试）';
        emit(taskId, { type: 'env-unavailable', step: idx + 1, text: t.pauseReason });
      } else {
        t.status = 'failed';
      }
      writeTask(t);
      clearDispatch(jobDir, idx);
      emit(taskId, { type: 'step-failed', step: idx + 1, note: s.note, source });
      maybeDistill(t);
      return { ok: false, reason: '失败' };
    }

    s.status = 'done';
    delete s.feedback;   // 2026-12-02：人工打回意见只作用于重跑的那一次，完成后清掉避免污染后续
    s.artifacts = canonArtifacts(s.key, kept);
    s.note = String(r.note || '').slice(0, 2000) || (r.summary ? String(r.summary).slice(0, 80) : '完成');
    if (r.summary) s.summary = String(r.summary).slice(0, 500);
    s.completedAt = new Date().toISOString();
    // 2026-12-07 组合任务：worker 在 result.json 里回写的族/链元数据合并回任务（研判步补全 handler/param/环结构）
    try {
      if (t.relation === 'family' && Array.isArray(r.family_entries) && r.family_entries.length) {
        t.family = t.family || {};
        const byCve = new Map((t.family.entries || []).map(e => [String(e.cve || '').toUpperCase(), e]));
        for (const e of r.family_entries) {
          if (!e || !e.cve) continue;
          const key = String(e.cve).toUpperCase();
          byCve.set(key, { ...(byCve.get(key) || {}), ...e, cve: key });
        }
        t.family.entries = [...byCve.values()];
        if (r.family_product) t.family.product = r.family_product;
        if (r.family_cwe) t.family.cwe = r.family_cwe;
      }
      if (t.relation === 'chain' && Array.isArray(r.chain_rings) && r.chain_rings.length) {
        t.chainMeta = t.chainMeta || {};
        t.chainMeta.rings = r.chain_rings;
      }
    } catch { /* 族/链元数据合并失败不影响主流程 */ }
    delete s.dispatchedAt;
    // token 计量（2026-12-02）：worker 写的 steps/<idx>.usage.json 挂到 step.usage，仪表盘按日/模型汇总
    try {
      const up = path.join(jobDir, 'steps', `${idx}.usage.json`);
      if (fs.existsSync(up)) {
        const u = JSON.parse(fs.readFileSync(up, 'utf8'));
        s.usage = { ...(u.usage || {}), profile: u.profile || '', llmCalls: u.llmCalls || 0, ms: u.ms || 0 };
      } else {
        // 2026-12-02 bridge 兜底：dsh 子代理不回报 usage，按 dispatch prompt + 轨迹工具输出字符数估算（chars/2.5）
        let chars = 0;
        try {
          const dp = path.join(jobsDir, t.id, 'dispatch', `${idx}.json`);
          if (fs.existsSync(dp)) chars += fs.statSync(dp).size;
        } catch {}
        try {
          const tf = path.join(jobDir, 'steps', `${idx}.trace.jsonl`);
          if (fs.existsSync(tf)) {
            for (const line of fs.readFileSync(tf, 'utf8').split('\n')) {
              if (!line.trim()) continue;
              try {
                const ev = JSON.parse(line);
                if (ev.type === 'tool-result') chars += String(ev.result == null ? '' : (typeof ev.result === 'string' ? ev.result : JSON.stringify(ev.result))).length;
              } catch {}
            }
          }
        } catch {}
        if (chars > 0) {
          const est = Math.round(chars / 2.5);
          s.usage = { prompt_tokens: est, completion_tokens: 0, total_tokens: est, profile: 'bridge-estimate', llmCalls: 0, ms: 0, estimated: true };
        }
      }
    } catch {}
    // 2026-12-03 产物契约闸门：该步产物结构不符 → 判 failed，把缺什么写进 note（避免"每次产物都不一样"流到下游）
    // 2026-12-04 安全审计（critical）：原实现 readTask 另取 cur 写盘、但没 return，
    // 函数末尾 writeTask(t) 用旧快照把 failed/reproState/ruleGap 全部覆盖 ——
    // 契约闸门与 ruleGap 实际从未生效。现在一律改在 t 上，并在必须中断时立刻返回。
    try {
      const cc = checkContract(t.steps[idx].key, stepArtifactDir(t, idx), t.steps[idx], { routeChoices: t.routeChoices });
      // 2026-12-08：研判步把 POC 清单固化进 verdict.json（引擎兜底，不依赖 LLM）
      try { persistJudgePoc(t.steps[idx].key, stepArtifactDir(t, idx)); } catch {}
      if (!cc.ok) {
        t.steps[idx].status = 'failed';
        t.steps[idx].note = '产物不符合契约：' + cc.errors.slice(0, 3).join('；');
        // 2026-12-08（CVE-2026-141353 复盘）：靶机不可达属于**外部环境故障**，不是产物质量问题。
        // 原实现一律判 failed，随后被 confirm / orphan-reset 反复重派：实测重试 12 轮、烧掉 156 万
        // prompt token、拖了 4 小时。现在环境类失败与重试超限都改为「暂停等人工」，不再自动重派。
        const _errText = cc.errors.join('；');
        t.steps[idx].attempts = Number(t.steps[idx].attempts || 0) + 1;
        const _envDown = /靶机|不可达|Connection (?:timed out|refused|closed)|环境未就绪|TcpTestSucceeded\s*=\s*False|no route|ssh: connect/i.test(_errText);
        if (_envDown) {
          t.status = 'paused';
          t.pausedAt = new Date().toISOString();
          t.pauseReason = '环境不可用：' + _errText.slice(0, 120) + ' —— 靶机恢复后点「继续」重跑本步（不自动重试）';
          t.steps[idx].note += '｜目标机不可达，已暂停等人工（不再自动重试）';
          emit(t.id, { type: 'env-unavailable', step: idx + 1, text: t.pauseReason });
        } else if (t.steps[idx].attempts >= 3) {
          t.status = 'paused';
          t.pausedAt = new Date().toISOString();
          t.pauseReason = '本步已失败 ' + t.steps[idx].attempts + ' 次（上限 3），暂停等人工判断：' + _errText.slice(0, 120);
          emit(t.id, { type: 'retry-exhausted', step: idx + 1, attempts: t.steps[idx].attempts });
        } else {
          t.status = 'failed';
        }
        writeTask(t);
        clearDispatch(jobDir, idx);
        emit(t.id, { type: 'contract-fail', step: idx + 1, errors: cc.errors.slice(0, 5) });
        log && log({ type: 'contract-fail', step: idx + 1, errors: cc.errors });
        return { ok: false, reason: '契约不合', contractFail: true };
      } else if ((cc.repro === 'simulated' || cc.repro === 'fake-evidence') && t.steps[idx].key === 'dpi_deploy') {
        // 2026-12-09（用户严令）：**禁止假复现 / 假部署环境 / 假回显命令**。
        //  · simulated     = 靶场是自建语义等价实现（环境是假的）
        //  · fake-evidence = POC 把证据串写死在输出里（证据是假的）
        // 两类都判「不构成真实复现」：跳 DPI 泳道 + 跳扫描泳道 + 任务记阻断级警告。
        const isFakeEv = cc.repro === 'fake-evidence';
        t.steps[idx].reproState = isFakeEv ? 'fake-evidence' : 'simulated';
        t.steps[idx].reproReason = cc.reproReason
          || (isFakeEv
            ? 'POC 存在硬编码证据串（假回显命令），证据不作数'
            : '靶场为语义仿真/自建等价实现，按 2026-11-30 全局约束「仿真端点不算真实环境」，不构成真实复现');
        t.steps[idx].reproReasonRaw = cc.reproReasonRaw || '';
        t.steps[idx].reproNote = isFakeEv
          ? '假回显（禁止）：证据串写死在输出里，不是目标真实回显'
          : '语义仿真（非真实复现）：自建等价靶场，证据链为程序自身输出';
        const skipKeys = new Set(['dpi_rulegen', 'dpi_rulecreate', 'dpi_ruleverify']);
        let skipped = 0;
        const laneWhy = isFakeEv ? '假回显命令（证据造假）' : '语义仿真（非真实环境）';
        for (const x of (t.steps || [])) {
          if (!skipKeys.has(x.key)) continue;
          if (['done', 'failed'].includes(x.status)) continue;
          x.status = 'done'; x.skipped = true;
          x.skipReason = `复现为${laneWhy} → DPI 泳道跳过（仿真/造假流量不能造规则）`;
          x.note = `已跳过：上游复现是${laneWhy}，pcap 不含真实产品特征，本步不产出规则/不做 DSM 验证`;
          skipped++;
        }
        // scan 泳道同样受影响：全局约束 2026-11-30「扫描可增补必须以真实环境部署为前提」
        const scanSkipKeys = new Set(['scan_build', 'scan_deploy', 'scan_envverify']);
        for (const x of (t.steps || [])) {
          if (!scanSkipKeys.has(x.key)) continue;
          if (['done', 'failed'].includes(x.status)) continue;
          x.status = 'done'; x.skipped = true;
          x.skipReason = `复现为${laneWhy} → 扫描验证前提不成立`;
          x.note = '已跳过：扫描可增补必须以真实环境部署为前提，仿真端点/假回显不算';
          skipped++;
        }
        t.__reproWarns = [...new Set([...(t.__reproWarns || []), `${t.steps[idx].name}：${laneWhy}`])];
        if (skipped > 0) {
          const cve = (String(t.title || '').match(/CVE-\d{4}-\d{4,}/i) || [String(t.title || '')])[0];
          t.ruleGap = {
            at: new Date().toISOString(),
            cve,
            severity: 'high',
            reason: `复现为${laneWhy} → DPI+扫描泳道跳过`,
            detail: isFakeEv
              ? 'POC 把证据串硬编码在输出里（假回显），不是目标真实回显。必须真打目标取真实响应后重跑复现步骤。'
              : '靶场为自建语义等价实现，不是真实产品部署；仿真 pcap 与「硬证据」均为程序自身输出。需真实环境部署后重跑复现步骤。',
            skippedCount: skipped,
            step: idx + 1,
          };
        }
        emit(t.id, { type: isFakeEv ? 'repro-fake-evidence' : 'repro-simulated', step: idx + 1, skipped, severity: 'high' });
        log && log({ type: isFakeEv ? 'repro-fake-evidence' : 'repro-simulated', step: idx + 1, skipped, severity: 'high' });
      } else if (cc.repro === 'not-reproduced' && t.steps[idx].key === 'dpi_deploy') {
        // 2026-12-03 用户定：文件齐但复现没达成（出现「未达成/无版本差性/无法实例化」）→ 标「环境就绪（未复现）」，
        // 并且**跳过下游 DPI 泳道**：不含漏洞特征的 pcap 不能拿去造规则（必然误报）。
        t.steps[idx].reproState = 'env-ready';
        // 2026-12-08 用户定：未复现必须讲清「为什么不可复现」，主句说人话，原文另存留痕
        t.steps[idx].reproReason = cc.reproReason
          || '复现只到「环境与入口可达」，没拿到漏洞生效的实测证据，拿这种流量造规则必然误报';
        t.steps[idx].reproReasonRaw = cc.reproReasonRaw || '';
        t.steps[idx].reproNote = '复现未达成：文档/结论里出现「未达成 / 无版本差性 / 无法实例化」，只有环境与入口可达';
        const skipKeys = new Set(['dpi_rulegen', 'dpi_rulecreate', 'dpi_ruleverify']);
        let skipped = 0;
        for (const x of (t.steps || [])) {
          if (!skipKeys.has(x.key)) continue;
          if (['done', 'failed'].includes(x.status)) continue;
          x.status = 'done'; x.skipped = true;
          x.skipReason = '复现未达成 → DPI 泳道跳过（无可用判据）';
          x.note = '已跳过：上游复现未达成，本步不产出规则/不做 DSM 验证';
          skipped++;
        }
        t.__reproWarns = [...new Set([...(t.__reproWarns || []), `${t.steps[idx].name}：复现未达成（env-ready）`])];
        // 2026-12-04 用户定：DPI 泳道被跳过时，任务上显式记「规则缺口」，避免漏掉"这条漏洞没规则"
        if (skipped > 0) {
          const cve = (String(t.title || '').match(/CVE-\d{4}-\d{4,}/i) || [String(t.title || '')])[0];
          t.ruleGap = {
            at: new Date().toISOString(),
            cve,
            reason: '复现未达成（env-ready）→ DPI 泳道跳过，本漏洞未生成虚拟补丁规则',
            detail: '复现文档只到「环境与入口可达」，没拿到漏洞特征的实测 pcap；拿这种流量造规则必然误报。补齐差性/回显后重跑复现步骤即可解除。',
            skippedSteps: ['dpi_rulegen', 'dpi_rulecreate', 'dpi_ruleverify'],
            skippedCount: skipped,
            step: idx + 1,
          };
        }
        emit(t.id, { type: 'repro-not-achieved', step: idx + 1, skipped });
        log && log({ type: 'repro-not-achieved', step: idx + 1, skippedDpiSteps: skipped });
      } else if (cc.repro === 'achieved' && t.steps[idx].key === 'dpi_deploy') {
        if (t.steps[idx].reproState !== 'achieved') {
          t.steps[idx].reproState = 'achieved';
          // 复现达成 → 清掉旧的规则缺口标记（重跑成功后不能再挂"无规则"）
          if (t.ruleGap) { t.ruleGapResolvedAt = new Date().toISOString(); delete t.ruleGap; }
        }
      }
    } catch (e) { /* 校验自身失败不阻塞 */ }
    tidyArtifacts(t, idx);
    dedupeCrossStepDocs(t);
    t.__auditWarns = auditArtifacts(t);
    if (t.__auditWarns.length) emit(taskId, { type: 'artifact-warn', step: idx + 1, count: t.__auditWarns.length, sample: t.__auditWarns.slice(0, 3) });
    writeArtifactsIndex(t);

    // ===== P0_AUTO_DECIDE：研判结果 P0 → 全程免人工审核（用户定 2026-11-26）=====
    try {
      if (t.module === 'emergency' && String(s.key) === 'judge' && !t.autoDecide) {
        // 2026-12-16 修（CVE-2026-123903 复盘）：只信结构化 priority 字段。
        // 原实现把整个 result.json 序列化串做 /P0/ 子串匹配 + note/summary 同样 /P0/，
        // 研判报告里「基础分 81.8 本为 P0 … 终判 P3」这类对比句会被误判成 P0：
        // 误置 autoDecide → route 自动选 DPI → 靶场无 vCenter 环境失败（paused）。
        // 改为：verdict.json 的 priority 字段优先；无 verdict 再看 result.json 的结构化 priority；
        // 最后才用结论性措辞兜底（「终判 P0 / 判定 P0」，不做全文子串）。
        let priority = '';
        try {
          const arts = upstreamArtifacts(t, idx + 1);
          for (const a of arts) {
            if (!a || !a.path || !/verdict\.json$/i.test(a.path)) continue;
            const v = JSON.parse(fs.readFileSync(a.path, 'utf8').replace(/^\uFEFF/, ''));
            const vv = (v.verdict && typeof v.verdict === 'object') ? v.verdict : v;
            const p = String((vv && vv.priority) || '').toUpperCase();
            if (/^P[0-4]$/.test(p)) { priority = p; break; }
          }
        } catch {}
        if (!priority) {
          try {
            const rp = path.join(jobDir, 'steps', `${idx + 1}.result.json`);
            if (fs.existsSync(rp)) {
              const r = JSON.parse(fs.readFileSync(rp, 'utf8'));
              const p = String(r.priority || (r.verdict && r.verdict.priority) || '').toUpperCase();
              if (/^P[0-4]$/.test(p)) priority = p;
            }
          } catch {}
        }
        if (!priority) {
          try {
            const ip = path.join(jobDir, 'artifacts', `${String(idx + 1).padStart(2, '0')}-judge`, 'intel.json');
            if (fs.existsSync(ip)) {
              const it = JSON.parse(fs.readFileSync(ip, 'utf8'));
              const p = String(it.priority || it.level || it.judge?.priority || '').toUpperCase();
              if (/^P[0-4]$/.test(p)) priority = p;
            }
          } catch {}
        }
        if (!priority) {
          const ntxt = String(s.note || '') + ' ' + String(s.summary || '');
          if (/(?:终判|判定|结论|优先级|定级)[：:\s]*P0\b/.test(ntxt)) priority = 'P0';
        }
        const isP0 = priority === 'P0';
        if (isP0) {
          t.autoDecide = true;
          t.autoDecideReason = '研判结论 P0，免人工审核自动执行';
          writeTask(t);
          emit(taskId, { type: 'auto-decide', reason: t.autoDecideReason });
          console.log('[auto-decide]', taskId, 'P0 → 免人工');
        }
      }
    } catch (e) { console.log('[auto-decide] 失败:', e.message); }

    // ===== ARTIFACT_TYPE_FIX：本地文件路径不该是 link =====
    try {
      const norm = (arr) => (arr || []).map(a => {
        if (a && typeof a === 'object' && a.type === 'link') {
          const p2 = String(a.path || a.url || '');
          if (p2 && !/^https?:\/\//i.test(p2)) return { ...a, type: 'file' };
        }
        return a;
      });
      if (Array.isArray(t.steps[idx].artifacts)) t.steps[idx].artifacts = norm(t.steps[idx].artifacts);
    } catch {}

    // approval 步（AI 完成 + 写前审批）：不推进下一步，停在 pending-approval 等人工放行
    if (stepKind(s) === 'approval' && !isBypassed() && !t.autoDecide) {
      s.status = 'pending-approval';
      // 2026-12-07：记录闸门等待起点，人工放行时累加 waitMs，
      // 让「响应时效」能区分「机器执行」和「等人签字」。
      s.waitStartedAt = new Date().toISOString();
      t.status = 'waiting';
      writeTask(t);
      clearDispatch(jobDir, idx);
      emit(taskId, { type: 'pending-approval', step: idx + 1, name: s.name, source, artifacts: kept.length });
      return { ok: true, pendingApproval: true };
    }

    t.currentStep = idx + 1;
    // 2026-12-02：只有所有步骤都终态（done/skipped/failed）才允许判 done，否则可能漏跑（129514 曾 done 但 scan_* 仍 todo）
    const settled = (t.steps || []).every(x => ['done', 'skipped', 'failed'].includes(x.status));
    if (idx + 1 >= t.steps.length && settled) { t.status = 'done'; t.finishedAt = new Date().toISOString(); }
    else if ((t.steps || []).some(x => x.status === 'todo')) t.status = 'running';
    else t.status = 'running';
    writeTask(t);
    clearDispatch(jobDir, idx);
    emit(taskId, { type: 'step-done', step: idx + 1, name: s.name, source, artifacts: kept.length, dropped });
    if (t.status === 'done') { emit(taskId, { type: 'task-done' }); maybeDistill(t); }
    return { ok: true };
  }

  // ---- 派发：bridge 优先（dsh 接单，高质量），local 兜底（内置 worker）----
  // 2026-12-04：派单即上报 skill 调用（供 Skill 页统计「累计调用」）
  const SKILL_CALL_FILE = path.join(root, 'state', 'skill-calls.jsonl');

  function recordSkillCall(task, idx, step, mode) {
    if (!step || !step.skill) return;
    const rec = {
      ts: new Date().toISOString(),
      job: task.id,
      jobTitle: String(task.title || '').slice(0, 80),
      step: idx + 1,
      stepKey: step.key || '',
      stepName: step.name || '',
      skill: String(step.skill),
      mode,
    };
    try {
      fs.mkdirSync(path.dirname(SKILL_CALL_FILE), { recursive: true });
      try {
        if (fs.existsSync(SKILL_CALL_FILE) && fs.statSync(SKILL_CALL_FILE).size > 1024 * 1024) {
          fs.renameSync(SKILL_CALL_FILE, SKILL_CALL_FILE.replace(/\.jsonl$/, '.1.jsonl'));
        }
      } catch {}
      fs.appendFileSync(SKILL_CALL_FILE, JSON.stringify(rec) + '\n', 'utf8');
    } catch {}
  }

  function dispatch(task, idx) {
    const cfg = bridgeConfig(root);
    const jobDir = path.join(jobsDir, task.id);
    let step = task.steps[idx];
    const flightKey = task.id + '#' + idx;   // 并行泳道：inflight 以「任务#步序」为键，允许同任务多步并发

    // 2026-12-04 安全审计：ready 队列在多个 await 之间收集，期间 HTTP 的 stop/pause 可能已改盘。
    // 不复核就派单会把已停止的任务写回 running 并真的执行（bridge 路径尤其没有任何闸门）。
    {
      const live = readTask(task.id);
      if (!live) return;
      if (!['running', 'waiting'].includes(live.status)) {
        emit(task.id, { type: 'dispatch-skip', step: idx + 1, reason: '任务状态 ' + live.status });
        return;
      }
      const ls = (live.steps || [])[idx];
      if (!ls || ['done', 'skipped', 'failed', 'disabled'].includes(ls.status)) {
        emit(task.id, { type: 'dispatch-skip', step: idx + 1, reason: '步骤状态 ' + (ls && ls.status) });
        return;
      }
      Object.assign(task, live);   // 用锁外最新盘面继续，避免后续 writeTask 覆盖
      step = (task.steps || [])[idx] || step;   // 复核后重新取，防止盘面已替换对象
    }

    if (cfg.enabled && !step.forceLocal) {
      try {
        recordSkillCall(task, idx, step, 'bridge');
        writeDispatch({ ...task, jobsDir, upstreamArtifacts: upstreamArtifacts(task, idx) }, idx, (ev) => emit(task.id, ev));
        const cur = readTask(task.id);
        if (!cur) return;
        cur.steps[idx].status = 'dispatched';
        cur.steps[idx].dispatchedAt = new Date().toISOString();
        cur.status = 'running';
        cur.currentStep = idx;   // 2026-12-01：bridge 派单也写当前步
        writeTask(cur);
        emit(task.id, { type: 'bridge-request', step: idx + 1, name: step.name, skill: step.skill || null });
        return;
      } catch (e) {
        emit(task.id, { type: 'bridge-error', step: idx + 1, text: String(e.message || e) });
        // 落到 local
      }
    }

    // local：内置 worker（防重入：同任务已有 worker 在跑时静默跳过，不刷事件——每 3s tick 会命中一次）
    if (inflight.has(flightKey)) {
      // 状态自愈：worker 在跑但 status.json 因 retry/tick 竞态被写回 todo/failed 时，重新置 running
      if (step.status !== 'running') {
        try {
          const curR = readTask(task.id);
          if (curR && curR.steps[idx] && curR.steps[idx].status !== 'running') {
            curR.steps[idx].status = 'running';
            curR.status = 'running';
            writeTask(curR);
          }
        } catch {}
      }
      return;
    }
    inflight.add(flightKey);
    // 2026-12-08（最后一道闸）：派单前确认该步没有活着的 worker 子进程。
    // pickStepIdx 的 liveSet 基于 status.json 快照，与 HTTP/tick 之间有竞态；
    // 这里以 pid 为权威再挡一次 —— 同一任务跑出多个 worker 会互相覆盖产物，必须杜绝。
    {
      const _existing = readProc(jobDir, idx);
      if (_existing && pidAlive(_existing.pid)) {
        emit(task.id, { type: 'dispatch-skip-live', step: idx + 1, pid: _existing.pid });
        inflight.delete(flightKey);
        return;
      }
    }
    recordSkillCall(task, idx, step, 'local');
    emit(task.id, { type: 'dispatch', step: idx + 1, name: step.name, skill: step.skill });
    (async () => {
      try {
        const cur0 = readTask(task.id);
        if (!cur0) return;
        cur0.steps[idx].status = 'running';
        // 2026-12-07：local 派单此前不记开始时间 → 步骤耗时只能靠 completedAt 相减。
        // 注意每次派单都要重写（重试/续跑时不能沿用上一次的 startedAt，否则耗时虚高）。
        cur0.steps[idx].startedAt = new Date().toISOString();
        // 2026-12-08 程序性记忆：同类历史任务的经验（产品/CWE 匹配），注入提示词用。
        // 失败一律静默 —— 记忆是增益，不能因为它让任务派不出去。
        try {
          const cve = (String(cur0.title || '').match(/CVE-\d{4}-\d{3,}/i) || [''])[0].toUpperCase();
          let product = '', vendor = '', cwe = '';
          try {
            const artRoot = path.join(jobDir, 'artifacts');
            for (const ad of fs.readdirSync(artRoot, { withFileTypes: true })) {
              if (!ad.isDirectory() || !/judge/i.test(ad.name)) continue;
              const vp = path.join(artRoot, ad.name, 'verdict.json');
              if (!fs.existsSync(vp)) continue;
              const v = JSON.parse(fs.readFileSync(vp, 'utf8').replace(/^\uFEFF/, ''));
              const vv = v.verdict || v;
              product = String(vv.vendor_product || vv.product || '');
              vendor = String(vv.vendor || '');
              cwe = String(vv.cwe || (Array.isArray(vv.cwes) ? vv.cwes.join(',') : '') || '');
              break;
            }
          } catch {}
          if (product || vendor || cwe) {
            const { findPlaybooks, formatHint } = await import('./playbook.mjs');
            const hint = formatHint(findPlaybooks({ cve, product, vendor, cwe, limit: 2 }));
            if (hint && hint.length < 4000) cur0.steps[idx].playbookHint = hint;
          }
        } catch {}
        cur0.status = 'running';
        cur0.currentStep = idx;   // 2026-12-01：派单即写当前步，看板能显示「正在跑第几步」
        writeTask(cur0);

        const full = {
          ...cur0,
          jobsDir,
          jobDir,
          stepIndex: idx,
          statusPath: path.join(jobDir, 'status.json'),
          upstreamArtifacts: upstreamArtifacts(cur0, idx),
        };
        // 2026-12-08：worker 不再内联执行，改为 detached 子进程（engine/wproc.mjs）。
        // 父进程重启（改代码/崩溃/watchdog 拉起）不会中断在跑的步骤：
        //   · 子进程自己跑完并写 steps/<i>.result.json
        //   · 父进程只负责 tail events 转发 SSE + 退出后 merge
        //   · 父进程重启后 start() 会 reattach 还活着的子进程
        //
        // 无进展看门狗：子进程 pid 还活着但 events 超过 STALL_MS 没增长 → 判卡死。
        const STALL_MS = 15 * 60 * 1000;
        const traceFile = path.join(jobDir, 'steps', `${idx}.trace.jsonl`);
        const evFile = path.join(jobDir, 'steps', `${idx}.events.jsonl`);
        let stalled = false;
        let lastGrowth = Date.now();

        const { pid: workerPid, done: workerDone } = spawnWorker({
          jobDir, idx, taskId: task.id, log: (ev) => emit(task.id, ev), jobsDir, launcherRoot: root,
        });

        // tail 子进程事件 → SSE（1.5s 一轮，够看板实时）
        let evOffset = 0;
        const tailTimer = setInterval(() => {
          try {
            const r = readEventsFrom(jobDir, idx, evOffset);
            if (r.offset !== evOffset) lastGrowth = Date.now();
            evOffset = r.offset;
            for (const line of String(r.text || '').split('\n')) {
              if (!line.trim()) continue;
              try { emit(task.id, JSON.parse(line)); } catch {}
            }
          } catch {}
        }, 1500);

        const watchdog = setInterval(() => {
          try {
            const probe = [traceFile, evFile].filter((f) => fs.existsSync(f));
            const mt = probe.length ? Math.max(...probe.map((f) => fs.statSync(f).mtimeMs)) : lastGrowth;
            if (Date.now() - mt > STALL_MS && pidAlive(workerPid)) {
              stalled = true;
              emit(task.id, { type: 'worker-stall', step: idx + 1, text: `worker 已 ${Math.round((Date.now() - mt) / 60000)} 分钟无进展，判定卡死` });
            }
          } catch {}
        }, 60_000);

        let result = { finalText: '' };
        let stallTimer = null;
        try {
          const raced = await Promise.race([
            workerDone,
            new Promise((_, rej) => {
              stallTimer = setInterval(() => { if (stalled) { rej(new Error('worker 无进展超时（>15 分钟无轨迹写入），疑似 LLM 调用挂起')); } }, 5_000);
            }),
          ]);
          // 子进程退出后给 result.json 一点落盘时间（正常是同进程内先写 result 再 exit）
          for (let w = 0; w < 20; w++) {
            if (fs.existsSync(path.join(jobDir, 'steps', `${idx}.result.json`))) break;
            await new Promise((r2) => setTimeout(r2, 250));
          }
          const ex = (raced && raced.exitInfo) || readExit(jobDir, idx) || {};
          result = { finalText: String(ex.finalText || ''), llmCalls: ex.llmCalls, totalMs: ex.totalMs };
        } finally {
          clearInterval(tailTimer);
          clearInterval(watchdog);
          if (stallTimer) clearInterval(stallTimer);
        }

        const after = readTask(task.id);
        if (!after) return;
        if (after.status === 'stopped' || after.status === 'paused') {
          emit(task.id, { type: 'worker-stopped', step: idx + 1, text: '任务已停止/暂停，worker 结果不再写回' });
          return;
        }
        const merged = mergeResult(task.id, idx, 'worker');
        if (!merged.ok) {
          // worker 没写 result.json：把它自己说的结果当失败原因记账
          const cur = readTask(task.id);
          if (cur && cur.steps[idx] && cur.steps[idx].status !== 'done' && cur.steps[idx].status !== 'failed') {
            cur.steps[idx].status = 'failed';
            cur.steps[idx].note = '执行结束但未写 result.json，无法确认产物：' + String(result.finalText || '').slice(0, 100);
            cur.status = 'failed';
            writeTask(cur);
            emit(task.id, { type: 'step-failed-no-result', step: idx + 1 });
          }
        }
      } catch (e) {
        emit(task.id, { type: 'worker-error', step: idx + 1, text: String(e.message || e) });
        try {
          const cur = readTask(task.id);
          if (cur && cur.steps[idx]) {
            cur.steps[idx].status = 'failed';
            cur.steps[idx].note = String(e.message || e).slice(0, 160);
            cur.status = 'failed';
            writeTask(cur);
          }
        } catch {}
      } finally {
        inflight.delete(flightKey);
      }
    })();
  }

  // 泳道选步（2026-11-25）：同任务内 lane（dpi/scan）各自串行、彼此并行；
  // 无 lane 的主链在首个 lane 步之前正常推进，在所有 lane 完成后继续。
  function pickStepIdx(task, timeoutMs = 5000) {
    const steps = (task && task.steps) || [];
    // 2026-12-04 安全审计：open() 必须排除 'skipped' —— 三处终态判定（settled/allSettled/allTerminal）
    // 都把 skipped 当完成，这里再把它当"待办"就会把已跳过的步骤重新派单复活（跳过语义被撤销）。
    const TERMINAL_ST = new Set(['done', 'skipped', 'failed', 'disabled']);
    // 2026-12-08：**有活子进程的步骤绝不能重派**。
    // worker 现在跑在 detached 子进程里，父进程重启后步骤仍是 running，但 inflight 是空的 ——
    // 如果只靠 inflight 判断，就会被重复 spawn（实测同一任务跑出 4 个进程互相覆盖产物）。
    // 这里以 pid 存活为权威依据：子进程还活着 = 该步正在执行 = 不参与选步。
    const _jdPick = path.join(jobsDir, task.id);
    const liveSet = new Set();
    for (let i = 0; i < steps.length; i++) {
      if (steps[i].status !== 'running') continue;
      const pr = readProc(_jdPick, i);
      if (pr && pidAlive(pr.pid)) {
        liveSet.add(i);
        // 注意：这里**不能** inflight.add —— 那会让 adopt 段误判「本进程已在 tail」而跳过，
        // 子进程跑完后就没人 merge result。只补 dispatchedAt 即可（防 orphan 清理误重置）。
        if (!steps[i].dispatchedAt) steps[i].dispatchedAt = new Date().toISOString();
      }
    }
    const open = (s, i) => s && !TERMINAL_ST.has(s.status) && !liveSet.has(i);
    // 2026-12-08（关键修复）：主链是**串行**的 —— 第一个未终态步骤如果正在子进程里跑，
    // 本轮必须「等」，绝不能跳过它去派后面的步骤。
    // 之前只把 liveSet 从候选里剔除，结果 findIndex 自然跳到下一步，
    // 导致 dpi_deploy/rulegen/rulecreate/ruleverify 四步同时各起一个 worker（实测 3 秒一个）。
    {
      const firstPending = steps.findIndex((s) => !TERMINAL_ST.has(s.status));
      if (firstPending >= 0 && liveSet.has(firstPending)) return -1;
    }
    // 0) 任一泳道里「已派单且结果已就绪」的步骤优先合并（否则会被别的泳道饿死）
    const hasResult = i => { try { return fs.existsSync(resultPath(path.join(jobsDir, task.id), i)); } catch { return false; } };
    const readyIdx = steps.findIndex((s, i) => s.status === 'dispatched' && hasResult(i));
    if (readyIdx >= 0) return readyIdx;
    // 1) 任一泳道里「派单超时」的步骤优先回收（转 local），避免 cross-lane 饿死
    const staleIdx = steps.findIndex(s => s.status === 'dispatched' && (Date.now() - new Date(s.dispatchedAt || 0).getTime() > timeoutMs) && !liveSet.has(steps.indexOf(s)));
    if (staleIdx >= 0) return staleIdx;
    const laneItems = steps.map((s, i) => ({ s, i })).filter(x => x.s.lane);
    if (!laneItems.length) return steps.findIndex((s, i) => open(s, i));

    const blockStart = Math.min(...laneItems.map(x => x.i));
    const lanes = [...new Set(laneItems.map(x => x.s.lane))];
    const laneBusy = ln => laneItems.some(x => x.s.lane === ln && (x.s.status === 'running' || x.s.status === 'dispatched' || x.s.status === 'waiting' || x.s.status === 'pending-approval'));
    const laneDone = ln => !laneItems.some(x => x.s.lane === ln && open(x.s, x.i));
    const mainFirst = steps.findIndex((s, i) => !s.lane && open(s, i));

    // 1) 主链在 lane 块之前 → 先跑
    if (mainFirst >= 0 && mainFirst < blockStart) return mainFirst;

    // 2) 找一个可动且不忙的 lane 头（todo 优先）
    for (const ln of lanes) {
      const head = laneItems.find(x => x.s.lane === ln && open(x.s, x.i));
      if (!head) continue;
      if (!laneBusy(ln) && head.s.status === 'todo') return head.i;
    }
    // 3) lane 里有 running/dispatched/waiting 的步：交给 tick 处理（bridge 回收、闸门等）
    for (const ln of lanes) {
      const head = laneItems.find(x => x.s.lane === ln && open(x.s, x.i));
      if (head && (head.s.status === 'running' || head.s.status === 'dispatched' || head.s.status === 'waiting' || head.s.status === 'pending-approval')) return head.i;
    }
    // 4) 所有 lane 完成 → 主链继续
    if (lanes.every(laneDone) && mainFirst >= 0) return mainFirst;

    return steps.findIndex((s, i) => open(s, i));
  }

  async function tick() {
    const tasks = listActive();
    const ready = [];

    for (let task of tasks) {
      await withTaskLock(task.id, async () => {
      // 2026-12-04 安全审计：listActive 的快照取于拿锁之前，等锁期间 HTTP 侧（confirm/pause/编辑）
      // 可能已改写 status.json；本函数多个分支直接 writeTask(task)，会把那些改动整体覆盖回去。
      // 进锁第一件事重读，拿不到就跳过本轮。
      const fresh = readTask(task.id);
      if (!fresh) return;
      task = fresh;
      // 先应用自检触发的待插入步（按 key 定位，避免影响正在执行的索引）
      task = applyPendingInserts(task);
      // ===== 2026-12-08：子进程 worker 的收割与接续 =====
      // worker 现在跑在 detached 子进程里，父进程重启不会中断它。所以：
      //   ① 子进程已退出且写了 result.json → 这里直接 merge（父进程重启后靠它收尾）
      //   ② 子进程已退出但没写 result.json → 判失败（异常退出，别无限等）
      //   ③ 子进程还活着 → 保持 running，且**不能**被下面的孤儿清理重置成 todo
      const _jobDir = path.join(jobsDir, task.id);
      for (let i = 0; i < (task.steps || []).length; i++) {
        const st = task.steps[i];
        // 2026-12-08：不能只认 running。父进程重启后，步骤可能被 orphan 清理误重置成
        // todo（dispatchedAt 丢失），而子进程其实还活着 —— 那种情况必须自愈成 running 并接管，
        // 否则会僵在「todo + 活进程」：派单被 dispatch-skip-live 拦住，adopt 又跳过，永远无人收尾。
        const _pr0 = readProc(_jobDir, i);
        if (!_pr0) {
          if (st.status !== 'running') continue;
          continue;
        }
        // 2026-12-15（86793 实测）：终态步骤绝不复活——旧 proc.json 的 PID 被 Windows
        // 复用后 pidAlive=true，没有这道闸就会把 done 步骤拉回 running 触发二次合并。
        if (['done', 'skipped', 'failed', 'disabled'].includes(st.status)) continue;
        if (pidAlive(_pr0.pid) && st.status !== 'running') {
          st.status = 'running';
          st.dispatchedAt = st.dispatchedAt || new Date().toISOString();
          writeTask(task);
          emit(task.id, { type: 'step-selfheal', step: i + 1, pid: _pr0.pid, text: '子进程仍在跑，步骤状态自愈为 running' });
        }
        if (st.status !== 'running') continue;
        if (inflight.has(task.id + '#' + i)) continue;      // 本进程正在 tail，交给下面的等待逻辑
        const proc = readProc(_jobDir, i);
        if (!proc) continue;                                 // 非子进程派单（旧数据/bridge），走原有逻辑
        if (pidAlive(proc.pid)) {
          // 子进程还在跑：接管监听（重启恢复的核心），不重置
          if (!inflight.has(task.id + '#' + i)) {
            inflight.add(task.id + '#' + i);
            emit(task.id, { type: 'worker-adopted', step: i + 1, pid: proc.pid, text: '重启后接管在跑的子进程' });
            (async () => {
              try {
                const r = reattach({ jobDir: _jobDir, idx: i, log: (ev) => emit(task.id, ev) });
                if (!r) return;
                // tail 事件续播
                let off = 0;
                const tm = setInterval(() => {
                  const rr = readEventsFrom(_jobDir, i, off);
                  off = rr.offset;
                  for (const line of String(rr.text || '').split('\n')) {
                    if (!line.trim()) continue;
                    try { emit(task.id, JSON.parse(line)); } catch {}
                  }
                }, 2000);
                await r.done;
                clearInterval(tm);
                const cur = readTask(task.id);
                if (cur && (cur.status === 'paused' || cur.status === 'stopped')) return;
                if (fs.existsSync(resultPath(_jobDir, i))) mergeResult(task.id, i, 'worker-child');
              } catch (e) {
                emit(task.id, { type: 'adopt-error', step: i + 1, text: String(e.message || e) });
              } finally {
                inflight.delete(task.id + '#' + i);
              }
            })();
          }
          continue;
        }
        // 子进程已退出：有 result 就 merge，没有就判失败
        if (fs.existsSync(resultPath(_jobDir, i))) {
          emit(task.id, { type: 'worker-reaped', step: i + 1, text: '子进程已退出，收割结果' });
          mergeResult(task.id, i, 'worker-child');
          return;
        }
        const _ex = readExit(_jobDir, i);
        st.status = 'failed';
        st.note = '子进程异常退出且未写 result.json：' + String((_ex && _ex.error) || '未知原因');
        task.status = 'failed';
        writeTask(task);
        emit(task.id, { type: 'worker-lost', step: i + 1, text: st.note });
        return;
      }

      // 2026-12-02：先清理无 inflight 的 running 孤儿（含 dispatchedAt 丢失的情况），否则会永远卡住
      let needsRecheck = false;
      for (let i = 0; i < (task.steps || []).length; i++) {
        const st = task.steps[i];
        if (st.status === 'running' && !inflight.has(task.id + '#' + i)) {
          const dAt = Date.parse(st.dispatchedAt || '') || 0;
          // 2026-12-08：先看子进程 pid —— 还活着说明是「重启后尚未接管」的合法在跑步骤，绝不能重置
          const _p = readProc(path.join(jobsDir, task.id), i);
          if (_p && pidAlive(_p.pid)) continue;
          // 2026-12-07：宽限从 30 分钟收到 3 分钟 —— inflight 空说明本进程没有 worker 在跑，
          // 30 分钟纯粹是白等（CVE-2026-145672 因此空转 94 分钟）。3 分钟只用来兜住「刚起 worker 还没登记」的窗口。
          if (!dAt || Date.now() - dAt > 3 * 60 * 1000) {
            st.status = 'todo';
            delete st.dispatchedAt;
            // 2026-12-04 安全审计：与单步 orphan-reset 对齐，必须删掉遗留 result.json，
            // 否则重派后 stale 闸门会把旧结果判成"过期"并连带把整个任务打死。
            try { fs.rmSync(resultPath(path.join(jobsDir, task.id), i), { force: true }); } catch {}
            clearDispatch(path.join(jobsDir, task.id), i);
            needsRecheck = true;
            emit(task.id, { type: 'orphan-reset', step: i + 1, name: st.name });
          }
        }
      }
      if (needsRecheck) {
        // 任务被误标 done 但还有 todo 步 → 拉回 running
        if ((task.steps || []).some(s => s.status === 'todo')) { task.status = 'running'; delete task.finishedAt; }
        writeTask(task);
        return;
      }
      const idx = pickStepIdx(task, bridgeConfig(root).timeoutMs || 5000);
      if (idx < 0) {
        // 2026-12-04 自愈：所有步骤已终态（done/skipped/disabled）但任务状态没归位
        //（手动「结束」时步骤恰好跑完、或异常退出），纠正为 done，别让任务永远挂 stopped
        const allSettled = (task.steps || []).length > 0
          && (task.steps || []).every(s => ['done', 'skipped', 'disabled'].includes(s.status));
        if (allSettled && task.status !== 'done') {
          const cur0 = readTask(task.id);
          if (cur0 && cur0.status !== 'done') {
            cur0.status = 'done';
            cur0.finishedAt = new Date().toISOString();
            cur0.statusFixNote = '步骤全部终态 → 自动归位 done（原状态 ' + (task.status || '?') + '）';
            writeTask(cur0);
            emit(task.id, { type: 'task-done' });
            log && log({ type: 'status-fix', task: task.id, from: task.status });
          }
          return;
        }
        // 2026-11-30：有 running/waiting/pending-approval 步骤时不得把任务判 done（133469 曾 task=done 但 scan_envverify=running）
        const activeStep = (task.steps || []).some(s => ['running', 'dispatched', 'waiting', 'pending-approval'].includes(s.status));
        if (activeStep) return;
        if ((task.steps || []).some(s => s.status === 'todo')) { task.status = 'running'; writeTask(task); return; }
        // 2026-12-02 修：只有「全部步骤终态」才允许把任务判 done。
        // 之前只查 activeStep（running/dispatched/waiting），当某次 tick 恰好看到 todo→running
        // 的中间态（worker 尚未把 status 写回、或 inflight 自愈未落地）时会把任务误标 done，
        // 表现为 CVE-2026-44182：step1=judge 正在跑（trace 已 80 条）但 task.status=done。
        // 2026-12-04 安全审计：disabled 也要算终态 —— 否则「其余步全 done + 剩一个 disabled」
        // 的任务永远到不了 done，每 3 秒空转一次全量扫描。
        const allTerminal = (task.steps || []).every(x => ['done', 'skipped', 'failed', 'disabled'].includes(x.status));
        if (!allTerminal) {
          if (task.status !== 'running') { task.status = 'running'; delete task.finishedAt; writeTask(task); }
          return;
        }
        if (task.status !== 'done') {
          task.status = 'done';
          task.finishedAt = new Date().toISOString();
          writeTask(task);
          emit(task.id, { type: 'task-done' });
        }
        return;
      }
      const step = task.steps[idx];

      // 孤儿 running：进程重启过 / worker 已死但步骤还挂在 running → 重置重派，避免永远卡住
      if (step.status === 'running' && !inflight.has(task.id + '#' + idx)) {
        emit(task.id, { type: 'orphan-reset', step: idx + 1, name: step.name });
        const cur = readTask(task.id);
        if (cur && cur.steps[idx]) {
          cur.steps[idx].status = 'todo';
          writeTask(cur);
          const jobDir = path.join(jobsDir, task.id);
          clearDispatch(jobDir, idx);
          try { fs.unlinkSync(resultPath(jobDir, idx)); } catch {}
        }
        return;
      }

      // 已外包：等 dsh 侧结果，超时回落
      if (step.status === 'dispatched') {
        const r = readResult(path.join(jobsDir, task.id), idx);
        if (r) {
          mergeResult(task.id, idx, 'dsh');
          maybeAddAnalysisSteps(task.id, idx);
          // 链式推进零延迟：合并完立刻把下一个可执行步骤放进本轮派发队列
          const fresh = readTask(task.id);
          if (fresh && fresh.status === 'running') {
            const ni = fresh.steps.findIndex(s => s.status !== 'done' && s.status !== 'failed');
            if (ni >= 0) {
              const ns = fresh.steps[ni];
              // decision 步不在链式推进里派单——交给下一轮 tick 的 decision 分支（免人工自动决策 / 人工闸门）
              if (ns.status === 'todo' && stepKind(ns) !== 'decision' && (!ns.gate || isBypassed() || fresh.autoDecide)) ready.push({ task: fresh, idx: ni });
            }
          }
          return;
        }
        const cfg = bridgeConfig(root);
        const at = new Date(step.dispatchedAt || 0).getTime();
        // 超时回落：无论 bridge 开关，dispatched 超过时限都回收转 todo 走 local（防止 bridge 关闭后残留 dispatched 卡死）
        if (Date.now() - at > cfg.timeoutMs) {
          emit(task.id, { type: 'bridge-timeout', step: idx + 1, waitMs: cfg.timeoutMs });
          const cur = readTask(task.id);
          if (cur) {
            cur.steps[idx].status = 'todo';
            cur.steps[idx].forceLocal = true;   // 超时未接单 → 强制本地 worker，不再走 bridge 循环
            delete cur.steps[idx].dispatchedAt;
            writeTask(cur);
            clearDispatch(path.join(jobsDir, task.id), idx);
          }
        }
        return;
      }

      if (step.status === 'waiting' || step.status === 'pending-approval') return;   // 等人工放行

      // 2026-12-02 preGate：执行前闸门——未放行先置 waiting，放行后才派单（文章/订阅号）
      if (stepKind(step) === 'preapproval' && !isBypassed() && !task.autoDecide) {
        const curW = readTask(task.id);
        if (curW) {
          curW.status = 'waiting';
          curW.steps[idx].status = 'waiting';
          curW.steps[idx].waitStartedAt = curW.steps[idx].waitStartedAt || new Date().toISOString();
          writeTask(curW);
          emit(task.id, { type: 'gate-wait', step: idx + 1, name: step.name, kind: 'pre-approval' });
        }
        return;
      }

      // await_children：fork 并发后的等待步——轮询子任务，全部完成才推进
      if (step.key === 'await_children') {
        const cur3 = readTask(task.id);
        if (!cur3) return;
        const routeStep = (cur3.steps || []).find(s => Array.isArray(s.children) && s.children.length);
        const kids = routeStep ? routeStep.children : [];
        const states = kids.map(k => { const t = readTask(k); return t ? t.status : 'missing'; });
        if (!kids.length || states.some(st => st !== 'done' && st !== 'failed')) return;  // 未完成，下轮再看
        const s3 = cur3.steps[idx];
        s3.status = 'done';
        s3.note = '子任务全部完成：' + kids.map((k, i) => k.split('/').pop() + '(' + states[i] + ')').join('、');
        if (idx + 1 < cur3.steps.length) cur3.steps[idx + 1].status = 'todo';
        else { cur3.status = 'done'; cur3.finishedAt = new Date().toISOString(); }
        if (cur3.status !== 'done') cur3.status = 'running';
        writeTask(cur3);
        emit(task.id, { type: 'children-done', step: idx + 1, children: kids });
        return;
      }

      // 定稿幂等（2026-11-25）：人工已 finalize 的步骤（典型是 article）不再派单，避免 worker 覆盖用户定稿文档
      if (step.finalized || (task.finalized && task.finalized[step.key])) {
        const curF = readTask(task.id);
        if (curF) {
          const sf2 = curF.steps[idx];
          if (sf2.status !== 'done') {
            sf2.status = 'done';
            sf2.finalized = true;
            sf2.note = sf2.note || '已人工定稿，跳过 worker 重写';
            writeTask(curF);
            emit(task.id, { type: 'step-finalized-skip', step: idx + 1, key: step.key });
          }
        }
        return;
      }

      // gate 语义分化（v4）：
      //   decision 步（output:none）→ 免人工时自动决策，否则标 waiting 等人工
      //   approval 步（gate=true 有产物）→ 当成普通 AI 步派单，跑完 mergeResult 会停 pending-approval（免人工则直接推进）
      //   ai 步（gate=false）→ 直接派
      // select 步（2026-11-25）：人工多选，不派 AI；等前端提交勾选
      if (stepKind(step) === 'select') {
        const cur = readTask(task.id);
        if (cur) {
          const s2 = cur.steps[idx];
          // 选项为空时尝试从上游 manifest 填充
          if ((!s2.options || !s2.options.length) && hooks.fillSelectOptions) {
            // 每轮都试（manifest 可能比本步进入等待更晚写入）
            try {
              const before = (s2.options || []).length;
              hooks.fillSelectOptions(cur, idx);
              const after = readTask(task.id);
              const now = after ? (after.steps[idx].options || []).length : 0;
              if (now !== before) emit(task.id, { type: 'select-options', step: idx + 1, count: now });
            } catch { /* 保持等待 */ }
          }
          const fresh2 = readTask(task.id);
          const s3 = fresh2 ? fresh2.steps[idx] : s2;
          // 已有勾选结果（启动前勾选）→ 直接视为完成，避免与 /start2 写入竞态
          if (s3.selection && s3.selection.length) {
            if (s3.status !== 'done') {
              s3.status = 'done';
              writeTask(fresh2 || cur);
              emit(task.id, { type: 'selected', step: idx + 1, count: s3.selection.length });
            }
            return;
          }
          if (s3.status !== 'waiting' && s3.status !== 'done') {
            s3.status = 'waiting';
            s3.note = s3.note || '等待人工勾选（根因分析 / 误报漏报分析 可独立选择）';
            writeTask(fresh2 || cur);
            emit(task.id, { type: 'pending-select', step: idx + 1, name: s3.name, count: (s3.options || []).length });
          }
        }
        return;
      }

if (stepKind(step) === 'decision') {
        if (isBypassed() || task.autoDecide) {
          // 免人工：自动决策（route 默认全选 dpi+vulscan，其他 decision 步直接完成）
          const cur = readTask(task.id);
          if (cur) {
            const s = cur.steps[idx];
            let choices = (s.options && s.options.length) ? s.options.map(o => o.value) : [];
            // 2026-11-30：route 自动决策必须读研判 verdict，只选可增补的引擎；不能默认全选
            if (s.key === 'route') {
              try {
                const arts = upstreamArtifacts(cur, idx);
                let verdict = null;
                for (const a of arts) {
                  if (!a || !a.path || !/(intel|verdict)\.json$/i.test(a.path)) continue;
                  const j = JSON.parse(fs.readFileSync(a.path, 'utf8'));
                  const v = j.verdict || j;
                  if (v && (typeof v.vp_addable === 'boolean' || typeof v.scan_addable === 'boolean')) { verdict = v; break; }
                }
                if (verdict) {
                  const vp = verdict.vp_addable;
                  const scan = verdict.scan_addable;
                  if (typeof vp === 'boolean' || typeof scan === 'boolean') {
                    choices = [];
                    if (vp === true) choices.push('dpi');
                    if (scan === true) choices.push('vulscan');
                    // 2026-12-09（CVE-2026-141500 复盘）：「可增补=true」不等于「可以自动开工」。
                    // 本次事故：verdict 布尔是 True（条件增补），但正文写着「暂不写 DPI 规则、需人工复核、
                    // 无靶写规则必然返工」——autoDecide 只看布尔直接全开，结果拿仿真靶场写了一轮假规则。
                    // 暂缓信号命中时：该泳道从 choices 剔除；全部剔除则 route 转人工闸门（waiting）。
                    // 2026-12-09：暂缓信号分两级。
                    // 强信号（拦 route）：明确建议暂缓执行的话术——「暂不写/暂缓/不建议自动/无靶写规则/必然返工」。
                    //   2026-12-16 增（CVE-2026-123903 复盘）：「观察项/先记观察/不具备开写条件/再立项/待复验/暂未具备」
                    //   —— 研判把该漏洞记成观察项（PoC 404、无 pcap、本轮不具备直接开写判据）时，vp_addable 仍可能是
                    //   true（条件增补语义），仅靠布尔会让 route 自动开工 → 白跑环境部署。命中即剔除泳道。
                    // 弱信号（只提示，不拦）：「需人工复核/待人工确认/需人工决策」——这是覆盖判定的常规措辞，
                    //   历史 35 份研判报告 46% 都含，全拦等于废掉 autoDecide。只 emit 提示，不改变 choices。
                    const DEFER_RE = /暂不写|暂缓|不建议自动|无靶写规则|必然返工|观察项|不具备[^。]{0,14}(?:开写|条件)|先记观察|先观察|再立项|待复验|暂未具备/;
                    const HINT_RE = /需人工复核|待人工确认|需人工决策|待人工决策/;
                    // 2026-12-09：信号源不只看 verdict.json 的 reason 字段——「暂不写」常出现在**研判报告 md**
                    // 的建议/后续行动里（本次就在 §216），而 verdict.json 只有「条件增补」没有这句。
                    // 做法：把研判报告全文拼进判定文本；粗粒度下同一信号拦两条泳道（需人工复核就该全部拦）。
                    let reportText = '';
                    try {
                      for (const a of arts) {
                        if (!a || !a.path || !/研判报告[^/\\]*\.md$/i.test(a.path)) continue;
                        reportText = String(fs.readFileSync(a.path, 'utf8') || '');
                        break;
                      }
                    } catch {}
                    const vpText = [verdict.vp_reason, verdict.notes, verdict.summary, verdict.coverage_source, reportText]
                      .filter(Boolean).join(' ');
                    const scanText = [verdict.scan_reason, verdict.notes, verdict.summary, reportText]
                      .filter(Boolean).join(' ');
                    const defer = [];
                    if (choices.includes('dpi') && DEFER_RE.test(vpText)) {
                      choices = choices.filter(c => c !== 'dpi');
                      defer.push('dpi');
                    }
                    if (choices.includes('vulscan') && DEFER_RE.test(scanText)) {
                      choices = choices.filter(c => c !== 'vulscan');
                      defer.push('vulscan');
                    }
                    if (defer.length) {
                      s.deferLanes = defer;
                      emit(task.id, {
                        type: 'route-defer',
                        lanes: defer,
                        text: '研判含暂缓信号（' + defer.join('+') + '），不自动开工，转人工确认',
                      });
                    } else if (HINT_RE.test(vpText) || HINT_RE.test(scanText)) {
                      // 弱信号：不拦，只提示（46% 报告都含「需人工复核」，全拦等于废掉 autoDecide）
                      emit(task.id, { type: 'route-hint', text: '研判含「需人工复核」类措辞，请人工留意覆盖判定是否存疑' });
                    }
                  }
                }
              } catch { /* 读 verdict 失败时回退到 options */ }
            }
            // 2026-12-09：暂缓信号把全部泳道都拦掉时，route 不自动决策，转人工闸门。
            // 部分被拦（如 dpi 暂缓、scan 正常）则照常自动决策，note 里注明被拦的泳道。
            if (s.deferLanes && s.deferLanes.length && choices.length === 0) {
              s.status = 'waiting';
              s.note = '研判含暂缓信号（' + s.deferLanes.join('+') + '：'
                + '暂不/需人工复核/必然返工），route 不自动开工，需人工确认后放行';
              writeTask(cur);
              emit(task.id, { type: 'route-waiting', step: idx + 1, deferred: s.deferLanes });
              return;
            }
            s.status = 'done';
            s.autoDecided = true;
            // 2026-12-07 修（CVE-2026-145693 复盘）：route 决策必须落库到任务，
            // 否则下游 dpi_deploy 的契约不知道「只走扫描」，仍硬要 attack.pcap → 必然假失败。
            s.choices = choices;
            cur.routeChoices = choices;
            s.note = choices.length
              ? ('已自动选择（免人工）：' + choices.map(c => c === 'dpi' ? '虚拟补丁' : '漏洞扫描').join(' + ')
                + (s.deferLanes && s.deferLanes.length
                    ? '｜暂缓：' + s.deferLanes.map(c => c === 'dpi' ? '虚拟补丁' : '漏洞扫描').join('+') + '（研判含暂缓信号，未自动开）'
                    : ''))
              : '已自动完成（免人工）';
            if (choices.length) {
              // fork 并发（2026-11-24）：多选时拆成独立子任务并发跑（dpi-rule / vulscan-script），
              // 父任务插 await_children 等待步；单选时保持原样把开发步插进本链。
              const CHOICE_MODULE = { dpi: ['dpi-rule', 'F'], vulscan: ['vulscan-script', 'F'] };   // fork 子任务走 F 链（上游应急已研判+复现+pcap，直接进规则生产）
              // 默认在本任务内用泳道并行；仅 forceFork 的任务才拆独立子任务（2026-11-25）
              if (cur.forceFork && choices.length > 1 && hooks.spawnTask) {
                const parentArts = upstreamArtifacts(cur, idx);
                const children = [];
                for (const c of choices) {
                  const [mod, chain] = CHOICE_MODULE[c] || [];
                  if (!mod) continue;
                  const child = hooks.spawnTask({
                    module: mod, chain,
                    params: { id: (cur.params && (cur.params.id || cur.params.target)) || '' },
                    autoDecide: true, parent: cur.id, preArtifacts: parentArts,
                  });
                  if (child && child.ok) children.push(child.id);
                }
                s.children = children;
                s.note = '已自动决策并拆并发子任务（forceFork）：' + children.map(c => c.split('/').pop()).join(' + ');
                const ai2 = cur.steps.findIndex(x => x.key === 'article');
                const at2 = ai2 > 0 ? ai2 : cur.steps.length;
                cur.steps.splice(at2, 0, {
                  key: 'await_children', name: '等待双路开发完成（并发）', skill: null,
                  gate: false, optional: false, status: 'todo', artifacts: [], output: 'none',
                });
                emit(task.id, { type: 'fork', step: idx + 1, children });
              } else {
                const dev = buildDevSteps(choices).filter(x => !cur.steps.some(y => y.key === x.key));
                if (dev.length) {
                  const ai = cur.steps.findIndex(x => x.key === 'article');
                  const at = ai > 0 ? ai : cur.steps.length;
                  cur.steps.splice(at, 0, ...dev);
                  const lanes = [...new Set(dev.map(d => d.lane))];
                  if (lanes.length > 1) {
                    s.note = '已自动决策（免人工）：' + choices.map(c => c === 'dpi' ? '虚拟补丁' : '漏洞扫描').join(' + ')
                      + '｜本任务内泳道并行：' + lanes.join(' ‖ ');
                    emit(task.id, { type: 'lanes', step: idx + 1, lanes, steps: dev.map(d => d.key) });
                  }
                }
              }
            }
            if (idx + 1 < cur.steps.length) cur.steps[idx + 1].status = 'todo';
            else { cur.status = 'done'; cur.finishedAt = new Date().toISOString(); }
            if (cur.status !== 'done') cur.status = 'running';
            writeTask(cur);
            emit(task.id, { type: 'auto-decide', step: idx + 1, name: s.name, choices });
          }
          return;
        }
        if (task.status !== 'waiting') {
          task.status = 'waiting';
          task.steps[idx].status = 'waiting';
          task.steps[idx].waitStartedAt = task.steps[idx].waitStartedAt || new Date().toISOString();
          writeTask(task);
          emit(task.id, { type: 'gate-wait', step: idx + 1, name: step.name, kind: 'decision' });
        }
        return;
      }
      ready.push({ task, idx });
    });
}
    ready.sort((a, b) => (b.task.priority || 0) - (a.task.priority || 0));
    const slots = Math.max(0, MAX_CONCURRENT - inflight.size);
    let dispatched = 0;
    for (const r of ready) {
      if (dispatched >= slots) break;
      dispatch(r.task, r.idx);
      dispatched++;
    }
  }

  let timer = null;
  let ticking = false;
  // 2026-12-07：进程启动时的一次性孤儿复位。
  // inflight 是内存态，启动那一刻必为空 —— 磁盘上任何 running/dispatched 都是死壳，
  // 直接回 todo，让 tick 立刻重派，不用再等 30 分钟的 dispatchedAt 宽限。
  function resetOrphansOnBoot() {
    let n = 0;
    let dirs = [];
    try { dirs = fs.readdirSync(jobsDir, { withFileTypes: true }).filter(d => d.isDirectory()); } catch { return; }
    const handle = (relId, dir) => {
      const sf = path.join(dir, 'status.json');
      if (!fs.existsSync(sf)) return;
      let t; try { t = JSON.parse(fs.readFileSync(sf, 'utf8').replace(/^\uFEFF/, '')); } catch { return; }
      let changed = false;
      (t.steps || []).forEach((s, i) => {
        // 只复位 running：local worker 随进程死掉，必然是死壳。
        // dispatched 是 bridge 外包态，dispatch 文件还在，dsh 会话仍可能接单 —— 动它会重复执行。
        if (s.status !== 'running') return;
        s.status = 'todo';
        delete s.dispatchedAt;
        delete s.startedAt;
        changed = true;
        n++;
        try { fs.rmSync(resultPath(dir, i), { force: true }); } catch {}
        clearDispatch(dir, i);
      });
      if (changed) {
        if ((t.steps || []).some(s => s.status === 'todo')) { t.status = 'running'; delete t.finishedAt; }
        try { writeTask(t); } catch {}
      }
    };
    for (const d of dirs) {
      const base = path.join(jobsDir, d.name);
      if (fs.existsSync(path.join(base, 'status.json'))) { handle(d.name, base); continue; }
      let subs = [];
      try { subs = fs.readdirSync(base, { withFileTypes: true }).filter(x => x.isDirectory()); } catch { continue; }
      for (const s of subs) handle(d.name + '/' + s.name, path.join(base, s.name));
    }
    if (n) bus.emit('log', { taskId: '-', ts: new Date().toISOString(), type: 'boot-orphan-reset', count: n });
  }

  function start(intervalMs = 3000) {
    if (timer) return;
    // 2026-12-07 修（CVE-2026-145672 空转 94 分钟复盘）：
    // 进程重启后 inflight 是空的，但磁盘上步骤还是 running/dispatched。
    // 原来的孤儿清理要等 dispatchedAt 满 30 分钟才复位 → 每次重启白等半小时。
    // 启动瞬间做一次全量复位：inflight 必空，凡 running/dispatched 一律回 todo 立刻重派。
    try { resetOrphansOnBoot(); } catch (e) { bus.emit('log', { taskId: '-', ts: new Date().toISOString(), type: 'boot-reset-error', text: String(e.message || e) }); }
    timer = setInterval(async () => {
      if (ticking) return;   // tick 转异步后防重叠（一轮没跑完下轮不进来）
      ticking = true;
      try { await tick(); } catch (e) { bus.emit('log', { taskId: '-', ts: new Date().toISOString(), type: 'scheduler-error', text: String(e.message || e) }); }
      finally { ticking = false; }
    }, intervalMs);
    bus.emit('log', { taskId: '-', ts: new Date().toISOString(), type: 'scheduler-start', intervalMs, mode: bridgeConfig(root).enabled ? 'bridge-first' : 'local' });
  }
  function stop() { if (timer) { clearInterval(timer); timer = null; } }

  // ---- 复盘闭环（2026-12-01）：任务结束时提炼可复用经验回灌知识中枢 ----
  // 只对「失败过 / 卡死过 / 自动登记过」的任务复盘（顺利跑完的任务没有新经验可挖）。
  // 产出 0-3 条洞察 → kbAdd（同 title 自动合并）。fire-and-forget，不阻塞调度。
  const distilling = new Set();
  function maybeDistill(t) {
    try {
      if (!t || t.distilledAt) return;
      const failed = t.status === 'failed';
      const rough = (t.steps || []).some(st => st.status === 'failed'
        || /自动登记|卡死|重试/.test(String(st.note || '')));
      if (!failed && !rough) return;
      if (distilling.has(t.id)) return;
      distilling.add(t.id);
      t.distilledAt = new Date().toISOString();
      writeTask(t);
      const lines = (t.steps || []).map((st, i) =>
        `${i + 1}. [${st.status}] ${st.name}：${String(st.note || '').slice(0, 150)}`).join('\n');
      const prompt = `你是经验提炼器。从下面这条任务执行记录里提炼 0-3 条「下次同类任务还会用上」的经验。\n\n任务：${t.title}（模块 ${t.moduleName || t.module}，最终状态 ${t.status}）\n${lines}\n\n要求：\n- type 只能是 pitfall（坑）/ pattern（套路）/ rule（铁律）\n- title ≤40 字，lesson ≤150 字，都要具体可操作，不要正确的废话\n- 没有值得提炼的就输出 []\n- 只输出 JSON 数组，不要任何其他文字`;
      (async () => {
        try {
          const r = await llmClient.chat([{ role: 'user', content: prompt }], { maxTokens: 800 });
          const m = String(r.content || '').match(/\[[\s\S]*\]/);
          const arr = m ? JSON.parse(m[0]) : [];
          let n = 0;
          for (const e of (Array.isArray(arr) ? arr : []).slice(0, 3)) {
            if (!e || !e.title || !e.lesson) continue;
            const rr = kbAdd({ type: e.type, title: e.title, lesson: e.lesson,
              tags: [t.moduleName || t.module].filter(Boolean), confidence: 'observed',
              source: 'distill:' + t.id });
            if (rr.ok) n++;
          }
          emit(t.id, { type: 'distilled', count: n });
          console.log('[distill]', t.id.slice(-24), '→', n, '条经验');
        } catch (e) { emit(t.id, { type: 'distill-error', text: String(e.message || e).slice(0, 120) }); }
        finally { distilling.delete(t.id); }
      })();
    } catch {}
  }

  return { bus, tick, start, stop, isBypassed, readTask, writeTask, mergeResult, setLLM, listPending: () => listPending(jobsDir), resultPath, withTaskLock };
}
