#!/usr/bin/env node
/**
 * 应急漏洞「发群文字」确定性生成器（2026-12-04 用户要求模板化，禁止 LLM 每次即兴发挥）
 *
 * 输入：任务目录（读 status.json + artifacts 下任意层级的 verdict.json）
 * 输出：
 *   ① artifacts/08-article/发群文字.txt
 *   ② 回写 status.json 的 article 步：note + artifacts[type=text].content
 *
 * 模板规则（用户定）：
 *  - 在野利用「严重且覆盖面广」→ 单独突出行
 *  - PoC/EXP 未公开（或仅有非公开线索）→ 单独突出行
 *  - NVD 披露到发文 ≤24h / ≤12h → 单独突出行（12h 用更强措辞）
 *  - CISA KEV 已收录 → 写一行；**未收录则不写**（不主动暴露短板，也不制造噪音）
 *  - 国内影响面 narrow → 附一行暴露面提示；wide → 一行"国内面广，优先排查"
 *
 * 用法：
 *   node scripts/gen-group-text.mjs --task "<任务目录绝对路径>" [--dry]
 *   node scripts/gen-group-text.mjs --task "..." --publish-at 2026-12-04T16:00:00Z
 */
import fs from 'node:fs';
import path from 'node:path';
import { P } from '../engine/paths.mjs';

const args = process.argv.slice(2);
const getArg = (k, dft = '') => {
  const i = args.indexOf(k);
  return i >= 0 && args[i + 1] ? args[i + 1] : dft;
};
const TASK = getArg('--task');
const DRY = args.includes('--dry');
const PUBLISH_AT = getArg('--publish-at', new Date().toISOString());

if (!TASK) {
  console.error('用法: node gen-group-text.mjs --task "<任务目录>" [--dry] [--publish-at ISO]');
  process.exit(2);
}

const readJson = (p) => { try { return JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, '')); } catch { return null; } };

// ---------- 1. 收集数据（多源合并：verdict → intel.json → reused_from 指向的上游 verdict → 文本抽取）----------
const statusPath = path.join(TASK, 'status.json');
const status = readJson(statusPath);
if (!status) { console.error('读不到 status.json：' + statusPath); process.exit(1); }

const artDir = path.join(TASK, 'artifacts');

// 1a. 任务内 verdict.json（任意层级）
let verdict = null;
(function walk(dir, depth) {
  if (depth > 4 || verdict) return;
  let ents = [];
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, depth + 1);
    else if (e.name === 'verdict.json') { verdict = readJson(p); if (verdict) return; }
  }
})(artDir, 0);

// 1b. intel.json（情报底稿，字段最全）
let intel = null;
(function walkI(dir, depth) {
  if (depth > 4 || intel) return;
  let ents = [];
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walkI(p, depth + 1);
    else if (e.name === 'intel.json') { intel = readJson(p); if (intel) return; }
  }
})(artDir, 0);

// 1c. intel.reused_from 指向的上游 verdict（研判任务目录，跨目录只读）
let upstreamVerdict = null;
const reusedFrom = (intel && Array.isArray(intel.reused_from)) ? intel.reused_from : [];
for (const r of reusedFrom) {
  const m = String(r).match(/^([A-Za-z]:\\[^\s(]+verdict\.json)/);
  if (m && fs.existsSync(m[1])) { upstreamVerdict = readJson(m[1]); if (upstreamVerdict) break; }
}

verdict = verdict || {};
intel = intel || {};
upstreamVerdict = upstreamVerdict || {};
const V = { ...upstreamVerdict, ...intel, ...verdict };   // 后者覆盖前者

const cve = V.cve_id
  || (String(status.title || '').match(/(?:CVE|AVE|CNVD|CNNVD)-\d{4}-\d{4,}/i) || [''])[0]
  || '';

const name = String(V.vuln_name || '').replace(new RegExp('\\s*[（(]' + cve + '[)）]\\s*', 'i'), '').trim()
  || cve;

const priority = String((V.priority && V.priority.final_priority) || V.priority || '').toUpperCase();
const sev = String((V.cvss && V.cvss.severity) || V.severity || '').toUpperCase();
const cvss = String((V.cvss && V.cvss.baseScore) || V.cvss40 || '').trim();
const reasonCodes = (V.priority && Array.isArray(V.priority.reason_codes)) ? V.priority.reason_codes : [];
const inWild = !!(V.in_wild || (V.kev && V.kev.in_wild));
const kevCisa = !!(V.kev && (V.kev.in_cisa_kev || V.kev.cisa_kev)) || !!V.cisa_kev;
const pocExists = !!(V.has_poc || (V.poc && V.poc.exists));
// PoC 是否公开：reason_codes 里的 PUBLIC_POC / 情报里明确说明
let pocPublic;
if (/PUBLIC_POC/i.test(reasonCodes.join(','))) pocPublic = true;
else if (/PRIVATE_POC|NO_POC/i.test(reasonCodes.join(','))) pocPublic = false;
else if (pocExists) pocPublic = undefined;
const vpAdd = !!(V.vp_addable || (V.addability && V.addability.vp_addable));
const scanAdd = !!(V.scan_addable || (V.addability && V.addability.scan_addable));
const cn = String(V.cn_exposure || '').toLowerCase();
const nvdPub = String(V.nvd_published || '').trim();
const category = String(V.category || '').trim();
const vendor = String(V.vendor || '').trim();

// 受影响 / 修复版本
let affectedVer = '';
const av = V.affected_versions || {};
if (av.note && /实际受影响/.test(String(av.note))) {
  const m = String(av.note).match(/实际受影响为\s*([^，,。；;]+)/);
  if (m) affectedVer = m[1].trim();
}
if (!affectedVer && Array.isArray(av.tip_raw) && av.tip_raw.length) affectedVer = av.tip_raw.join('、');
if (!affectedVer && typeof V.affected === 'string') affectedVer = V.affected;
let fixedVer = '';
if (Array.isArray(V.fixed_versions) && V.fixed_versions.length) fixedVer = V.fixed_versions.join(' / ');
else if (typeof V.fixed_version === 'string') fixedVer = V.fixed_version;

// 规则号 / 版本：从产物扫
const textOf = (rel) => { try { return fs.readFileSync(path.join(TASK, rel), 'utf8'); } catch { return ''; } };
let ruleId = '', vpVersion = '', scanVersion = '';
(function scanArtifacts(dir, depth) {
  if (depth > 3) return;
  let ents = [];
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { scanArtifacts(p, depth + 1); continue; }
    if (!ruleId && /^\d{6,}\.xml$/i.test(e.name)) ruleId = e.name.replace(/\.xml$/i, '');
    if (vpVersion && scanVersion) continue;
    const md = textOf(path.relative(TASK, p));
    if (!md) continue;
    if (!vpVersion) { const m = md.match(/虚拟补丁[：:]\s*([0-9]{4}\.[0-9]{2}\.[0-9]{2})/); if (m) vpVersion = m[1]; }
    if (!scanVersion) { const m = md.match(/漏洞扫描[：:]\s*([0-9]{4}\.[0-9]{2}\.[0-9]{2})/); if (m) scanVersion = m[1]; }
  }
})(artDir, 0);

// 披露时长（小时）：优先 NVD published，其次文章头部的公开时间
let ageH = null;
let pubIso = nvdPub;
if (!pubIso) {
  const mdFiles = [];
  (function listMd(d, dep) {
    try { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const q = path.join(d, e.name); if (e.isDirectory() && dep < 3) listMd(q, dep + 1); else if (/\.md$/i.test(e.name)) mdFiles.push(q); } } catch {}
  })(artDir, 0);
  for (const f of mdFiles) {
    const m = textOf(path.relative(TASK, f)).match(/公开时间[：:]\s*([0-9]{4}-[0-9]{2}-[0-9]{2})/);
    if (m) { pubIso = m[1]; break; }
  }
}
if (pubIso) {
  const t = Date.parse(pubIso.replace(' ', 'T'));
  const now = Date.parse(PUBLISH_AT);
  if (Number.isFinite(t) && Number.isFinite(now) && now > t) ageH = Math.round((now - t) / 3600000);
}

// ---------- 2. 拼模板（两段式叙事：突出信息融进句子，不单独成行 —— 用户 2026-12-04 明确）----------
const lv = sev === 'CRITICAL' ? '严重'
  : (priority === 'P0' || priority === 'P1') ? '高危'
  : '中危';

// 2a. 根因 / 攻击路径：从根因分析 → 复现文档 → 研判报告里抽（抽不到就省略该句，不臆造）
const mdText = (() => {
  const want = [
    { re: /根因分析.*\.md$/i, pri: 0 },
    { re: /复现文档.*\.md$/i, pri: 1 },
    { re: /研判报告.*\.md$/i, pri: 2 },
  ];
  const found = [];
  (function walk(dep, dir) {
    if (dep > 3) return;
    let ents = [];
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      const q = path.join(dir, e.name);
      if (e.isDirectory()) { walk(dep + 1, q); continue; }
      const hit = want.find(w => w.re.test(e.name));
      if (hit) found.push({ q, pri: hit.pri });
    }
  })(0, artDir);
  found.sort((a, b) => a.pri - b.pri);
  let acc = '';
  for (const f of found) { const t = textOf(path.relative(TASK, f.q)); if (t) acc += '\n' + t; }
  return acc;
})();

// 一行根因：优先「一句话根因：」，其次「根因：/根因是」，并排除规则覆盖判定类误命中
const pickCause = (txt) => {
  if (!txt) return '';
  const cands = [];
  let m;
  const re1 = /\*{0,2}一句话根因\*{0,2}[：:]\s*([^\n]{20,500})/g;
  while ((m = re1.exec(txt))) cands.push(m[1]);
  const re2 = /(?:漏洞)?根因(?:是|为)?[：:]\s*([^\n]{20,500})/g;
  while ((m = re2.exec(txt))) cands.push(m[1]);
  const BAD = /不构成覆盖|规则号|不得复用|误报|无法增补|建议转|Ruleability/i;
  for (const c of cands) {
    const clean = c.replace(/^\s*[-*>#\d.]+\s*/, '').replace(/\*\*/g, '').trim();
    if (clean.length < 20 || BAD.test(clean)) continue;
    let cc = clean.replace(/[。.;；]$/, '').replace(/`/g, '').replace(/\*\*/g, '');
    // 群消息一屏读完：根因控在 ~160 字，优先在分号处断句
    if (cc.length > 160) {
      const cut = cc.slice(0, 160);
      const i2 = Math.max(cut.lastIndexOf('；'), cut.lastIndexOf('，'));
      cc = (i2 > 80 ? cut.slice(0, i2) : cut) + '…';
    }
    return cc;
  }
  return '';
};
// 攻击路径：抓「攻击者…」一句，同样过滤
const pickPath = (txt) => {
  if (!txt) return '';
  const re = /(攻击者[^\n。]{20,400}。)/g;
  let m;
  const BAD = /不构成覆盖|规则号|不得复用|误判/i;
  while ((m = re.exec(txt))) {
    const s = m[1].replace(/\*\*/g, '').replace(/`/g, '').trim();
    if (!BAD.test(s)) return s.replace(/[。.]$/, '');
  }
  return '';
};
const causeTxt = pickCause(mdText);
const pathTxt = pickPath(mdText);

let nvdVer = '';
try {
  const _mc = JSON.parse(fs.readFileSync(P('launcher', 'state', 'cve-meta.json'), 'utf8'));
  nvdVer = (_mc[cve] || {}).cvssVer || '';
} catch {}

// 2b. 组件定位句：语料里 6/10 会写「该组件是 {厂商} 开源的 {品类}，{用途}」——
// 对读者判断「我要不要慌」很关键。优先从文章抽，其次用 intel 的 product/category 拼，抽不到整句省略。
let posTxt = '';
{
  const m1 = mdText.match(/(该组件是[^。\n]{10,160}[。])/);
  if (m1) posTxt = m1[1].replace(/[。]$/, '');
  if (!posTxt) {
    const m2 = mdText.match(/([A-Za-z\u4e00-\u9fa5][^。\n]{0,40}?是[^。\n]{6,80}?(?:平台|系统|服务器|框架|中间件|套件|数据库|建站系统|CMS)[^。\n]{0,60}[。])/);
    if (m2) posTxt = m2[1].replace(/[。]$/, '');
  }
  if (!posTxt) {
    // 收紧第二条：必须是「X 是 {厂商/社区} {开源/开源…}的 {品类}」这种明确定位句，
    // 不拿 category 硬凑（"属于命令注入类组件"对读者无意义，语料里也没这种写法）
    const m2 = mdText.match(/([A-Za-z][A-Za-z0-9 ._-]{0,30}\s*是\s*[^。\n]{0,30}?(?:开源|商用|开源的)[^。\n]{2,60}?(?:平台|系统|服务器|框架|中间件|套件|数据库|建站系统|CMS)[^。\n]{0,40})[。]/);
    if (m2) posTxt = m2[1].trim();
  }
  // 都没有就整句省略 —— 抽不到不臆造
}

// 2c. 一句综述：披露时效 + 产品 + 漏洞名 + 编号 + CVSS 版本与分值 + 影响/修复版本
const ageLead = (ageH !== null && ageH <= 12) ? `该漏洞披露仅 ${ageH} 小时，属超窗口期紧急响应。`
  : (ageH !== null && ageH <= 24) ? `该漏洞披露 ${ageH} 小时，仍在 24 小时响应窗口内。` : '';
const cvssTxt = cvss ? `CVSS ${V.cvss_version || (V.cvss && V.cvss.version) || nvdVer || ''} 评分 ${cvss}`.replace(/\s+/g, ' ').trim() : '';
const affectedClean = String(affectedVer || '').replace(/^[A-Za-z]{1,5}[\s:：]+/, '').trim();
// 厂商前置规则：名字本身够长（通常已含产品名）就不加厂商，避免「Six Apart Movable Type …」这种赘述
// （用户参考示例是「近期威胁情报平台监测到 PHP 存在…」，只有产品名）
const vendorShort = String(V.vendor || '').replace(/\s*[（(].*?[)）]\s*/g, ' ').replace(/\b(Ltd\.?|Inc\.?|Co\.?|LLC|GmbH|Corporation)\b/gi, '').replace(/[\s.。,，]+$/g, '').replace(/\s+/g, ' ').trim();
const vendorFirst = (vendorShort && String(name).length < 12 && !new RegExp(vendorShort.split(/\s+/)[0], 'i').test(name)) ? vendorShort + ' ' : '';
let p1 = `近期威胁情报平台监测到 ${vendorFirst}${name}`;
p1 += `（${cve}${cvssTxt ? '，' + cvssTxt : ''}）`;
if (affectedClean) p1 += `，影响 ${affectedClean}`;
if (fixedVer) p1 += `，修复版本为 ${fixedVer}`;
p1 += '。';

// 2c. 根因 / 攻击路径（融进正文，不单独成段）
if (posTxt) p1 += `${posTxt}。`;
if (causeTxt) {
  const sep = /[；;]$/.test(causeTxt) ? '' : (/…$/.test(causeTxt) ? '。' : '；');
  p1 += `漏洞根因是${causeTxt}${sep}`;
}
if (pathTxt) p1 += `${pathTxt}。`;

// 2d. 利用条件句：在野 / PoC / KEV 全部融进这一句
// 措辞对齐知识库《发群文字语料库.md》的「利用条件四态」（10 条真实 DS 文章的统计口径）
const condParts = [];
const preauth = /未认证|无需登录|无需任何认证|pre-?auth|unauthenticated/i.test(name + ' ' + String(V.category || '') + ' ' + String(V.attack_vector || ''));
if (preauth) condParts.push('利用无需认证与用户交互');
else if (V.attack_vector) condParts.push('利用条件见官方通告');
if (inWild && pocExists && pocPublic === true) condParts.push('公开 PoC 已流出，并已确认在野活跃利用');
else if (inWild && (!pocExists || pocPublic === false)) condParts.push('公开 PoC 暂未发布，但已确认在野利用');
else if (!inWild && pocExists && pocPublic === true) condParts.push('暂无在野利用报告，公开 PoC 已出现');
else if (!inWild) condParts.push('暂无公开 PoC 与在野利用报告');
if (kevCisa) {
  // 语料口径：日期只写 MM-DD
  const kd = String((V.kev && V.kev.kev_added) || '').trim();
  const kdShort = /^\d{4}-\d{2}-\d{2}/.test(kd) ? kd.slice(5, 10) : kd;
  condParts.push(`该漏洞已被 CISA KEV 收录${kdShort ? '（' + kdShort + '）' : ''}，确认在野利用`);
}
// 未收录 KEV 不写任何话（用户定）
let p1cond = condParts.length ? condParts.join('，') + '。' : '';

// 2e0. cn_exposure 兜底：verdict 没给时按《国内高覆盖组件清单》判 —— 只用于决定"要不要提国内面广"，不做别的判断
if (!cn) {
  const WIDE_KEYS = /nginx|apache|tomcat|iis|spring|struts|fastjson|log4j|jackson|shiro|dubbo|netty|jdk|openjdk|wordpress|drupal|thinkphp|discuz|weblogic|websphere|jboss|wildfly|rabbitmq|kafka|rocketmq|activemq|nacos|zookeeper|minio|mysql|mariadb|postgres|redis|elasticsearch|mongodb|oracle|sql server|docker|kubernetes|k8s|istio|envoy|helm|harbor|jenkins|gitlab|nexus|zabbix|grafana|prometheus|jumpserver|confluence|jira|泛微|致远|蓝凌|金蝶|用友|openssh|openssl|openvpn|fortinet|深信服|sangfor|h3c|huawei|cisco|palo alto|f5|citrix|netscaler|exchange|coremail|langchain|ollama|vllm|milvus|dify|hadoop|hive|spark|flink|clickhouse|doris|starrocks|达梦|kingbase|oceanbase|tidb/i;
  const hay2 = String(V.vendor_product || '') + ' ' + String(V.vuln_name || '') + ' ' + String(V.category || '');
  if (WIDE_KEYS.test(hay2)) cn = 'wide';
}

// 2e. 国内暴露面：**只在面广（wide）时提一句**；narrow / unknown 一律不写
//（用户 2026-12-04 明确：「部署量有限这种就没有必要说了」——群消息只讲需要人动手的事）
let cnSentence = '';
if (cn === 'wide') cnSentence = '该组件在国内使用面较广，建议按全量资产排查。';

// 2f. 官方建议
const advice = `官方建议立即升级至修复版本${/mt-wizard|向导脚本|安装向导/i.test(mdText) ? '，并清理暴露在 Web 根目录下的安装向导脚本' : ''}。`;

// 组装第一段
const first = [ageLead, p1, p1cond, cnSentence, advice].filter(Boolean).join('');

// 第二段：规则团队支持（固定句式，与用户参考一致）
// 语料里两种时序：版本日已过 → 「于 X 完成支持」；未到 → 「预计于 X 完成支持」
let second = '';
const verTxt = vpVersion || scanVersion || '近期版本';
const _verMs = Date.parse(String(verTxt).replace(/\./g, '-'));
const _released = Number.isFinite(_verMs) && _verMs <= Date.parse(PUBLISH_AT);
const whenTxt = _released ? `于 ${verTxt} 完成支持` : `预计于 ${verTxt} 版本完成支持`;
if (vpAdd && scanAdd) {
  second = `规则团队已完成漏洞复现，DS 虚拟补丁、漏洞扫描${whenTxt}，其中漏洞扫描支持漏洞发现与检测，虚拟补丁支持攻击检测与阻断。`;
} else if (vpAdd && !scanAdd) {
  second = `规则团队已完成漏洞复现，DS 虚拟补丁 ${ruleId || ''} ${whenTxt}（攻击检测与阻断）；漏洞扫描因商业闭源/不满足真实环境验证，暂不支持。`;
} else if (!vpAdd && scanAdd) {
  second = `规则团队已完成漏洞复现，DS 漏洞扫描${whenTxt}（漏洞发现与检测）；虚拟补丁因缺少可分离的明文判据，暂不支持。`;
} else {
  second = `规则团队已完成漏洞复现，DS 虚拟补丁与漏洞扫描因不满足增补条件，本期暂不支持（判断依据见应急文章）。`;
}

// 2026-12-04：去掉「【等级】编号：」前缀（用户要求），正文直接起「近期威胁情报平台监测到…」
// 等级/编号信息已在正文首句与编号括号里，前缀纯属重复
const out = `${first}\n\n${second}\n`;

if (DRY) {
  console.log(out);
  console.log('---\n规则号=%s | 修复版本=%s | 受影响=%s | 披露%s小时 | inWild=%s poc=%s/%s kev=%s cn=%s',
    ruleId || '-', fixedVer || '-', affectedVer || '-', ageH, inWild, pocExists, pocPublic, kevCisa, cn || '-');
  process.exit(0);
}

// ---------- 3. 落盘 + 回写 status.json ----------
const artPath = path.join(TASK, 'artifacts', '08-article', '发群文字.txt');
fs.mkdirSync(path.dirname(artPath), { recursive: true });
fs.writeFileSync(artPath, out, 'utf8');

let wrote = false;
const artStep = (status.steps || []).find(s => s.key === 'article');
if (artStep) {
  artStep.note = out.trim();                 // 页面正文那块 previously 是旧快照
  for (const a of (artStep.artifacts || [])) {
    if (a && a.type === 'text') { a.content = out.trim(); a.path = a.path || artPath; }
  }
  const sf = path.join(TASK, 'status.json');
  try { fs.copyFileSync(sf, sf + '.bak-gentext'); } catch {}
  fs.writeFileSync(sf, JSON.stringify(status, null, 2), 'utf8');
  wrote = true;
}

console.log(JSON.stringify({
  ok: true, task: path.basename(TASK), cve, level: lv,
  ruleId: ruleId || null, fixedVer: fixedVer || null, affectedVer: affectedVer || null,
  ageH, inWild, pocExists, pocPublic: pocPublic ?? null, kev: kevCisa, cn: cn || null,
  causePicked: !!causeTxt, pathPicked: !!pathTxt, noteSynced: wrote,
  chars: out.replace(/\s/g, '').length, path: artPath,
}, null, 2));
console.log('\n--- 生成结果 ---\n' + out);
