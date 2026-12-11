// 工作模块 / 链路 / 步骤 定义（启动台的任务目录）
// 每个模块 = 1~2 条链路；每条链路 = 一串步骤；每步标注 skill、闸门、产物类型
// gate=true 表示该步默认需要人工确认（启动时用户可勾选改成 AI 直接跑）

const STEPS = {
  judge:      { key: 'judge',      name: '增补研判评估',           skill: 'cloud-security-vuln-judge-skill', gate: false,  artifact: '研判报告 md' },
  intel:      { key: 'intel',      name: '情报获取（漏洞信息/POC/版本）', skill: 'aistip',                        gate: false, artifact: '情报文档' },
  rootcause:  { key: 'rootcause',  name: '漏洞根因分析',           skill: 'ds-dpi-rule-create',               gate: false, artifact: '根因分析.md' },
  adversarial:{ key: 'adversarial',name: '误报漏报对抗分析',        skill: 'ds-dpi-rule-create',               gate: false, artifact: '对抗分析' },
  pcap:       { key: 'pcap',       name: 'pcap 包提取',            skill: 'ds-dpi-rule-create',               gate: false, artifact: 'pcap 文件' },
  rulegen:    { key: 'rulegen',    name: '规则文件生成',            skill: 'ds-dpi-rule-create',               gate: false, artifact: '规则 XML + pcap' },
  // 2026-12-03 用户定（方案 A）：对抗分析 + 规则生成 合并为一步，去掉两次 prompt 启动与两遍产物重读；
  // 内部仍按「对抗分析 → 判据定稿 → 规则文件」固定顺序执行，每段结束落盘（worker 侧 CHECKPOINTS 约束）。
  // 2026-12-03 用户再定：本步是**唯一**做本地语法校验 + pcap 命中验证的地方（validator 静态 + DSC + 回放），
  // 后面 ruleverify 只做 DSM 发包；目录名按用户口径固定 dpi_rulecreate（05-dpi_rulecreate）。
  rule_gen:   { key: 'rule_gen',   name: '规则生成（误报漏报分析后）及校验（静态语法校验+pcap命中验证）', skill: 'ds-dpi-rule-create', gate: false, artifact: '对抗分析 + 判据定稿 + 规则 XML + 本地校验（静态+DSC+回放）' },
  ruleverify: { key: 'ruleverify', name: 'DSM 平台发包验证', skill: 'dpi-dsm-cve-deploy', gate: false, artifact: 'DSM 验证报告 + 四张截图（规则开启/发包合成/事件列表/事件数据）' },
  dsmimport:  { key: 'dsmimport',  name: '规则导入 DSM（dsm_rule_import + check-dsm 复核）', skill: 'dpi-dsm-cve-deploy', gate: false, artifact: '导入复核结果' },
  dsmverify:  { key: 'dsmverify',  name: 'DSM 平台发包校验（deploy+PoC+截图+Word）', skill: 'dpi-dsm-cve-deploy', gate: false, artifact: 'DSM 截图 + poc_report.docx' },
  pack:       { key: 'pack',       name: '发版文件整理（命名/ID/author+提交说明）', skill: 'ds-dpi-rule-create', gate: false, artifact: '每周发版文件 + 提交说明' },
  deploy:     { key: 'deploy',     name: '部署环境（Linux+Windows）', skill: 'vulscan-script',                   gate: true,  artifact: '部署记录' },
  // 2026-12-02 用户定：scan_extract/scan_script/scan_envverify 三步重叠（都在同一条链路读环境）→ 合并为一步
  // 2026-12-03 用户定：闸门取消（gate=false），截图改为强约束「干净命令行 + 结果行」
  build:      { key: 'build',      name: '漏扫脚本及环境部署验证',  skill: 'vulscan-script',                   gate: false, artifact: '提取逻辑 + 各平台扫描脚本 + 自测记录 + linux_scan.png / windows_scan.png' },
  // 兼容在跑任务：旧三步定义保留（新任务不再使用）
  extract:    { key: 'extract',    name: '版本号提取逻辑',          skill: 'vulscan-script',                   gate: false, artifact: '提取逻辑' },
  script:     { key: 'script',     name: '编写扫描脚本',            skill: 'vulscan-script',                   gate: false, artifact: 'vuls.py（双平台）' },
  envverify:  { key: 'envverify',  name: '环境验证',               skill: 'vulscan-script',                   gate: true,  artifact: '验证记录' },
  // 2026-12-02 合并：本步同时为 DPI/扫描两条泳道准备环境（Linux+Windows），扫描泳道不再单独建环境
  // 2026-12-03 用户定：前端只显示 复现文档 + 复现截图 + 终端 PoC 取证；pcap 两份（attack.pcap 完整链 / attack_root.pcap 核心触发点），不再抓修复包
  dpi_deploy: { key: 'dpi_deploy', name: '环境部署及复现', skill: 'vul-verify', gate: false, artifact: '复现文档 + 复现截图 + 终端PoC取证 + attack.pcap（完整链）+ attack_root.pcap（触发点）' },
  // ===== DPI 发版文件生成（2026-11-25）=====
  rel_fetch:      { key: 'rel_fetch', name: '读取增补表与素材探测', skill: 'ds-dpi-rule-create', gate: false, artifact: 'batch-manifest.json（漏洞清单 + 素材状态）' },
  rel_select:     { key: 'rel_select', name: '勾选需做根因/对抗的漏洞', skill: null, gate: false, output: 'none', select: true, artifact: '选择结果' },
  rel_precheck:   { key: 'rel_precheck', name: '生成前字段预检（9 字段，人工确认）', skill: 'ds-dpi-rule-create', gate: true, artifact: '字段预检.md + identifier-map.json' },
  rel_build:      { key: 'rel_build', name: '生成发版文件（XML+pcap+合并总表+提交说明）', skill: 'ds-dpi-rule-create', gate: false, artifact: '规则 XML + pcap + 提交说明' },
  rel_verify_local: { key: 'rel_verify_local', name: '本地校验（静态+离线）', skill: 'ds-dpi-rule-create', gate: false, artifact: '本地校验报告（静态+离线，逐条）' },
  rel_dsm_verify: { key: 'rel_dsm_verify', name: 'DSM 发包测试（导入+回放+事件截图）', skill: 'ds-dpi-rule-create', gate: false, artifact: 'DSM 校验报告 + 事件列表截图' },
  rel_verify_all: { key: 'rel_verify_all', name: '本批全量校验（静态+离线+DSM 发包）', skill: 'ds-dpi-rule-create', gate: false, artifact: '校验报告' },
  rel_writeback:  { key: 'rel_writeback', name: '写回飞书规则内容（仅勾选项）', skill: 'ds-dpi-rule-create', gate: true, artifact: '写回记录' },
  reproduce:  { key: 'reproduce',  name: '漏洞环境部署及复现',      skill: 'vul-verify',                      gate: false,  artifact: '复现归档包' },
  traffic:    { key: 'traffic',    name: '产出实测流量包',          skill: 'vul-verify',                      gate: false, artifact: '实测 pcap' },
  route:      { key: 'route',      name: '选择开发方向（补丁/扫描）',  skill: null,                              gate: true,  artifact: '方向决策', output: 'none',
    options: [{ value: 'dpi', label: '虚拟补丁开发' }, { value: 'vulscan', label: '漏洞扫描开发' }], multi: true },
  article:    { key: 'article',    name: '应急漏洞文章',           skill: 'emergency-vulnerability-article',  gate: true, preGate: true, artifact: '飞书文档 + 发群文字（模板化）', optional: true },
  subscribe:  { key: 'subscribe',  name: '订阅号发版',                skill: null,  optional: true,              gate: true, preGate: true,  artifact: '草稿链接 + result.png' },
};

const MODULES = [
  {
    id: 'emergency',
    name: '应急漏洞响应开发',
    icon: '🚨',
    desc: '应急响应：研判 → 环境部署及复现(含 pcap) → 补丁/扫描开发 → 应急文章 → 订阅号',
    chains: [
      {
        id: 'A',
        name: '链路 A · 先研判评估',
        desc: '不确定是否要增补：先研判评估（P0 自动双路增补 + 自动发文）',
        // 2026-12-03 用户定：route 前移到 dpi_deploy 之前——研判结论已能定 vp/scan 是否增补，
        // 先定方向再部署环境，避免「判了不增补却已经把环境铺好」的浪费。
        steps: ['judge', 'route', 'dpi_deploy', 'article', 'subscribe'],
      },
      {
        id: 'B',
        name: '链路 B · 直接开发',
        // 2026-12-08 用户定：研判这一步不可或缺（要能看到研判报告），但已研判过的编号不再重跑研判流程 ——
        // 建单时若命中既有 verdict，本步直接标「复用」并挂上原报告；没研判过才真跑。
        desc: '已明确要增补：研判步骤保留展示，已有研判结论则直接复用不重跑',
        steps: ['judge', 'route', 'dpi_deploy', 'article', 'subscribe'],
      },
    ],
    params: [{ k: 'id', label: '漏洞编号', ph: 'CVE-2025-XXXXX', required: true, kind: 'id' }],
  },
  // 2026-12-07：研判从 18080 迁到 18081（用户定：80 不再做研判和应急）。
  // autopilot 每轮给待研判编号建的就是这个模块，产 verdict.json 供 P0 自动起飞判定。
  {
    id: 'judge-one',
    name: '单编号研判（自动）',
    icon: '🔎',
    // 2026-12-07 用户定：研判不占任务看板和启动页 —— hidden=true 只在 /api/modules 里过滤，
    // autopilot 仍可通过 /start2?module=judge-one 建单；结论改在情报页看「研判报告」。
    hidden: true,
    desc: '给一个漏洞编号，跑 cloud-security-vuln-judge 完整研判，输出契约 JSON（供 P0 自动起飞判定）',
    chains: [
      {
        id: 'A',
        name: '单条研判',
        desc: '研判一个编号：KEV/EPSS/POC/在野 + 三表覆盖 + DPI/扫描可增补',
        steps: ['judge1'],
        customSteps: [
          { key: 'judge1', name: '单编号增补研判（产出 verdict.json）', skill: 'cloud-security-vuln-judge-skill', gate: false,
            artifact: '研判报告 + verdict.json' },
        ],
      },
    ],
    params: [{ k: 'id', label: '漏洞编号', ph: 'CVE-2025-XXXXX', required: true, kind: 'id' }],
  },
];

// 展开：把 steps 里的 key 引用解析成完整步骤对象
function expandChain(chain) {
  if (chain.customSteps) return chain.customSteps;
  return chain.steps.map(k => STEPS[k]);
}

// route 决策 → 追加对应开发链路的步骤（dpi 前缀 dpi_，scan 前缀 scan_，避免 key 冲突）
// 供 server.mjs /api/confirm 与 scheduler.mjs 免人工自动决策共用
function buildDevSteps(choices) {
  // 2026-12-02：route 三选一 → 归一化（both = dpi + vulscan）
  choices = (choices || []).flatMap(c => c === 'both' ? ['dpi', 'vulscan'] : [c]);
  const steps = [];
  const add = (prefix, keys) => {
    for (const k of keys) {
      const s = STEPS[k];
      if (!s) continue;
      steps.push({
        key: prefix + s.key, name: s.name, skill: s.skill, artifact: s.artifact,
        gate: !!s.gate, optional: !!s.optional, status: 'todo', artifacts: [],
        lane: prefix.replace(/_$/, ''),   // 泳道：dpi / scan 各自串行，两条道并行（2026-11-25 父任务内并发）
        ...(s.output ? { output: s.output } : {}),
      });
    }
  };
  // DPI 道（2026-11-25 用户定的产物文件夹口径）：
  //   根因分析 → dpi_rulegen；对抗分析 + 规则生成 + 本地校验 → dpi_rulecreate（2026-12-03 合并，目录 05-dpi_rulecreate）
  //   DSM 导入 + 发包校验 → dpi_ruleverify（只做 DSM，本地校验已在 dpi_rulecreate 做完）
  //   pack（发版文件整理）不再出现在应急流程里
  if (choices.includes('dpi')) {
    const DPI_LANE = [
      ['dpi_rulegen', 'rootcause'],
      ['dpi_rulecreate', 'rule_gen'],   // 2026-12-03 方案 A：对抗分析 + 规则生成合并（内部三段固定顺序 + 本地校验）
      ['dpi_ruleverify', 'ruleverify'],
    ];
    for (const [key, src] of DPI_LANE) {
      const s2 = STEPS[src];
      if (!s2) continue;
      steps.push({
        key, name: s2.name, skill: s2.skill, artifact: s2.artifact,
        gate: false, optional: false, status: 'todo', artifacts: [],
        lane: 'dpi',
        ...(s2.output ? { output: s2.output } : {}),
      });
    }
  }
  if (choices.includes('vulscan')) add('scan_', ['build']);   // 2026-12-02：三步合一 + 环境复用 dpi_deploy
  return steps;
}

export { MODULES, STEPS, expandChain, buildDevSteps };

// ===== DPI 发版：按勾选生成每漏洞泳道步骤（2026-11-25）=====
// selection: [{ cve, rootcause: bool, adversarial: bool, hasPcap: bool }]
// 每条泳道 (lane = 'cve-<CVE>') 内串行：素材 → [根因] → [对抗] → 规则生成 → DSM 发包校验
export function buildReleaseSteps(selection) {
  const out = [];
  const short = (cve) => String(cve).replace(/^CVE-/i, '');
  for (const item of (selection || [])) {
    const cve = String(item.cve || '').trim();
    if (!cve) continue;
    const lane = 'cve-' + short(cve);
    const base = { lane, cve, optional: false, status: 'todo', artifacts: [] };
    const hasPcap = !!item.hasPcap;
    const pcapStep = {
      ...base, key: 'pcap_' + short(cve),
      name: `素材 · ${cve}（${hasPcap ? '复用真实流量' : '造包'}）`,
      skill: 'vul-verify', gate: false,
      artifact: hasPcap ? 'attack.pcap（复用）+ 流量说明' : 'attack.pcap/benign.pcap（按根因与对抗结论合成）+ 说明',
    };

    // 顺序（用户定 2026-11-25）：
    //   已有真实流量：素材(复用校验) → [根因] → [对抗] → 规则 → DSM
    //   需造包：      [根因] → [对抗] → 造包 → 规则 → DSM
    //   需造包但没勾分析：造包 → 规则 → DSM
    if (hasPcap) out.push(pcapStep);
    if (item.rootcause) {
      out.push({ ...base, key: 'rc_' + short(cve), name: `根因分析 · ${cve}`, skill: 'ds-dpi-rule-create', gate: false, artifact: '根因分析.md（含字节级 DPI 候选特征）' });
    }
    if (item.adversarial) {
      out.push({ ...base, key: 'adv_' + short(cve), name: `误报漏报对抗 · ${cve}`, skill: '误报漏报分析', gate: false, artifact: '误报漏报对抗分析.md（含量化节 + 需要的测试包清单）' });
    }
    if (!hasPcap) out.push(pcapStep);
    out.push({ ...base, key: 'rule_' + short(cve), name: `规则生成 · ${cve}`, skill: 'ds-dpi-rule-create', gate: false, artifact: '<CVE>.rulexml + 规则说明' });
    // DSM 发包校验不在泳道里做（用户 2026-11-25：逐条做冗余）→ 汇总步 rel_verify_all 批量统一做
  }
  return out;
}
