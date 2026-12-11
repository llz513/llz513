// engine/canon.mjs — 产物展示规范化（2026-12-01 从 scheduler.mjs 抽出，scheduler 与回填脚本共用）
// 问题：LLM 每次写 result.json 的 artifacts 名称/数量都不稳定
// （scan_script 出现过「vuls.py（Linux）/扫描脚本-linux/Linux扫描脚本」三种命名）。
// 方案：合并/回填时按「步骤专属规则 + 通用规则」统一映射成规范名并按固定权重排序。

// ---- 产物展示规范化（2026-12-01）----
// 问题：LLM 每次写 result.json 的 artifacts 名称/数量都不稳定
// （scan_script 出现过「vuls.py（Linux）/扫描脚本-linux/Linux扫描脚本」三种命名），
// 过程文件（SHA256SUMS/tip_raw/outline/probe）也时常混进展示层。
// 方案：合并时按「步骤专属规则 + 通用规则」把产物统一映射成规范名并按固定权重排序，
// LLM 起什么名都收敛成同一套显示；未命中的保留原名排在最后。
const CANON_STEP = {
  judge: [
    [/tip.{0,4}raw|tip.{0,2}原始/i, 'TIP原始回包', 90],
    [/intel\.json|情报/i, '情报底稿', 80],
    [/outline|提纲/i, '报告提纲', 70],
    [/研判|judge|report/i, '研判报告', 10],
  ],
  dpi_deploy: [
    // 2026-12-02：终端取证标准对齐 AVE-2026-120741 —— 展示名固定「终端PoC取证」「服务端日志取证」
    [/term[-_ ]?poc|终端.*(poc|对照|双侧)|poc.*终端|terminal.*poc/i, '终端PoC取证', 5],
    [/term[-_ ].*log|终端.*(日志|server|log)|服务端日志|idp.*log|容器.*日志/i, '服务端日志取证', 6],
    [/终端|terminal/i, '终端截图', 7],
    [/浏览器.*(漏洞|vuln)/i, '浏览器验证（漏洞版）', 8],
    [/浏览器.*(修复|fixed)/i, '浏览器验证（修复版）', 9],
    [/实况记录|transcript/i, '终端实况记录', 9],
    [/复测指令/i, '复测指令', 10],
    [/复现文档|复现报告/i, '复现文档', 20],
    // 2026-12-04 安全审计：attack_root.pcap 会被下面的 attack.*\.pcap 一起吞成「攻击流量」，
    // 但契约（contract.mjs）明确要求「完整攻击链」与「漏洞核心触发点」两份语义不同的 pcap，
    // 前端展示两份同名会让人分不清。专属规则必须排在泛化规则之前（优先级数值更小）。
    [/attack[_-]?root.*\.pcap|核心触发|root cause.*pcap/i, '核心触发流量', 25],
    [/attack.*\.pcap|攻击流量/i, '攻击流量', 30],
    [/fixed.*\.pcap|修复.{0,3}流量|修复版对照/i, '修复版流量', 40],
    [/benign.*\.pcap|良性流量|误报对照/i, '良性流量', 50],
    [/dpi特征|特征文档/i, 'DPI特征', 60],
    [/poc.*\.py|复现脚本|攻击脚本/i, '复现脚本', 70],
  ],
  traffic: [
    [/attack[_-]?root.*\.pcap|核心触发/i, '核心触发流量', 8],
    [/attack.*\.pcap|攻击流量/i, '攻击流量', 10],
    [/fixed.*\.pcap|修复.{0,3}流量/i, '修复版流量', 20],
    [/流量说明|summary.*\.md|pcap摘要/i, '流量说明', 30],
  ],
  dpi_rulegen: [[/根因/i, '根因分析', 10]],
  dpi_rootcause: [[/根因/i, '根因分析', 10]],
  dpi_adversarial: [[/对抗|adversarial/i, '对抗分析', 10]],
  // 2026-12-03 方案 A：对抗分析 + 规则生成 + 本地校验 合并为 dpi_rulecreate
  dpi_rulecreate: [
    [/误报漏报|对抗分析|adversarial/i, '误报漏报对抗分析', 10],
    [/规则说明/i, '规则说明', 20],
    [/验证报告/i, '验证报告（本地校验）', 25],
    [/\.rulexml$|规则xml|平台.*\.xml$|identifier/i, '规则XML', 30],
    [/attack.*\.pcap|攻击.*包|攻击抓包/i, '攻击流量包', 40],
    [/benign.*\.pcap|良性.*包|合法.*包|合法抓包/i, '良性流量包', 50],
  ],
  dpi_create: [
    [/\.rulexml$|规则xml|平台.*\.xml$|identifier/i, '规则XML', 10],
    [/规则说明/i, '规则说明', 20],
    [/attack.*\.pcap|攻击.*包|攻击抓包/i, '攻击流量包', 30],
    [/benign.*\.pcap|良性.*包|合法.*包|合法抓包/i, '良性流量包', 40],
    [/near|近似/i, '近似流量包', 50],
  ],
  dpi_ruleverify: [
    [/验证报告|验证结论|验证结果|DSM/i, 'DSM验证报告', 10],
    [/导入记录|导入复核/i, '导入记录', 20],
    [/规则开启|rule_open/i, '规则开启图', 30],
    [/事件列表|payload_logs_list/i, '事件列表', 40],
    [/事件数据|事件详情|payload_log_data/i, '事件数据', 50],
    [/合成图|payload_composite/i, '发包合成图', 60],
  ],
  // 2026-12-02 三步合一（编写扫描脚本及环境验证）
  scan_build: [
    [/版本提取|锚点/i, '版本提取逻辑', 10],
    [/实况记录|transcript/i, '终端实况记录', 15],
    [/vuls\.py/i, null, 0],
    [/自测记录/i, '自测记录', 20],
    [/linux.*\.png|linux.*截图/i, 'Linux自测截图', 30],
    [/win.*\.png|windows.*截图/i, 'Windows自测截图', 40],
  ],  scan_deploy: [[/部署记录/i, '部署记录', 10]],
  scan_extract: [[/版本提取|锚点/i, '版本提取逻辑', 10]],
  scan_script: [
    [/vuls\.py/i, null, 0],   // 占位：平台名在 canonName 里按路径细分
    [/自测记录/i, '自测记录', 30],
    [/linux.*selftest|linux.*自测/i, 'Linux自测截图', 40],
    [/win.*selftest|windows.*自测/i, 'Windows自测截图', 50],
  ],
  scan_envverify: [
    [/验证记录|验证报告/i, '验证记录', 10],
    [/linux.*\.png|linux.*截图/i, 'Linux验证截图', 20],
    [/win.*\.png|windows.*截图/i, 'Windows验证截图', 30],
  ],
  article: [
    [/发群|群发文字|公司圈/i, '发群文字', 30],
    [/飞书|docx|链接|url/i, '飞书文档', 20],
    [/文章|article/i, '应急文章', 10],
  ],
  subscribe: [
    [/编辑页|草稿/i, '订阅号草稿', 10],
    [/发布|发送|publish/i, '发布截图', 20],
  ],
};
const CANON_GENERIC = [
  [/sha256sums/i, '校验清单', 900],
  [/\.rulexml$/i, '规则XML', 100],
  [/vuls\.py/i, null, 0],
  [/自测记录/i, '自测记录', 100],
  [/部署记录/i, '部署记录', 100],
  [/版本提取/i, '版本提取逻辑', 100],
  [/验证报告|验证记录/i, '验证报告', 100],
  [/根因分析/i, '根因分析', 100],
  [/对抗分析/i, '对抗分析', 100],
  [/发群|群发文字/i, '发群文字', 100],
  [/应急文章|漏洞文章/i, '应急文章', 100],
  [/订阅号/i, '订阅号草稿', 100],
  [/\.pcap$/i, '流量包', 500],
  [/\.(png|jpe?g)$/i, '截图', 600],
];
export function canonName(stepKey, a) {
  if (!a || typeof a !== 'object') return 9999;
  if (a.type === 'link' || /^https?:\/\//i.test(String(a.path || ''))) return 50;   // 链接类保持原名，排前面
  const hay = (String(a.name || '') + ' / ' + String(a.path || '')).toLowerCase();
  const rules = (CANON_STEP[stepKey] || []).concat(CANON_GENERIC);
  for (const [re, name, w] of rules) {
    if (!re.test(hay)) continue;
    if (name === null) {
      // vuls.py 按路径分平台
      a.name = /windows/.test(hay) ? 'vuls.py（Windows）' : (/linux/.test(hay) ? 'vuls.py（Linux）' : 'vuls.py');
      return 10;
    }
    a.name = name;
    return w;
  }
  return 9999;
}
export function canonArtifacts(stepKey, arts) {
  (arts || []).forEach((a, i) => { a.__w = canonName(stepKey, a) * 10000 + i; });
  (arts || []).sort((x, y) => (x.__w || 0) - (y.__w || 0));
  for (const a of arts || []) delete a.__w;
  return arts;
}
