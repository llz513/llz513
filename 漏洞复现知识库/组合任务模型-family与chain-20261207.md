# 组合任务模型：同源缺陷族（family）与漏洞链（chain）—— 设计与实现

> 2026-12-07 落地。起因：Edimax BR-6288ACL 同日披露 5 条 `/goform/*` 命令注入
> （CVE-2026-145771/145770/145769/145768/145767），属同源缺陷族；
> GeoServer CVE-2026-129242 属典型漏洞链（5 环）。
> 原模型一个任务一个 CVE，会产出 5 个任务、5 套环境、5 条几乎相同的规则 —— 不对。

## 一、核心设计

**链路/步骤完全不变**（judge → route → dpi_deploy → dpi/scan 泳道 → article → subscribe），
只在任务对象上加一个 `relation` 属性，产物层与展示层分化：

| 维度 | single（默认） | family 同源缺陷族 | chain 漏洞链 |
|---|---|---|---|
| 研判 | 1 条 verdict | N 条独立 verdict（verdict.family.members） | 1 条 verdict + 环级结构 |
| 环境 | 1 套 | **1 套覆盖 N 条** | 1 套，按环依次跑 |
| 规则 | 1 条 | **1 条规则族**（多 handler × 多参数分支） | 可覆盖环合成规则，逐环回放 |
| 覆盖登记 | 1 → 1 | **N → 1**（同一规则号） | 1 → 1 |
| P0 应急 | 1 任务 | 1 任务（任一 CVE 触发整族起） | 1 任务 |

### status.json 新增字段

```json
{
  "relation": "family",
  "cves": ["CVE-2026-145771", "..."],
  "family": {
    "product": "Edimax BR-6288ACL（固件 ≤1.12）",
    "cwe": "CWE-78 OS 命令注入",
    "entries": [{ "cve": "...", "handler": "formWlbasic5G→wlgetHiddenSSIDinfo5g", "param": "repeaterSSID" }]
  }
}
```

```json
{
  "relation": "chain",
  "cves": ["CVE-2026-129242"],
  "chainMeta": {
    "rings": [{ "seq": 1, "role": "匿名 WFS 泄露 remember-me 密钥", "judge": "不可覆盖（信息泄露无强标记）" }]
  }
}
```

## 二、实现点（4 个文件）

1. **`server.mjs createTask`**：extra.relation/cves/family/chainMeta 写入 job；
   标题自动补 `等 N 条（同源缺陷族）` / `（漏洞链·N 环）`。
2. **`server.mjs /start2`**：接 `relation` + `cves`（逗号分隔）+ 可选 `family`/`chainmeta` JSON；
   family 校验 ≥2 个编号；缺省时自动按 cves 生成空 entries，由研判步补全。
3. **`engine/worker.mjs relationBlock`**：派单 prompt 注入「组合任务关系」块 ——
   族/链硬规则（单独研判、1 环境 1 规则族、判据逐参数验证、无强标记不硬凑）+
   按步骤 key 特化（judge/deploy/rulegen/article 各有专属要求）。
   研判步可通过 result.json 的 `family_entries` / `chain_rings` 回写元数据。
4. **`engine/scheduler.mjs mergeResult`**：把 `family_entries`/`chain_rings` 合并回 status.json
   （byCve 合并，worker 补全的 handler/param 不丢）。

## 三、前端（3 处）

1. **启动页**：应急模块编号旁加「任务形态」下拉（单个/缺陷族/漏洞链），
   选族时出现「族内全部编号」输入框 + 规则提示；chain 只填主编号。
2. **看板**：lane 卡 `🧬×5` / `⛓` 徽标；列表模式 `🧬 缺陷族×N` / `⛓ 漏洞链`。
3. **详情页**：标题下渲染清单表 ——
   family：CVE / 入口 handler / 注入参数 / 研判 / 规则覆盖（五列，金色）；
   chain：环号 / 攻击动作 / 可覆盖性（不可覆盖红色、可覆盖绿色，紫色）。

## 四、family 硬规则（写进 worker prompt，全程生效）

1. 每条 CVE **单独研判、单独落表**（严禁按厂商合并）。
2. 环境只部署一套，全部 CVE 共用；复现逐个 handler 各发一次，attack pcap 可合抓。
3. **DPI 判据每个参数/入口单独验证** —— 验通 A 参数的判据不得推广到 B 参数
   （不同 handler 的参数解析可能不同，如 `iwpriv wlan0` vs `/bin/rftest_old.sh` 的 sink 完全不同）。
4. 产出一条规则族（一个规则号，多分支），禁止出 N 条重复规则；扫描按固件版本一条。
5. 覆盖登记全部 CVE 写同一个规则号（N→1）。

## 五、chain 硬规则

1. 每环独立判可覆盖性；**无强标记的环直接声明不可覆盖，不硬凑判据**。
2. 判据取结构性不变量/绕过标记，不取管理面接口路径。
3. 可覆盖的环合成一条规则（或每环一条），验证必须逐环回放。

## 六、首个实例验证（CVE-2026-145771 族任务，2026-12-07）

- 任务：`应急漏洞响应开发/CVE-2026-145771_20261207-115250-p7ay`
- 研判步产出 `verdict.json` 含 `family.family_id = edimax-br6288acl-goform-cmdi`，
  `members[5]` 每条带 `endpoint / param / sink / coverage / vp_addable / priority / priority_score`，
  `rule_shape_suggestion = 1 条 DPI 族规则 + 5 个 URI/参数判据分支（不建议拆 5 条）`。
- 研判结论：5 条均 P1 / 未覆盖 / **DPI 可增补** / 扫描不可增补（网络设备口径）。
- route 自动决策：仅虚拟补丁（autoDecide）。
- chain 实例（CVE-2026-129242 5 环）元数据与环表渲染验证通过（已停止，不重跑）。

## 七、待办

1. 覆盖登记自动化：article/发版步把 N 个 CVE × 1 规则号写进增补表（当前靠 prompt 约束 + 人工）。
2. chain 的环级回放状态展示（当前环表只显示静态可覆盖性判定）。
3. 族任务 verdict 落主清单时按 members 逐条写（verdict.json 是单一对象 + family.members，
   kev-fullscore-daily 的 D3 写表逻辑需要按 members 展开）。
