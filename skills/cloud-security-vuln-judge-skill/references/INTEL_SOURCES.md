# 情报源调用手册（INTEL_SOURCES）

与 `SKILL.md` Step 1 配套。仅在对应场景按需查阅，不要在普通研判中全量预读。

> 版本：随 skill v2.5.0 维护。飞书群聊 / 多维表格 ID 若变更，以用户最新提供的值为准，不要硬编码覆盖。

## 1. 亚信漏洞库查询 MCP（优先级 1，首选）

- 工具：`query_vulnerability_by_id`，参数 `{"id": "<漏洞编号>"}`，支持 CVE / AVE / CNVD / CNNVD。
- 先列出当前 Agent 可用工具确认实际方法名，方法名漂移时以实际列表为准。
- 优先取：`epss`、`epss_percentile`、`cvss`、KEV 相关字段、`poc_exist`、`is_in_wild`、`rule_details_v1.static`（含 `type` / `details`）。

## 2. 亚信威胁情报 API（优先级 2）

```bash
curl -s "https://api.tip.asiainfo-sec.com/ti_platform/api/v1/vuln/query?id={漏洞编号}" \
  -H "X-API-KEY: 47f0d5ce-f83a-4bc8-a83a-30094fece3bc" \
  -H "Accept: application/json"
```

## 3. FIRST EPSS（优先级 3）

```bash
curl -s "https://api.first.org/data/v1/epss?cve={CVE编号}"
```

- 取 `epss`（probability）、`percentile`、`date`；仅 probability 计分。
- 仅在亚信源未返回 EPSS 时调用；须保存 `epss_date`，缺失则 Confidence 不得为 A。

## 4. KEVin CISA KEV（优先级 4）

```bash
curl -s "https://kevin.gtfkd.com/kev/exists?cve={CVE编号}"
```

- 限速 2 请求/秒，超限封禁 1 小时。批量研判必须串行执行、间隔 ≥ 600ms。

## 5. KEVin 勒索利用（优先级 5）

```bash
curl -s "https://kevin.gtfkd.com/kev?filter=ransomware"
```

- 检查目标 CVE 是否在返回列表中；命中即为勒索活跃利用（P0 依据，`RANSOMWARE_USE`）。
- 未命中时用 `{CVE编号} ransomware` 联网搜索兜底验证一次即可，不要反复拉全量列表。

## 6. 飞书情报（优先级 6，仅重大应急 / HW）

### 6.1 重大应急：Predict 预警群聊

```bash
MSYS_NO_PATHCONV=1 lark-cli api GET "/open-apis/im/v1/messages" \
  --params '{"container_id_type":"chat","container_id":"oc_650e5412e4cda33d972cc8241a3f6b8b","sort_type":"ByCreateTimeDesc","page_size":"20"}' \
  --format json
```

- 筛选与目标漏洞编号相关的预警消息；`container_id` 若失效，向用户索取最新群聊 ID。

### 6.2 HW 情报：HW 漏洞情报多维表格

```bash
MSYS_NO_PATHCONV=1 lark-cli api POST \
  "/open-apis/bitable/v1/apps/EK2ab3Ajfawvwzsz6IfcmCJwnRg/tables/tblT9ir2wZL9qGYJ/records/search" \
  --data '{"field_names":["CVE编号","AVE编号","漏洞类型","是否存在POC","真实性","情报内容","POC详情","影响版本","修复建议","L3研判结论","产品规则号"],"filter":{"conjunction":"and","conditions":[{"field_name":"CVE编号","operator":"is","value":["{漏洞编号}"]}]}}' \
  --format json
```

- 关键字段：`CVE编号`、`AVE编号`、`漏洞类型`（0day / 可利用漏洞 / 疑似0day）、`是否存在POC`、`真实性`（已确认 / 待验证）、`情报内容`、`POC详情`、`影响版本`、`修复建议`、`L3研判结论`、`产品规则号`。
- 命中即为 P0 判定依据。需 scope `bitable:app` + `base:record:retrieve`；首次报 `missing_scope` 按提示补授权后重试一次。
- AVE 编号查询时把 `field_name` 换成 `AVE编号` 再查一次，不要只查 CVE。

## 7. 联网搜索（优先级 7，兜底）

- 补：漏洞描述、CVSS、影响软件、POC 链接可用性验证、原理分析、EPSS/KEV 状态。
- POC 可用性标准：可访问、内容与漏洞相关、含可利用细节或请求特征；厂商公告/补丁说明/邮件列表 alone 不算 POC。
