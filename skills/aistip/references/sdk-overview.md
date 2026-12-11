# SDK / product overview (self-contained)

Distilled for agents. No external docs required.

## Product

| Item | Value |
|------|--------|
| Name | AsiaInfo Security Threat Intelligence (TIP) |
| Portal | https://tip.asiainfo-sec.com/ |
| API base | `https://api.tip.asiainfo-sec.com:443` |
| Client | `aistip` CLI (Windows / Linux / macOS / ARM) |
| Version covered | 3.0.0 |

Personal API keys may lack module access until granted in the portal.

## Capabilities

1. **Sample upload** — zip of files for ingestion  
2. **Sample download** — by hash list or query language  
3. **Report download** — JSON reports by hash or query  
4. **ICP** — China ICP filing lookup by query  

## Auth

- Header `X-API-KEY: <key>`
- Header `X-Client-Version: 3.0.0` (HTTP clients)
- CLI stores key via `aistip init -k <key> ...`

## Breaking change (3.x) — flat ES `result_infos`

`analysis.results` / nested `engine_name`+`category` removed. Use **`analysis.result_infos`**.

Index is **Elasticsearch flat text**: category and engine are **one bound string**, not two independent clauses.

```text
# WRONG mental model (nested era) — “has BitDefender” AND “any engine malicious”
analysis.engine_name=BitDefender && analysis.category=malicious

# RIGHT — BitDefender’s own verdict is malicious
analysis.result_infos=malicious BitDefender

# RIGHT — two engines: each pair bound, then &&
analysis.result_infos=malicious huorong&&analysis.result_infos=undetected Tencent
```

Pattern form:  
`"{category} {engine_name} {result} {method} {engine_update} {engine_version_splits}"`  
Partial tokens match (e.g. `analysis.result_infos=BitDefender` = engine present).  
Full semantics: [query-operators.md](query-operators.md) § analysis.result_infos.

## Field name trap

Search/query field names are **not** always the same as report JSON paths used with `-fld`.

Example: search `analysis.result_infos` vs report field `last_analysis.results`.  
When unsure: download one full report, inspect keys, then set `-fld`.

## Resume behavior

CLI `-resume` defaults to **true**. After paging ends you may see “no sample report found”.  
Restart with `-r=false`.

## Platforms

Official binary names commonly:

- `aistip_windows_*.exe` → Windows  
- `aistip_linux_*`  
- `aistip_mac_*`  
- `aistip_arm_*`  

Optional CA file may be shipped as `tip_ca.pem` for TLS.
