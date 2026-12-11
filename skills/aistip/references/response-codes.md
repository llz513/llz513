# Response codes

| Code | Meaning |
|------|---------|
| 200 | Success |
| 394 | Token disabled |
| 395 | Token lacks module permission |
| 396 | Token exceeded max thread limit |
| 397 | Token query quota exhausted |
| 398 | Token expired |
| 399 | Token not registered |
| 400 | Bad / invalid request |
| 401 | Authentication required / API key not found (`invalid_api_key`) |
| 404 | Resource missing, or samples already fully downloaded |
| 500 | Server internal error |
| 503 | Server temporarily unavailable |
| 504 | Upstream proxy timeout |

## Agent handling

| Situation | Action |
|-----------|--------|
| 394–399 | Tell user to check portal key/grant/quota; do not retry blindly |
| 400 | Fix query/body/flags |
| 404 on download/report | Try `-r=false`, or accept empty result |
| CLI/HTTP `no sample report found` | Report missing for that hash; **still try download** — sample may exist without report |
| download zip OK + report empty | Tell user: 有样本、无 TIP 多引擎报告 |
| 500/503/504 | Retry with backoff; report if persistent |
| CLI `Type value invalid` while `help <type>` works | Likely 395-class module grant issue |
