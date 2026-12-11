# CLI flag order, quoting, and `&&` (verified 2026-07-21)

Use the **resolved** CLI path from preflight (`AISTIP_BIN`, PATH, or `./bin/<platform>/…`).  
Below, `<cli>` means that path — not a guessed name.

## Preferred query style (product / dev team)

| Rule | Do | Avoid |
|------|-----|--------|
| Join ops | `a&&b` **no spaces** around `&&` / `\|\|` | `a && b` when values are unquoted |
| Multi-word values | `analysis.result_infos=malicious Huorong` | required only if you use spaced `&&` + trailing flags |
| Outer quotes | one string: `-q "…"` | splitting query across argv |
| `-hc` | works after `-q` when query is compact | trailing `-hc` after **spaced** `&&` + inner `"` |

### Canonical (dev team shape)

```text
<cli> report -t pe -q "analysis.result_infos=malicious Huorong&&analysis.result_infos=undetected Tencent" -hc -r=false
```

Examples once path is known:

```text
C:\tools\aistip.exe report -t pe -q "analysis.result_infos=malicious Huorong&&analysis.result_infos=undetected Tencent" -hc -r=false
./bin/linux/aistip report -t pe -q "analysis.result_infos=malicious Huorong&&analysis.result_infos=undetected Tencent" -hc -r=false
```

**Live:** returns hit-count mode (`数据总量获取`), not a 10-row download.

### Templates

```text
<cli> report -t <type> -q "<compact-query>" -hc -r=false
<cli> report -hc=true -r=false -t <type> -q "<compact-query>"
<cli> report -r=false -t <type> -c 1 -o <outdir> -q "<compact-query>"
```

Compact = `key=value&&key2=value two` with **no spaces around `&&`**.

## When trailing flags still break

Spaced `&&` and/or inner quotes:

```text
analysis.result_infos="malicious Huorong" && analysis.result_infos="undetected Tencent"
```

→ flags after `-q` may drop. Fix: compact form, or put all flags **before** `-q`.

## Log reading

| Log | Meaning |
|-----|---------|
| `数据总量获取` | true `-hc` |
| `分 N 批下载` + count 10 | default download batch |
| `saved to report_….json` | `-o` lost (cwd) |
| `saved to D:\dir\report_….json` | `-o` OK |

## Agent rules

1. Default **compact** queries.  
2. Prefer flags before `-q` when unsure.  
3. One shell argument for `-q`.  
4. Confirm outdir appears in success path after download.
