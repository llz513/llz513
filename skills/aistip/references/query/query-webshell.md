# Webshell fields (`-t webshell`)

Live-verified after module grant (2026-07-21) with fix CLI 3.0.0.

## Live `-hc=true` samples

| Query | Kind | report_count (example run) |
|-------|------|------------------------------|
| `filetype="php"` | HC_TOTAL | ~128075 |
| `analysis.md_result="webshell"` | HC_TOTAL | ~377308 |
| `filetype="php"&&analysis.md_result="webshell"` | HC_TOTAL | ~128075 |
| `size="100-5000"` | HC_TOTAL | ~98913 |

Counts change over time; always re-run `-hc` for current totals.

## Help field examples

| Field | Example |
|-------|---------|
| `filetype` | `filetype="php"` |
| `size` | `size="100-5000"` |
| `sha1` / `sha256` / `md5` | hash exact match |
| `analysis.md_ml_confidence` | `analysis.md_ml_confidence="A"` |
| `analysis.md_ml_result` | `analysis.md_ml_result="Malware"` |
| `analysis.md_result` | `analysis.md_result="webshell"` |
| `analysis.md_yara_confidence` | `analysis.md_yara_confidence="A"` |
| `analysis.md_yara_result` | `analysis.md_yara_result="Greyware"` |

## Commands (`-q` last)

```text
aistip report -hc=true -r=false -t webshell -q 'filetype="php"'
aistip report -hc=true -r=false -t webshell -q 'analysis.md_result="webshell"'
aistip report -hc=true -r=false -t webshell -q 'filetype="php"&&analysis.md_result="webshell"'
aistip download -r=false -t webshell -c 1 -o tmp/downloads -p infected -q 'filetype="php"'
```

## Notes

- **Report/hit-count works** when the key has webshell module grant.
- **Sample download** may still return `no virus sample found` / empty for some queries even when report hits exist (cold storage / sample availability). Prefer `-hc` first; if download is empty, try another query or tell the user samples are not on disk for that hit set.
- If you still see `unsupported type webshell`, the key/CLI build lacks the module — explain once, do not retry-loop.
