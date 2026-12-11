# Script fields

## 14. Script fields

Probed on fix CLI. PASS/EMPTY=9, REJECT=2, NO_GRANT=0.

| Field | Status | Verified example |
|-------|--------|------------------|
| `analysis.md_confidence` | PASS | `analysis.md_confidence="A"` |
| `analysis.md_result` | PASS | `analysis.md_result="Trojan.HTML.Ramnit"` |
| `filetype_desc` | PASS | `filetype_desc="HTML"` |
| `malware.cate` | PASS | `malware.cate="trojan"` |
| `malware.family` | PASS | `malware.family="ramnit"` |
| `md5` | PASS | `md5="3f1568f7d63e6a6ef75daddc32219973"` |
| `sha1` | PASS | `sha1="e7fe164a2e2d52907db1df8754a3e0c35d2d1a66"` |
| `sha256` | PASS | `sha256="eaeb33407e812209aac58bd6bf3f681472ffe6badea4080b406b04df2fa955ce"` |
| `size` | PASS | `size="1000-50000000"` |

### Help examples still REJECT (do not teach as-is)

| Field | Help example |
|-------|--------------|
| `analysis.date` | `analysis.date="2026/07/01 00:00:00-2026/07/01 23:59:59"` |
| `timestamp` | `timestamp="2026/07/01 00:00:00-2026/07/01 23:59:59"` |

