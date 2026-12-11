# Archives fields

## 11. Archives fields

Probed on fix CLI. PASS/EMPTY=9, REJECT=2, NO_GRANT=0.

| Field | Status | Verified example |
|-------|--------|------------------|
| `analysis.md_confidence` | PASS | `analysis.md_confidence="A"` |
| `analysis.md_result` | PASS | `analysis.md_result="Adware.Win32.Megasearch"` |
| `filetype_desc` | PASS | `filetype_desc="ZIP"` |
| `malware.cate` | PASS | `malware.cate="adware"` |
| `malware.family` | PASS | `malware.family="megasearch"` |
| `md5` | PASS | `md5="cdce9c7c77243915d752e0cb6f7358af"` |
| `sha1` | PASS | `sha1="8e72553c293ea86d439faae4736e79693eacfa67"` |
| `sha256` | PASS | `sha256="7561f621127f1f414efc31a7e4e403995f4e9b8c975c23c3425aa7c7e128826b"` |
| `size` | PASS | `size="1000-20000"` |

### Help examples still REJECT (do not teach as-is)

| Field | Help example |
|-------|--------------|
| `analysis.date` | `analysis.date="2026/07/01 00:00:00-2026/07/01 23:59:59"` |
| `timestamp` | `timestamp="2026/07/01 00:00:00-2026/07/01 23:59:59"` |

