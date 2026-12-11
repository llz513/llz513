# Common fields

## 12. Common fields

Probed on fix CLI. PASS/EMPTY=9, REJECT=2, NO_GRANT=0.

| Field | Status | Verified example |
|-------|--------|------------------|
| `analysis.md_confidence` | PASS | `analysis.md_confidence="A"` |
| `analysis.md_result` | PASS | `analysis.md_result="Malware.PDF.Agent"` |
| `filetype_desc` | PASS | `filetype_desc="PDF"` |
| `malware.cate` | PASS | `malware.cate="malware"` |
| `malware.family` | PASS | `malware.family="agent"` |
| `md5` | PASS | `md5="799edb0917f9b5b7c9fb8c6d9116d65e"` |
| `sha1` | PASS | `sha1="b031016c0978e927319c07f94ebba3c2a7be89da"` |
| `sha256` | PASS | `sha256="d9a95a6234c1273c48afba108add2651aea6c421379260060f67f4b808fd4968"` |
| `size` | PASS | `size="1000-50000000"` |

### Help examples still REJECT (do not teach as-is)

| Field | Help example |
|-------|--------------|
| `analysis.date` | `analysis.date="2026/06/30 00:00:00-2026/06/30 23:59:59"` |
| `timestamp` | `timestamp="2026/06/30 00:00:00-2026/06/30 23:59:59"` |

