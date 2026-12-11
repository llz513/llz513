# Type-specific fields: webshell

Source: authoring `syntax/webshell.json` (latest index, 2026-08-04).
Query token = table **Field**; ES mapping is backend only (do not put ES path in `-q` unless example shows it).

## Index: `webshell_latest_index`

| Field | Search kind | Example | ES (info) |
|-------|-------------|---------|-----------|
| `analysis.md_ml_confidence` | 精确搜索 | `analysis.md_ml_confidence="A"` | pop_threat_class.md_info.ml_confidence=term |
| `analysis.md_ml_result` | 模糊搜索 | `analysis.md_ml_result="Malware"` | pop_threat_class.md_info.ml_result=match_phrase |
| `analysis.md_yara_confidence` | 精确搜索 | `analysis.md_yara_confidence="A"` | pop_threat_class.md_info.yara_confidence=term |
| `analysis.md_yara_result` | 模糊搜索 | `analysis.md_yara_result="Greyware"` | pop_threat_class.md_info.yara_result=match_phrase |
| `filetype` | 模糊搜索 | `filetype="php"` | fileinfo.vt_filetype.type_desc=match_phrase |
| `size` | 范围搜索 | `size="100-5000"` | fileinfo.size=range |

