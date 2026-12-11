# Type-specific fields: common

Source: authoring `syntax/common.json` (latest index, 2026-08-04).
Query token = table **Field**; ES mapping is backend only (do not put ES path in `-q` unless example shows it).

## Index: `common_latest_index`

| Field | Search kind | Example | ES (info) |
|-------|-------------|---------|-----------|
| `filetype_desc` | 模糊搜索 | `filetype_desc="PDF"` | fileinfo.vt_filetype.type_desc=match_phrase |
| `size` | 范围搜索 | `size="1000-50000000"` | fileinfo.size=range |
| `timestamp` | 范围搜索 | `timestamp="2026/06/30 00:00:00-2026/06/30 23:59:59"` | @timestamp=range |

