# Type-specific fields: icp

Source: authoring `syntax/icp.json` (latest index, 2026-08-04).
Query token = table **Field**; ES mapping is backend only (do not put ES path in `-q` unless example shows it).

## Index: `icp_latest_index`

| Field | Search kind | Example | ES (info) |
|-------|-------------|---------|-----------|
| `domain` | 精确搜索 | `domain="www.example.com"` | domain.keyword=term, home_site.keyword=term |
| `domain.contains` | 模糊搜索 | `domain.contains="example"` | domain=match_phrase, home_site=match_phrase |
| `domain.suffix` | 精确搜索 | `domain.suffix="example.com"` | domain.suffix=term |
| `main_licence` | 精确搜索 | `main_licence="沪ICP备xxxxxxxx号"` | main_licence=term |
| `service_licence` | 精确搜索 | `service_licence="沪ICP备xxxxxxxx号-1"` | service_licence=term |
| `unit_name` | 模糊搜索 | `unit_name="公司"` | unit_name=match_phrase |

