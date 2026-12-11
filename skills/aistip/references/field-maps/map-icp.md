# Product language → fields ($type)

From CLI `help icp` description column (+ sample-search where extra).
When the user speaks Chinese product language, match **描述** then use **字段** in `-q`.

| 描述 (user language) | 字段 (query field) | 方式 | 示例 |
|------------------------|-------------------|------|------|
| 使用完整域名搜索 | `domain` | 精确搜索 | `domain="www.example.com"` |
| 使用域名包含字符串搜索 | `domain.contains` | 模糊搜索 | `domain.contains="example"` |
| 使用域名后缀搜索 | `domain.suffix` | 精确搜索 | `domain.suffix="example.com"` |
| 使用主体备案号搜索 | `main_licence` | 精确搜索 | `main_licence="沪ICP备xxxxxxxx号"` |
| 使用网站层级备案号搜索 | `service_licence` | 精确搜索 | `service_licence="沪ICP备xxxxxxxx号-1"` |
| 使用备案单位名称搜索 | `unit_name` | 模糊搜索 | `unit_name="公司"` |

Count: 6
