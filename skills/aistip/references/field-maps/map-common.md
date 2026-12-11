# Product language → fields ($type)

From CLI `help common` description column (+ sample-search where extra).
When the user speaks Chinese product language, match **描述** then use **字段** in `-q`.

| 描述 (user language) | 字段 (query field) | 方式 | 示例 |
|------------------------|-------------------|------|------|
| 使用最后分析日期搜索 | `analysis.date` | 范围搜索 | `analysis.date="2026/06/30 00:00:00-2026/06/30 23:59:59"` |
| 使用亚信扫描器分类置信度搜索 | `analysis.md_confidence` | 精确搜索 | `analysis.md_confidence="A"` |
| 使用亚信扫描器分类结果搜索 | `analysis.md_result` | 模糊搜索 | `analysis.md_result="Malware.PDF.Agent"` |
| 使用文件类型描述搜索 | `filetype_desc` | 模糊搜索 | `filetype_desc="PDF"` |
| 使用恶意软件分类类别搜索 | `malware.cate` | 模糊搜索 | `malware.cate="malware"` |
| 使用恶意软件家族搜索 | `malware.family` | 模糊搜索 | `malware.family="agent"` |
| 使用MD5哈希搜索 | `md5` | 精确搜索 | `md5="799edb0917f9b5b7c9fb8c6d9116d65e"` |
| 使用SHA1哈希搜索 | `sha1` | 精确搜索 | `sha1="b031016c0978e927319c07f94ebba3c2a7be89da"` |
| 使用SHA256哈希搜索 | `sha256` | 精确搜索 | `sha256="d9a95a6234c1273c48afba108add2651aea6c421379260060f67f4b808fd4968"` |
| 使用文件大小搜索 | `size` | 范围搜索 | `size="1000-50000000"` |
| 使用文档采集时间搜索 | `timestamp` | 范围搜索 | `timestamp="2026/06/30 00:00:00-2026/06/30 23:59:59"` |

Count: 11
