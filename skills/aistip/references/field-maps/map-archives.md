# Product language → fields ($type)

From CLI `help archives` description column (+ sample-search where extra).
When the user speaks Chinese product language, match **描述** then use **字段** in `-q`.

| 描述 (user language) | 字段 (query field) | 方式 | 示例 |
|------------------------|-------------------|------|------|
| 使用最后分析日期搜索 | `analysis.date` | 范围搜索 | `analysis.date="2026/07/01 00:00:00-2026/07/01 23:59:59"` |
| 使用亚信扫描器分类置信度搜索 | `analysis.md_confidence` | 精确搜索 | `analysis.md_confidence="A"` |
| 使用亚信扫描器分类结果搜索 | `analysis.md_result` | 模糊搜索 | `analysis.md_result="Adware.Win32.Megasearch"` |
| 使用压缩包文件类型描述搜索 | `filetype_desc` | 模糊搜索 | `filetype_desc="ZIP"` |
| 使用恶意软件分类类别搜索 | `malware.cate` | 模糊搜索 | `malware.cate="adware"` |
| 使用恶意软件家族搜索 | `malware.family` | 模糊搜索 | `malware.family="megasearch"` |
| 使用MD5哈希搜索 | `md5` | 精确搜索 | `md5="cdce9c7c77243915d752e0cb6f7358af"` |
| 使用SHA1哈希搜索 | `sha1` | 精确搜索 | `sha1="8e72553c293ea86d439faae4736e79693eacfa67"` |
| 使用SHA256哈希搜索 | `sha256` | 精确搜索 | `sha256="7561f621127f1f414efc31a7e4e403995f4e9b8c975c23c3425aa7c7e128826b"` |
| 使用文件大小搜索 | `size` | 范围搜索 | `size="1000-20000"` |
| 使用文档采集时间搜索 | `timestamp` | 范围搜索 | `timestamp="2026/07/01 00:00:00-2026/07/01 23:59:59"` |

Count: 11
