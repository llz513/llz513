# Product language → fields ($type)

From CLI `help script` description column (+ sample-search where extra).
When the user speaks Chinese product language, match **描述** then use **字段** in `-q`.

| 描述 (user language) | 字段 (query field) | 方式 | 示例 |
|------------------------|-------------------|------|------|
| 使用最后分析日期搜索 | `analysis.date` | 范围搜索 | `analysis.date="2026/07/01 00:00:00-2026/07/01 23:59:59"` |
| 使用亚信扫描器分类置信度搜索 | `analysis.md_confidence` | 精确搜索 | `analysis.md_confidence="A"` |
| 使用亚信扫描器分类结果搜索 | `analysis.md_result` | 模糊搜索 | `analysis.md_result="Trojan.HTML.Ramnit"` |
| 使用文件类型描述搜索 | `filetype_desc` | 模糊搜索 | `filetype_desc="HTML"` |
| 使用恶意软件分类类别搜索 | `malware.cate` | 模糊搜索 | `malware.cate="trojan"` |
| 使用恶意软件家族搜索 | `malware.family` | 模糊搜索 | `malware.family="ramnit"` |
| 使用MD5哈希搜索 | `md5` | 精确搜索 | `md5="3f1568f7d63e6a6ef75daddc32219973"` |
| 使用SHA1哈希搜索 | `sha1` | 精确搜索 | `sha1="e7fe164a2e2d52907db1df8754a3e0c35d2d1a66"` |
| 使用SHA256哈希搜索 | `sha256` | 精确搜索 | `sha256="eaeb33407e812209aac58bd6bf3f681472ffe6badea4080b406b04df2fa955ce"` |
| 使用文件大小搜索 | `size` | 范围搜索 | `size="1000-50000000"` |
| 使用文档采集时间搜索 | `timestamp` | 范围搜索 | `timestamp="2026/07/01 00:00:00-2026/07/01 23:59:59"` |

Count: 11
