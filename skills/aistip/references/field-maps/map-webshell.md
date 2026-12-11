# Product language → fields ($type)

From CLI `help webshell` description column (+ sample-search where extra).
When the user speaks Chinese product language, match **描述** then use **字段** in `-q`.

| 描述 (user language) | 字段 (query field) | 方式 | 示例 |
|------------------------|-------------------|------|------|
| 使用亚信扫描器机器学习分类置信度搜索 | `analysis.md_ml_confidence` | 精确搜索 | `analysis.md_ml_confidence="A"` |
| 使用亚信扫描器机器学习分类结果搜索 | `analysis.md_ml_result` | 模糊搜索 | `analysis.md_ml_result="Malware"` |
| 使用亚信扫描器分类结果搜索 | `analysis.md_result` | 模糊搜索 | `analysis.md_result="webshell"` |
| 使用亚信扫描器YARA分类置信度搜索 | `analysis.md_yara_confidence` | 精确搜索 | `analysis.md_yara_confidence="A"` |
| 使用亚信扫描器YARA分类结果搜索 | `analysis.md_yara_result` | 模糊搜索 | `analysis.md_yara_result="Greyware"` |
| 使用文件类型搜索 | `filetype` | 模糊搜索 | `filetype="php"` |
| 使用MD5哈希搜索 | `md5` | 精确搜索 | `md5="c308f75c6a5a43e3ab81af7d0fc4fd82"` |
| 使用SHA1哈希搜索 | `sha1` | 精确搜索 | `sha1="243a6f36ddef7dabc4d6cae04a3217a9b4f73b45"` |
| 使用SHA256哈希搜索 | `sha256` | 精确搜索 | `sha256="5294adddd605dc2ece6fe91f6ec935b722fb622d1f5264ba3c9f3259fa01bfd6"` |
| 使用文件大小搜索 | `size` | 范围搜索 | `size="100-5000"` |

Count: 10
