# Product language → fields ($type)

From CLI `help android` description column (+ sample-search where extra).
When the user speaks Chinese product language, match **描述** then use **字段** in `-q`.

| 描述 (user language) | 字段 (query field) | 方式 | 示例 |
|------------------------|-------------------|------|------|
| 使用最后分析日期搜索 | `analysis.date` | 范围搜索 | `analysis.date="2026/03/01 00:00:00-2026/03/31 23:59:59"` |
| 使用亚信扫描器分类置信度搜索 | `analysis.md_confidence` | 精确搜索 | `analysis.md_confidence="A"` |
| 使用亚信扫描器分类结果搜索 | `analysis.md_result` | 模糊搜索 | `analysis.md_result="Trojan"` |
| 使用Android Activities搜索 | `andro.activities` | 模糊搜索 | `andro.activities="LoginActivity"` |
| 使用Android依赖库搜索 | `andro.libraries` | 模糊搜索 | `andro.libraries="libnative-lib.so"` |
| 使用Android主入口Activity搜索 | `andro.main_activity` | 模糊搜索 | `andro.main_activity="MainActivity"` |
| 使用Android最低SDK版本搜索 | `andro.min_sdk` | 范围搜索 | `andro.min_sdk="16-34"` |
| 使用安卓包名搜索 | `andro.package` | 精确搜索 | `andro.package="com.secure.banking.app"` |
| 使用Android Providers搜索 | `andro.providers` | 模糊搜索 | `andro.providers="DataProvider"` |
| 使用Android Receivers搜索 | `andro.receivers` | 模糊搜索 | `andro.receivers="BootReceiver"` |
| 使用Android Services搜索 | `andro.services` | 模糊搜索 | `andro.services="UpdateService"` |
| 使用Android敏感字符串搜索 | `andro.strings` | 模糊搜索 | `andro.strings="https://"` |
| 使用Android目标SDK版本搜索 | `andro.target_sdk` | 范围搜索 | `andro.target_sdk="16-34"` |
| 使用Android版本号(version_code)搜索 | `andro.version_code` | 范围搜索 | `andro.version_code="1-999999"` |
| 使用Android版本名称(version_name)搜索 | `andro.version_name` | 模糊搜索 | `andro.version_name="1.0.2"` |
| 使用文件功能标签搜索 | `capabilities_tags` | 精确搜索 | `capabilities_tags="android"` |
| 使用文件名称搜索 | `filename` | 模糊搜索 | `filename="bank"` |
| 使用文件类型搜索 | `filetype` | 模糊搜索 | `filetype="apk"` |
| 使用文件类型描述搜索 | `filetype_desc` | 模糊搜索 | `filetype_desc="APK"` |
| 使用文件扩展名搜索 | `filetype_ext` | 精确搜索 | `filetype_ext="apk"` |
| 使用首次提交时间搜索 | `first_submission_date` | 范围搜索 | `first_submission_date="2026/01/01 00:00:00-2026/12/31 23:59:59"` |
| 使用图标dhash感知哈希搜索 | `icon.dhash` | 精确搜索 | `icon.dhash="0000001e1e170600"` |
| 使用图标MD5哈希搜索 | `icon.md5` | 精确搜索 | `icon.md5="4f3be525dd567160047b866da6b4387c"` |
| 使用最近提交时间搜索 | `last_submission_date` | 范围搜索 | `last_submission_date="2026/01/01 00:00:00-2026/12/31 23:59:59"` |
| 使用文件魔术描述搜索 | `magic_desc` | 模糊搜索 | `magic_desc="Zip archive data"` |
| 使用恶意软件分类类别搜索 | `malware.cate` | 模糊搜索 | `malware.cate="trojan"` |
| 使用恶意软件家族搜索 | `malware.family` | 模糊搜索 | `malware.family="mirai"` |
| 使用MD5哈希搜索 | `md5` | 精确搜索 | `md5="34cce85908cb3b8aaf83b54289879a4b"` |
| 使用Permhash搜索 | `permhash` | 精确搜索 | `permhash="f720508ae0ddf3df3efa76ba8ee24e6b0e2f41b09b2ffa3b7828654ee367c62f"` |
| 使用社区评分搜索 | `reputation` | 范围搜索 | `reputation="-100-0"` |
| 使用SHA1哈希搜索 | `sha1` | 精确搜索 | `sha1="6b135e140f17ea4c1fa73c73c2eaf6dc031f2b5a"` |
| 使用SHA256哈希搜索 | `sha256` | 精确搜索 | `sha256="36c233c2756f9d430e15961c8e37ee1810506b407cf67d41e3d298df3f77af20"` |
| 使用证书颁发者搜索 | `sig.issuer` | 模糊搜索 | `sig.issuer="Thawte Code Signing"` |
| 使用证书序列号搜索 | `sig.serialnumber` | 精确搜索 | `sig.serialnumber="38 25 D7 FA F8 61 AF 9E F4 90 E7 26 B5 D6 5A D5"` |
| 使用签名者名称搜索 | `sig.signer` | 模糊搜索 | `sig.signer="NetSarang"` |
| 使用证书指纹搜索 | `sig.thumbprint` | 精确搜索 | `sig.thumbprint="A706BA1ECAB6A2AB18699FC0D7DD8C7DE36F290F"` |
| 使用文件大小搜索 | `size` | 范围搜索 | `size="1000-50000000"` |
| 使用文件来源搜索 | `source` | 精确搜索 | `source="VirusTotal"` |
| 使用ssdeep模糊哈希搜索 | `ssdeep` | 精确搜索 | `ssdeep="3072:v8PXmy9MV9JXM9fN30yDShgFKeqBbXCwrM/9Jwu/:EPXmy9M2T0yDShg4eWXCMM/9Jwu/"` |
| 使用ssdeep ngram相似度搜索 | `ssdeep_ngram` | 模糊搜索 | `ssdeep_ngram="v8PXmy9MV9JXM9fN30yDShgFKeqBbXCwr"` |
| 使用提交次数搜索 | `times_submitted` | 范围搜索 | `times_submitted="1-100000"` |
| 使用文档采集时间搜索 | `timestamp` | 范围搜索 | `timestamp="2026/03/01 00:00:00-2026/03/31 23:59:59"` |
| 使用独立提交源数量搜索 | `unique_sources` | 范围搜索 | `unique_sources="1-1000"` |
| 使用vhash搜索 | `vhash` | 精确搜索 | `vhash="07781ef1f6534b30b8360f38801bb489"` |

Count: 44
