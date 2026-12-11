# Product language → fields ($type)

From CLI `help office` description column (+ sample-search where extra).
When the user speaks Chinese product language, match **描述** then use **字段** in `-q`.

| 描述 (user language) | 字段 (query field) | 方式 | 示例 |
|------------------------|-------------------|------|------|
| 使用最后分析日期搜索 | `analysis.date` | 范围搜索 | `analysis.date="2024/03/01-2026/03/31"` |
| 使用无害检测数量搜索 | `analysis.harmless` | 范围搜索 | `analysis.harmless="0-10"` |
| 使用恶意检测数量搜索 | `analysis.malicious` | 范围搜索 | `analysis.malicious="0-10"` |
| 使用扫描引擎名称搜索 | `analysis.result_infos` | 模糊搜索 | `analysis.result_infos="undetected BitDefender"` |
| 使用可疑检测数量搜索 | `analysis.suspicious` | 范围搜索 | `analysis.suspicious="0-10"` |
| 使用未检测数量搜索 | `analysis.undetected` | 范围搜索 | `analysis.undetected="1-100"` |
| 使用容器内最新文件时间搜索 | `bundle.highest_datetime` | 范围搜索 | `bundle.highest_datetime="1980/01/01-2026/12/31"` |
| 使用容器内最早文件时间搜索 | `bundle.lowest_datetime` | 范围搜索 | `bundle.lowest_datetime="1980/01/01-2026/12/31"` |
| 使用容器内子文件数量搜索 | `bundle.num_children` | 范围搜索 | `bundle.num_children="1-10000"` |
| 使用容器内可执行文件后缀数量搜索 | `bundle.risk_extensions.exe` | 范围搜索 | `bundle.risk_extensions.exe="1-100"` |
| 使用容器内PE文件数量搜索 | `bundle.risk_file_types.portable_executable` | 范围搜索 | `bundle.risk_file_types.portable_executable="1-100"` |
| 使用Office容器类型搜索 | `bundle.type` | 精确搜索 | `bundle.type="XLSX"` |
| 使用容器解压后大小搜索 | `bundle.uncompressed_size` | 范围搜索 | `bundle.uncompressed_size="1-100000000"` |
| 使用文件标记搜索 | `capabilities_tags` | 精确搜索 | `capabilities_tags="docx"` |
| 使用社区无害投票数搜索 | `community.harmless` | 范围搜索 | `community.harmless="0-10"` |
| 使用社区恶意投票数搜索 | `community.malicious` | 范围搜索 | `community.malicious="0-10"` |
| 使用编译时间搜索 | `compile_time` | 范围搜索 | `compile_time="2024/03/01-2026/03/31"` |
| 使用文件名称搜索 | `filename` | 模糊搜索 | `filename="invoice1-excel.xlsx"` |
| 使用文件类型搜索 | `filetype` | 模糊搜索 | `filetype="docx"` |
| 使用文件类型描述搜索 | `filetype_desc` | 模糊搜索 | `filetype_desc="Office Open XML Document"` |
| 使用文件扩展名搜索 | `filetype_ext` | 精确搜索 | `filetype_ext="docx"` |
| 使用首次提交日期搜索 | `first_submission_date` | 范围搜索 | `first_submission_date="2024/01/01-2026/12/31"` |
| 使用图标dhash感知哈希搜索 | `icon.dhash` | 精确搜索 | `icon.dhash="0b03030303030303"` |
| 使用图标MD5哈希搜索 | `icon.md5` | 精确搜索 | `icon.md5="77cfd9b6d5868f2ce5f3731488f38931"` |
| 使用最后提交日期搜索 | `last_submission_date` | 范围搜索 | `last_submission_date="2024/01/01-2026/12/31"` |
| 使用文件魔术描述搜索 | `magic_desc` | 模糊搜索 | `magic_desc="Microsoft Word 2007+"` |
| 使用Magika文件类型识别结果搜索 | `magika` | 精确搜索 | `magika="DOCX"` |
| 使用MD5哈希搜索 | `md5` | 精确搜索 | `md5="387dec27caabbce6d4f10cc8088f3642"` |
| 使用有意义文件名搜索 | `meaningful_name` | 模糊搜索 | `meaningful_name="q2rrnp4.exe"` |
| 使用OpenXML创建时间搜索 | `openxml.created` | 范围搜索 | `openxml.created="2024/03/01-2026/03/31"` |
| 使用OpenXML文档创建者搜索 | `openxml.creator` | 精确搜索 | `openxml.creator="Tony Matkey"` |
| 使用OpenXML外部链接标记搜索 | `openxml.has_external_rels` | 精确搜索 | `openxml.has_external_rels="true"` |
| 使用OpenXML最后修改者搜索 | `openxml.last_modified_by` | 精确搜索 | `openxml.last_modified_by="Renee E Strasburg"` |
| 使用OpenXML最后修改时间搜索 | `openxml.modified` | 范围搜索 | `openxml.modified="2024/03/01-2026/03/31"` |
| 使用OpenXML页数搜索 | `openxml.pages` | 范围搜索 | `openxml.pages="1-1000"` |
| 使用OpenXML修订版本搜索 | `openxml.revision` | 精确搜索 | `openxml.revision="5"` |
| 使用OpenXML模板名称搜索 | `openxml.template` | 模糊搜索 | `openxml.template="Normal"` |
| 使用OpenXML编辑时长搜索 | `openxml.total_time` | 范围搜索 | `openxml.total_time="1-10000"` |
| 使用OpenXML词数搜索 | `openxml.words` | 范围搜索 | `openxml.words="1-100000"` |
| 使用Permhash搜索 | `permhash` | 精确搜索 | `permhash="f720508ae0ddf3df3efa76ba8ee24e6b0e2f41b09b2ffa3b7828654ee367c62f"` |
| 使用沙箱类别搜索 | `sandbox.cate` | 精确搜索 | `sandbox.cate="harmless"` |
| 使用沙箱恶意软件分类搜索 | `sandbox.malware_classification` | 精确搜索 | `sandbox.malware_classification="CLEAN"` |
| 使用沙箱名称搜索 | `sandbox.name` | 精确搜索 | `sandbox.name="DOCGuard"` |
| 使用SHA1哈希搜索 | `sha1` | 精确搜索 | `sha1="ec817713181d08f0edb7f85e14717bb5db18d262"` |
| 使用SHA256哈希搜索 | `sha256` | 精确搜索 | `sha256="12e6e790e5f8ada9b027d8d37d2aa8a31452b9b590f3f27c4ba7ff5f58064b6e"` |
| 使用文件大小搜索 | `size` | 范围搜索 | `size="1000-50000000"` |
| 使用ssdeep模糊哈希搜索 | `ssdeep` | 精确搜索 | `ssdeep="384:dmZkJJCpdnd2c/YMROIOaPo9D0kjdHrROg0i1A9JuqIyNqP88FmPWuFXW/w3hsfm:J/cJw+wD0g5sLIGqP88FmOQhsfHGB"` |
| 使用ssdeep ngram相似度搜索 | `ssdeep_ngram` | 模糊搜索 | `ssdeep_ngram="dmZkJJCpdnd2c"` |
| 使用威胁等级分析时间搜索 | `threat.last_analysis_date` | 范围搜索 | `threat.last_analysis_date="2024/03/01-2026/03/31"` |
| 使用威胁等级搜索 | `threat.level` | 精确搜索 | `threat.level="SEVERITY_NONE"` |
| 使用威胁等级描述搜索 | `threat.level_description` | 模糊搜索 | `threat.level_description="No severity score data"` |
| 使用威胁评分版本搜索 | `threat.version` | 范围搜索 | `threat.version="1-10"` |
| 使用文件提交次数搜索 | `times_submit` | 范围搜索 | `times_submit="1-1000"` |
| 使用文档采集时间搜索 | `timestamp` | 范围搜索 | `timestamp="2026/03/01 00:00:00-2026/03/31 23:59:59"` |
| 使用独立提交源数量搜索 | `unique_sources` | 范围搜索 | `unique_sources="1-100"` |
| 使用vhash搜索 | `vhash` | 精确搜索 | `vhash="e3c81e40950ac174982cd2f729cbd44b"` |

Count: 56
