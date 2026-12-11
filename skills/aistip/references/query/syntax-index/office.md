# Type-specific fields: office

Source: authoring `syntax/office.json` (latest index, 2026-08-04).
Query token = table **Field**; ES mapping is backend only (do not put ES path in `-q` unless example shows it).

## Index: `office_latest_index`

| Field | Search kind | Example | ES (info) |
|-------|-------------|---------|-----------|
| `analysis.harmless` | 范围搜索 | `analysis.harmless="0-10"` | last_analysis.stats.harmless=range |
| `analysis.malicious` | 范围搜索 | `analysis.malicious="0-10"` | last_analysis.stats.malicious=range |
| `analysis.suspicious` | 范围搜索 | `analysis.suspicious="0-10"` | last_analysis.stats.suspicious=range |
| `analysis.undetected` | 范围搜索 | `analysis.undetected="1-100"` | last_analysis.stats.undetected=range |
| `bundle.highest_datetime` | 范围搜索 | `bundle.highest_datetime="1980/01/01-2026/12/31"` | fileinfo.bundle_info.highest_datetime=range |
| `bundle.lowest_datetime` | 范围搜索 | `bundle.lowest_datetime="1980/01/01-2026/12/31"` | fileinfo.bundle_info.lowest_datetime=range |
| `bundle.num_children` | 范围搜索 | `bundle.num_children="1-10000"` | fileinfo.bundle_info.num_children=range |
| `bundle.risk_extensions.exe` | 范围搜索 | `bundle.risk_extensions.exe="1-100"` | fileinfo.bundle_info.risk_extensions.exe=range |
| `bundle.risk_file_types.portable_executable` | 范围搜索 | `bundle.risk_file_types.portable_executable="1-100"` | fileinfo.bundle_info.risk_file_types.portable_e... |
| `bundle.type` | 精确搜索 | `bundle.type="XLSX"` | fileinfo.bundle_info.type=term |
| `bundle.uncompressed_size` | 范围搜索 | `bundle.uncompressed_size="1-100000000"` | fileinfo.bundle_info.uncompressed_size=range |
| `community.harmless` | 范围搜索 | `community.harmless="0-10"` | community_total_votes.harmless=range |
| `community.malicious` | 范围搜索 | `community.malicious="0-10"` | community_total_votes.malicious=range |
| `compile_time` | 范围搜索 | `compile_time="2024/03/01-2026/03/31"` | fileinfo.compile_time=range |
| `filename` | 模糊搜索 | `filename="invoice1-excel.xlsx"` | names=match_phrase |
| `filetype` | 模糊搜索 | `filetype="docx"` | fileinfo.vt_filetype.type_tags.keyword=term, fi... |
| `filetype_desc` | 模糊搜索 | `filetype_desc="Office Open XML Document"` | fileinfo.vt_filetype.type_desc=match_phrase |
| `filetype_ext` | 精确搜索 | `filetype_ext="docx"` | fileinfo.vt_filetype.type_extension=term |
| `icon.dhash` | 精确搜索 | `icon.dhash="0b03030303030303"` | icon.dhash.dhash=term |
| `last_submission_date` | 范围搜索 | `last_submission_date="2024/01/01-2026/12/31"` | last_submission_date=range |
| `magic_desc` | 模糊搜索 | `magic_desc="Microsoft Word 2007+"` | fileinfo.magic_desc=match_phrase |
| `openxml.created` | 范围搜索 | `openxml.created="2024/03/01-2026/03/31"` | fileinfo.openxml_info.docprops_core.dcterms_cre... |
| `openxml.creator` | 精确搜索 | `openxml.creator="Tony Matkey"` | fileinfo.openxml_info.docprops_core.dc_creator=... |
| `openxml.has_external_rels` | 精确搜索 | `openxml.has_external_rels="true"` | fileinfo.openxml_info.has_external_rels=term |
| `openxml.last_modified_by` | 精确搜索 | `openxml.last_modified_by="Renee E Strasburg"` | fileinfo.openxml_info.docprops_core.cp_lastModi... |
| `openxml.modified` | 范围搜索 | `openxml.modified="2024/03/01-2026/03/31"` | fileinfo.openxml_info.docprops_core.dcterms_mod... |
| `openxml.pages` | 范围搜索 | `openxml.pages="1-1000"` | fileinfo.openxml_info.docprops_app.Pages=range |
| `openxml.revision` | 精确搜索 | `openxml.revision="5"` | fileinfo.openxml_info.docprops_core.cp_revision... |
| `openxml.template` | 模糊搜索 | `openxml.template="Normal"` | fileinfo.openxml_info.docprops_app.Template=mat... |
| `openxml.total_time` | 范围搜索 | `openxml.total_time="1-10000"` | fileinfo.openxml_info.docprops_app.TotalTime=range |
| `openxml.words` | 范围搜索 | `openxml.words="1-100000"` | fileinfo.openxml_info.docprops_app.Words=range |
| `permhash` | 精确搜索 | `permhash="f720508ae0ddf3df3efa76ba8ee24e6b0e2f41b09b2ffa3b7828654ee367c62f"` | hash.permhash=term |
| `sandbox.cate` | 精确搜索 | `sandbox.cate="harmless"` | sandbox_verdicts.category=term |
| `sandbox.malware_classification` | 精确搜索 | `sandbox.malware_classification="CLEAN"` | sandbox_verdicts.malware_classification=term |
| `sandbox.name` | 精确搜索 | `sandbox.name="DOCGuard"` | sandbox_verdicts.sandbox_name=term |
| `size` | 范围搜索 | `size="1000-50000000"` | fileinfo.size=range |
| `ssdeep_ngram` | 模糊搜索 | `ssdeep_ngram="dmZkJJCpdnd2c"` | sim_hash.ssdeep.ssdeep_ngram=fuzzy_ssdeep_ngram |
| `threat.last_analysis_date` | 范围搜索 | `threat.last_analysis_date="2024/03/01-2026/03/31"` | threat_severity.last_analysis_date=range |
| `threat.level` | 精确搜索 | `threat.level="SEVERITY_NONE"` | threat_severity.level=term |
| `threat.level_description` | 模糊搜索 | `threat.level_description="No severity score data"` | threat_severity.level_description=match_phrase |
| `threat.version` | 范围搜索 | `threat.version="1-10"` | threat_severity.version=range |
| `times_submit` | 范围搜索 | `times_submit="1-1000"` | times_submitted=range |
| `timestamp` | 范围搜索 | `timestamp="2026/03/01 00:00:00-2026/03/31 23:59:59"` | @timestamp=range |

