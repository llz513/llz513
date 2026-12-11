# Office fields

## 15. Office fields

Probed on fix CLI. PASS/EMPTY=53, REJECT=3, NO_GRANT=0.

| Field | Status | Verified example |
|-------|--------|------------------|
| `analysis.date` | PASS | `analysis.date="2024/03/01-2026/03/31"` |
| `analysis.harmless` | PASS | `analysis.harmless="0-10"` |
| `analysis.malicious` | PASS | `analysis.malicious="0-10"` |
| `analysis.result_infos` | PASS | `analysis.result_infos="undetected BitDefender"` |
| `analysis.suspicious` | PASS | `analysis.suspicious="0-10"` |
| `analysis.undetected` | PASS | `analysis.undetected="1-100"` |
| `bundle.highest_datetime` | PASS | `bundle.highest_datetime="1980/01/01-2026/12/31"` |
| `bundle.lowest_datetime` | PASS | `bundle.lowest_datetime="1980/01/01-2026/12/31"` |
| `bundle.num_children` | PASS | `bundle.num_children="1-10000"` |
| `bundle.risk_extensions.exe` | PASS | `bundle.risk_extensions.exe="1-100"` |
| `bundle.risk_file_types.portable_executable` | PASS | `bundle.risk_file_types.portable_executable="1-100"` |
| `bundle.type` | PASS | `bundle.type="XLSX"` |
| `bundle.uncompressed_size` | PASS | `bundle.uncompressed_size="1-100000000"` |
| `capabilities_tags` | PASS | `capabilities_tags="docx"` |
| `community.harmless` | PASS | `community.harmless="0-10"` |
| `community.malicious` | PASS | `community.malicious="0-10"` |
| `compile_time` | EMPTY | `compile_time="2024/03/01-2026/03/31"` |
| `filename` | EMPTY | `filename="invoice1-excel.xlsx"` |
| `filetype` | PASS | `filetype="docx"` |
| `filetype_desc` | PASS | `filetype_desc="Office Open XML Document"` |
| `filetype_ext` | PASS | `filetype_ext="docx"` |
| `first_submission_date` | PASS | `first_submission_date="2024/01/01-2026/12/31"` |
| `icon.dhash` | PASS | `icon.dhash="0b03030303030303"` |
| `icon.md5` | EMPTY | `icon.md5="77cfd9b6d5868f2ce5f3731488f38931"` |
| `last_submission_date` | PASS | `last_submission_date="2024/01/01-2026/12/31"` |
| `magic_desc` | PASS | `magic_desc="Microsoft Word 2007+"` |
| `magika` | PASS | `magika="DOCX"` |
| `md5` | EMPTY | `md5="387dec27caabbce6d4f10cc8088f3642"` |
| `meaningful_name` | EMPTY | `meaningful_name="q2rrnp4.exe"` |
| `openxml.creator` | EMPTY | `openxml.creator="Tony Matkey"` |
| `openxml.has_external_rels` | EMPTY | `openxml.has_external_rels="true"` |
| `openxml.last_modified_by` | EMPTY | `openxml.last_modified_by="Renee E Strasburg"` |
| `openxml.pages` | PASS | `openxml.pages="1-1000"` |
| `openxml.revision` | PASS | `openxml.revision="5"` |
| `openxml.template` | PASS | `openxml.template="Normal"` |
| `openxml.total_time` | PASS | `openxml.total_time="1-10000"` |
| `openxml.words` | PASS | `openxml.words="1-100000"` |
| `permhash` | EMPTY | `permhash="f720508ae0ddf3df3efa76ba8ee24e6b0e2f41b09b2ffa3b7828654ee367c62f"` |
| `sandbox.cate` | PASS | `sandbox.cate="harmless"` |
| `sandbox.malware_classification` | EMPTY | `sandbox.malware_classification="CLEAN"` |
| `sandbox.name` | EMPTY | `sandbox.name="DOCGuard"` |
| `sha1` | EMPTY | `sha1="ec817713181d08f0edb7f85e14717bb5db18d262"` |
| `sha256` | EMPTY | `sha256="12e6e790e5f8ada9b027d8d37d2aa8a31452b9b590f3f27c4ba7ff5f58064b6e"` |
| `size` | PASS | `size="1000-50000000"` |
| `ssdeep` | EMPTY | `ssdeep="384:dmZkJJCpdnd2c/YMROIOaPo9D0kjdHrROg0i1A9JuqIyNqP88FmPWuFXW/w3hsfm:J/cJw+wD0g5sLIGqP88FmOQhsfHGB"` |
| `ssdeep_ngram` | EMPTY | `ssdeep_ngram="dmZkJJCpdnd2c"` |
| `threat.last_analysis_date` | PASS | `threat.last_analysis_date="2024/03/01-2026/03/31"` |
| `threat.level` | EMPTY | `threat.level="SEVERITY_NONE"` |
| `threat.level_description` | PASS | `threat.level_description="No severity score data"` |
| `threat.version` | PASS | `threat.version="1-10"` |
| `times_submit` | PASS | `times_submit="1-1000"` |
| `unique_sources` | PASS | `unique_sources="1-100"` |
| `vhash` | PASS | `vhash="e3c81e40950ac174982cd2f729cbd44b"` |

### Help examples still REJECT (do not teach as-is)

| Field | Help example |
|-------|--------------|
| `openxml.created` | `openxml.created="2024/03/01-2026/03/31"` |
| `openxml.modified` | `openxml.modified="2024/03/01-2026/03/31"` |
| `timestamp` | `timestamp="2026/03/01 00:00:00-2026/03/31 23:59:59"` |

