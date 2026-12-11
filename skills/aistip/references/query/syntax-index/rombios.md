# Type-specific fields: rombios

Source: authoring `syntax/rombios.json` (latest index, 2026-08-04).
Query token = table **Field**; ES mapping is backend only (do not put ES path in `-q` unless example shows it).

## Index: `rombios_latest_index`

| Field | Search kind | Example | ES (info) |
|-------|-------------|---------|-----------|
| `analysis.confirmed-timeout` | 范围搜索 | `analysis.confirmed-timeout="0-10"` | last_analysis.stats.confirmed-timeout=range |
| `analysis.failure` | 范围搜索 | `analysis.failure="0-10"` | last_analysis.stats.failure=range |
| `analysis.harmless` | 范围搜索 | `analysis.harmless="0-10"` | last_analysis.stats.harmless=range |
| `analysis.malicious` | 范围搜索 | `analysis.malicious="0-10"` | last_analysis.stats.malicious=range |
| `analysis.suspicious` | 范围搜索 | `analysis.suspicious="0-10"` | last_analysis.stats.suspicious=range |
| `analysis.timeout` | 范围搜索 | `analysis.timeout="0-10"` | last_analysis.stats.timeout=range |
| `analysis.type-unsupported` | 范围搜索 | `analysis.type-unsupported="1-100"` | last_analysis.stats.type-unsupported=range |
| `analysis.undetected` | 范围搜索 | `analysis.undetected="1-100"` | last_analysis.stats.undetected=range |
| `bios.characteristics` | 精确搜索 | `bios.characteristics="UEFI supported"` | fileinfo.rombios_info.bios_information.characte... |
| `bios.release` | 精确搜索 | `bios.release="5.16"` | fileinfo.rombios_info.bios_information.bios_rel... |
| `bios.release_date` | 范围搜索 | `bios.release_date="2022/01/01-2023/12/31"` | fileinfo.rombios_info.bios_information.release_... |
| `bios.rom_size` | 精确搜索 | `bios.rom_size="16.0MB"` | fileinfo.rombios_info.bios_information.rom_size... |
| `bios.runtime_size` | 精确搜索 | `bios.runtime_size="64.0KB"` | fileinfo.rombios_info.bios_information.runtime_... |
| `bios.vendor` | 模糊搜索 | `bios.vendor="American Megatrends"` | fileinfo.rombios_info.bios_information.vendor=m... |
| `bios.version` | 精确搜索 | `bios.version="5.16"` | fileinfo.rombios_info.bios_information.version=... |
| `cert.issuer` | 模糊搜索 | `cert.issuer="Microsoft"` | fileinfo.rombios_info.certs.issuer=match_phrase |
| `cert.subject` | 模糊搜索 | `cert.subject="ASUSTeK"` | fileinfo.rombios_info.certs.subject=match_phrase |
| `cert.valid_from` | 范围搜索 | `cert.valid_from="2010/01/01-2030/12/31"` | fileinfo.rombios_info.certs.valid_from=range |
| `cert.valid_to` | 范围搜索 | `cert.valid_to="2010/01/01-2050/12/31"` | fileinfo.rombios_info.certs.valid_to=range |
| `community.harmless` | 范围搜索 | `community.harmless="0-10"` | community_total_votes.harmless=range |
| `community.malicious` | 范围搜索 | `community.malicious="0-10"` | community_total_votes.malicious=range |
| `filename` | 模糊搜索 | `filename="FA506ICB.307"` | names=match_phrase |
| `filetype` | 模糊搜索 | `filetype="rom"` | fileinfo.vt_filetype.type_tags.keyword=term, fi... |
| `filetype_desc` | 模糊搜索 | `filetype_desc="ROM BIOS"` | fileinfo.vt_filetype.type_desc=match_phrase |
| `filetype_ext` | 精确搜索 | `filetype_ext="rom"` | fileinfo.vt_filetype.type_extension=term |
| `icon.dhash` | 精确搜索 | `icon.dhash="0000280000000020"` | icon.dhash.dhash=term |
| `last_submission_date` | 范围搜索 | `last_submission_date="2026/01/01-2026/12/31"` | last_submission_date=range |
| `magic_desc` | 模糊搜索 | `magic_desc="data"` | fileinfo.magic_desc=match_phrase |
| `rombios.acpi` | 精确搜索 | `rombios.acpi="DSDT"` | fileinfo.rombios_info.acpi_tables=term |
| `rombios.contained_hash` | 精确搜索 | `rombios.contained_hash="435881b40ab3083489b0b1a4e3031cd88bfccd86e09fcc624732a635764b450c"` | fileinfo.rombios_info.contained_hash=term |
| `rombios.executable_files` | 范围搜索 | `rombios.executable_files="1-10000"` | fileinfo.rombios_info.executable_files=range |
| `rombios.extra` | 模糊搜索 | `rombios.extra="EFI_FIRMWARE_FILESYSTEM2_GUID"` | fileinfo.rombios_info.extra=match_phrase |
| `rombios.firmware_volumes` | 范围搜索 | `rombios.firmware_volumes="1-1000"` | fileinfo.rombios_info.firmware_volumes=range |
| `rombios.format` | 精确搜索 | `rombios.format="SUSPICIOUS_VOLUME_HEADERS"` | fileinfo.rombios_info.format=term |
| `rombios.max_tree_level` | 范围搜索 | `rombios.max_tree_level="1-100"` | fileinfo.rombios_info.max_tree_level=range |
| `rombios.nvar` | 精确搜索 | `rombios.nvar="AMITSESetup"` | fileinfo.rombios_info.nvar_variable_names.keywo... |
| `rombios.raw_objects` | 范围搜索 | `rombios.raw_objects="1-1000"` | fileinfo.rombios_info.raw_objects=range |
| `rombios.raw_sections` | 范围搜索 | `rombios.raw_sections="1-100000"` | fileinfo.rombios_info.raw_sections=range |
| `rombios.sections` | 范围搜索 | `rombios.sections="1-100000"` | fileinfo.rombios_info.sections=range |
| `rombios.win32_files` | 范围搜索 | `rombios.win32_files="0-1000"` | fileinfo.rombios_info.win32_files=range |
| `size` | 范围搜索 | `size="1000-50000000"` | fileinfo.size=range |
| `smbios.structures_count` | 范围搜索 | `smbios.structures_count="1-1000"` | fileinfo.rombios_info.smbios_data.structures_co... |
| `smbios.version` | 精确搜索 | `smbios.version="3.2"` | fileinfo.rombios_info.smbios_data.version=term |
| `ssdeep_ngram` | 模糊搜索 | `ssdeep_ngram="BaieWesVyaZsBeWes"` | sim_hash.ssdeep.ssdeep_ngram=fuzzy_ssdeep_ngram |
| `sys.family` | 模糊搜索 | `sys.family="TUF Gaming"` | fileinfo.rombios_info.system_information.family... |
| `sys.manufacturer` | 模糊搜索 | `sys.manufacturer="ASUSTeK"` | fileinfo.rombios_info.system_information.manufa... |
| `sys.product_name` | 模糊搜索 | `sys.product_name="ASUS TUF Gaming"` | fileinfo.rombios_info.system_information.produc... |
| `sys.serial_number` | 精确搜索 | `sys.serial_number="SSN12345678901234567"` | fileinfo.rombios_info.system_information.serial... |
| `sys.sku` | 精确搜索 | `sys.sku="Default string"` | fileinfo.rombios_info.system_information.sku=term |
| `sys.uuid` | 精确搜索 | `sys.uuid="03000200-0400-0500-0006-000700080009"` | fileinfo.rombios_info.system_information.uuid=term |
| `sys.version` | 精确搜索 | `sys.version="1.0"` | fileinfo.rombios_info.system_information.versio... |
| `threat.last_analysis_date` | 范围搜索 | `threat.last_analysis_date="2026/01/01-2026/12/31"` | threat_severity.last_analysis_date=range |
| `threat.level` | 精确搜索 | `threat.level="SEVERITY_NONE"` | threat_severity.level=term |
| `threat.level_description` | 模糊搜索 | `threat.level_description="No severity score data"` | threat_severity.level_description=match_phrase |
| `threat.version` | 范围搜索 | `threat.version="1-10"` | threat_severity.version=range |
| `times_submit` | 范围搜索 | `times_submit="1-1000"` | times_submitted=range |
| `timestamp` | 范围搜索 | `timestamp="2026/03/01 00:00:00-2026/03/31 23:59:59"` | @timestamp=range |
| `vendor.count` | 范围搜索 | `vendor.count="1-1000"` | fileinfo.rombios_info.manufacturer_strings.coun... |
| `vendor.name` | 模糊搜索 | `vendor.name="Lenovo"` | fileinfo.rombios_info.manufacturer_strings.vend... |

