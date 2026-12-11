# ROMBIOS fields

## 13. ROMBIOS fields

Probed on fix CLI. PASS/EMPTY=69, REJECT=1, NO_GRANT=0.

| Field | Status | Verified example |
|-------|--------|------------------|
| `analysis.date` | PASS | `analysis.date="2026/01/01-2026/12/31"` |
| `analysis.failure` | EMPTY | `analysis.failure="0-10"` |
| `analysis.harmless` | PASS | `analysis.harmless="0-10"` |
| `analysis.malicious` | PASS | `analysis.malicious="0-10"` |
| `analysis.result_infos` | PASS | `analysis.result_infos="undetected BitDefender"` |
| `analysis.suspicious` | PASS | `analysis.suspicious="0-10"` |
| `analysis.timeout` | EMPTY | `analysis.timeout="0-10"` |
| `analysis.undetected` | PASS | `analysis.undetected="1-100"` |
| `bios.characteristics` | PASS | `bios.characteristics="UEFI supported"` |
| `bios.release` | EMPTY | `bios.release="5.16"` |
| `bios.release_date` | PASS | `bios.release_date="2022/01/01-2023/12/31"` |
| `bios.rom_size` | PASS | `bios.rom_size="16.0MB"` |
| `bios.runtime_size` | PASS | `bios.runtime_size="64.0KB"` |
| `bios.vendor` | PASS | `bios.vendor="American Megatrends"` |
| `bios.version` | EMPTY | `bios.version="5.16"` |
| `capabilities_tags` | EMPTY | `capabilities_tags="firmware"` |
| `cert.issuer` | PASS | `cert.issuer="Microsoft"` |
| `cert.subject` | PASS | `cert.subject="ASUSTeK"` |
| `cert.valid_from` | EMPTY | `cert.valid_from="2010/01/01-2030/12/31"` |
| `cert.valid_to` | EMPTY | `cert.valid_to="2010/01/01-2050/12/31"` |
| `community.harmless` | PASS | `community.harmless="0-10"` |
| `community.malicious` | PASS | `community.malicious="0-10"` |
| `filename` | EMPTY | `filename="FA506ICB.307"` |
| `filetype` | PASS | `filetype="rom"` |
| `filetype_desc` | PASS | `filetype_desc="ROM BIOS"` |
| `filetype_ext` | PASS | `filetype_ext="rom"` |
| `first_submission_date` | PASS | `first_submission_date="2026/01/01-2026/12/31"` |
| `icon.dhash` | EMPTY | `icon.dhash="0000280000000020"` |
| `last_submission_date` | PASS | `last_submission_date="2026/01/01-2026/12/31"` |
| `magic_desc` | PASS | `magic_desc="data"` |
| `magika` | PASS | `magika="UNKNOWN"` |
| `md5` | EMPTY | `md5="f4712651fdcf8830f7a4aea3b5e2101f"` |
| `meaningful_name` | EMPTY | `meaningful_name="FA506ICB.307"` |
| `rombios.acpi` | PASS | `rombios.acpi="DSDT"` |
| `rombios.contained_hash` | EMPTY | `rombios.contained_hash="435881b40ab3083489b0b1a4e3031cd88bfccd86e09fcc624732a635764b450c"` |
| `rombios.executable_files` | PASS | `rombios.executable_files="1-10000"` |
| `rombios.extra` | PASS | `rombios.extra="EFI_FIRMWARE_FILESYSTEM2_GUID"` |
| `rombios.firmware_volumes` | PASS | `rombios.firmware_volumes="1-1000"` |
| `rombios.format` | PASS | `rombios.format="SUSPICIOUS_VOLUME_HEADERS"` |
| `rombios.max_tree_level` | PASS | `rombios.max_tree_level="1-100"` |
| `rombios.nvar` | PASS | `rombios.nvar="AMITSESetup"` |
| `rombios.raw_objects` | PASS | `rombios.raw_objects="1-1000"` |
| `rombios.raw_sections` | PASS | `rombios.raw_sections="1-100000"` |
| `rombios.sections` | PASS | `rombios.sections="1-100000"` |
| `rombios.win32_files` | PASS | `rombios.win32_files="0-1000"` |
| `sha1` | EMPTY | `sha1="cb1bd3c64a0a8466c68a22b0ffec162e5881a10d"` |
| `sha256` | EMPTY | `sha256="2f2e74b65bf28b46f0d2c045cbdd246803678d9ccb9a617ade26cfb9e8990cb4"` |
| `size` | PASS | `size="1000-50000000"` |
| `smbios.structures_count` | PASS | `smbios.structures_count="1-1000"` |
| `smbios.version` | PASS | `smbios.version="3.2"` |
| `ssdeep` | EMPTY | `ssdeep="98304:BaieWesVyaZsBeWes3WVSIk6sz6p3tgYu1AzVezP+GlF:BazWpyaWYWrWVlk6O6pKYuG5ezPjlF"` |
| `ssdeep_ngram` | EMPTY | `ssdeep_ngram="BaieWesVyaZsBeWes"` |
| `sys.family` | EMPTY | `sys.family="TUF Gaming"` |
| `sys.manufacturer` | PASS | `sys.manufacturer="ASUSTeK"` |
| `sys.product_name` | EMPTY | `sys.product_name="ASUS TUF Gaming"` |
| `sys.serial_number` | PASS | `sys.serial_number="SSN12345678901234567"` |
| `sys.sku` | PASS | `sys.sku="Default string"` |
| `sys.uuid` | PASS | `sys.uuid="03000200-0400-0500-0006-000700080009"` |
| `sys.version` | PASS | `sys.version="1.0"` |
| `threat.last_analysis_date` | PASS | `threat.last_analysis_date="2026/01/01-2026/12/31"` |
| `threat.level` | EMPTY | `threat.level="SEVERITY_NONE"` |
| `threat.level_description` | PASS | `threat.level_description="No severity score data"` |
| `threat.version` | PASS | `threat.version="1-10"` |
| `times_submit` | PASS | `times_submit="1-1000"` |
| `timestamp` | EMPTY | `timestamp="2026/03/01 00:00:00-2026/03/31 23:59:59"` |
| `unique_sources` | PASS | `unique_sources="1-100"` |
| `vendor.count` | PASS | `vendor.count="1-1000"` |
| `vendor.name` | PASS | `vendor.name="Lenovo"` |
| `vhash` | EMPTY | `vhash="31db346edf9e18815009f887d0ae0818"` |

### Help examples still REJECT (do not teach as-is)

| Field | Help example |
|-------|--------------|
| `reputation` | `reputation="-100-0"` |

