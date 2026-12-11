# Product language → fields ($type)

From CLI `help rombios` description column (+ sample-search where extra).
When the user speaks Chinese product language, match **描述** then use **字段** in `-q`.

| 描述 (user language) | 字段 (query field) | 方式 | 示例 |
|------------------------|-------------------|------|------|
| 使用最后分析日期搜索 | `analysis.date` | 范围搜索 | `analysis.date="2026/01/01-2026/12/31"` |
| 使用失败数量搜索 | `analysis.failure` | 范围搜索 | `analysis.failure="0-10"` |
| 使用无害检测数量搜索 | `analysis.harmless` | 范围搜索 | `analysis.harmless="0-10"` |
| 使用恶意检测数量搜索 | `analysis.malicious` | 范围搜索 | `analysis.malicious="0-10"` |
| 使用扫描引擎名称搜索 | `analysis.result_infos` | 模糊搜索 | `analysis.result_infos="undetected BitDefender"` |
| 使用可疑检测数量搜索 | `analysis.suspicious` | 范围搜索 | `analysis.suspicious="0-10"` |
| 使用超时数量搜索 | `analysis.timeout` | 范围搜索 | `analysis.timeout="0-10"` |
| 使用未检测数量搜索 | `analysis.undetected` | 范围搜索 | `analysis.undetected="1-100"` |
| 使用BIOS特性搜索 | `bios.characteristics` | 精确搜索 | `bios.characteristics="UEFI supported"` |
| 使用BIOS发布版本搜索 | `bios.release` | 精确搜索 | `bios.release="5.16"` |
| 使用BIOS发布日期搜索 | `bios.release_date` | 范围搜索 | `bios.release_date="2022/01/01-2023/12/31"` |
| 使用ROM容量搜索 | `bios.rom_size` | 精确搜索 | `bios.rom_size="16.0MB"` |
| 使用运行时大小搜索 | `bios.runtime_size` | 精确搜索 | `bios.runtime_size="64.0KB"` |
| 使用BIOS供应商搜索 | `bios.vendor` | 模糊搜索 | `bios.vendor="American Megatrends"` |
| 使用BIOS版本搜索 | `bios.version` | 精确搜索 | `bios.version="5.16"` |
| 使用文件标记搜索 | `capabilities_tags` | 精确搜索 | `capabilities_tags="firmware"` |
| 使用固件证书颁发者搜索 | `cert.issuer` | 模糊搜索 | `cert.issuer="Microsoft"` |
| 使用固件证书主体搜索 | `cert.subject` | 模糊搜索 | `cert.subject="ASUSTeK"` |
| 使用固件证书生效时间搜索 | `cert.valid_from` | 范围搜索 | `cert.valid_from="2010/01/01-2030/12/31"` |
| 使用固件证书过期时间搜索 | `cert.valid_to` | 范围搜索 | `cert.valid_to="2010/01/01-2050/12/31"` |
| 使用社区无害投票数搜索 | `community.harmless` | 范围搜索 | `community.harmless="0-10"` |
| 使用社区恶意投票数搜索 | `community.malicious` | 范围搜索 | `community.malicious="0-10"` |
| 使用文件名称搜索 | `filename` | 模糊搜索 | `filename="FA506ICB.307"` |
| 使用文件类型搜索 | `filetype` | 模糊搜索 | `filetype="rom"` |
| 使用文件类型描述搜索 | `filetype_desc` | 模糊搜索 | `filetype_desc="ROM BIOS"` |
| 使用文件扩展名搜索 | `filetype_ext` | 精确搜索 | `filetype_ext="rom"` |
| 使用首次提交日期搜索 | `first_submission_date` | 范围搜索 | `first_submission_date="2026/01/01-2026/12/31"` |
| 使用图标dhash感知哈希搜索 | `icon.dhash` | 精确搜索 | `icon.dhash="0000280000000020"` |
| 使用最后提交日期搜索 | `last_submission_date` | 范围搜索 | `last_submission_date="2026/01/01-2026/12/31"` |
| 使用文件魔术描述搜索 | `magic_desc` | 模糊搜索 | `magic_desc="data"` |
| 使用Magika文件类型识别结果搜索 | `magika` | 精确搜索 | `magika="UNKNOWN"` |
| 使用MD5哈希搜索 | `md5` | 精确搜索 | `md5="f4712651fdcf8830f7a4aea3b5e2101f"` |
| 使用有意义文件名搜索 | `meaningful_name` | 模糊搜索 | `meaningful_name="FA506ICB.307"` |
| 使用社区评分搜索 | `reputation` | 范围搜索 | `reputation="-100-0"` |
| 使用ACPI表名搜索 | `rombios.acpi` | 精确搜索 | `rombios.acpi="DSDT"` |
| 使用固件内组合哈希搜索 | `rombios.contained_hash` | 精确搜索 | `rombios.contained_hash="435881b40ab3083489b0b1a4e3031cd88bfccd86e09fcc624732a635764b450c"` |
| 使用可执行文件数量搜索 | `rombios.executable_files` | 范围搜索 | `rombios.executable_files="1-10000"` |
| 使用固件解析摘要信息搜索 | `rombios.extra` | 模糊搜索 | `rombios.extra="EFI_FIRMWARE_FILESYSTEM2_GUID"` |
| 使用固件卷数量搜索 | `rombios.firmware_volumes` | 范围搜索 | `rombios.firmware_volumes="1-1000"` |
| 使用固件格式搜索 | `rombios.format` | 精确搜索 | `rombios.format="SUSPICIOUS_VOLUME_HEADERS"` |
| 使用嵌套最大深度搜索 | `rombios.max_tree_level` | 范围搜索 | `rombios.max_tree_level="1-100"` |
| 使用NVRAM变量名搜索 | `rombios.nvar` | 精确搜索 | `rombios.nvar="AMITSESetup"` |
| 使用原始对象数量搜索 | `rombios.raw_objects` | 范围搜索 | `rombios.raw_objects="1-1000"` |
| 使用原始节区数量搜索 | `rombios.raw_sections` | 范围搜索 | `rombios.raw_sections="1-100000"` |
| 使用节区数量搜索 | `rombios.sections` | 范围搜索 | `rombios.sections="1-100000"` |
| 使用Win32文件数量搜索 | `rombios.win32_files` | 范围搜索 | `rombios.win32_files="0-1000"` |
| 使用SHA1哈希搜索 | `sha1` | 精确搜索 | `sha1="cb1bd3c64a0a8466c68a22b0ffec162e5881a10d"` |
| 使用SHA256哈希搜索 | `sha256` | 精确搜索 | `sha256="2f2e74b65bf28b46f0d2c045cbdd246803678d9ccb9a617ade26cfb9e8990cb4"` |
| 使用文件大小搜索 | `size` | 范围搜索 | `size="1000-50000000"` |
| 使用SMBIOS结构体数量搜索 | `smbios.structures_count` | 范围搜索 | `smbios.structures_count="1-1000"` |
| 使用SMBIOS版本搜索 | `smbios.version` | 精确搜索 | `smbios.version="3.2"` |
| 使用ssdeep模糊哈希搜索 | `ssdeep` | 精确搜索 | `ssdeep="98304:BaieWesVyaZsBeWes3WVSIk6sz6p3tgYu1AzVezP+GlF:BazWpyaWYWrWVlk6O6pKYuG5ezPjlF"` |
| 使用ssdeep ngram相似度搜索 | `ssdeep_ngram` | 模糊搜索 | `ssdeep_ngram="BaieWesVyaZsBeWes"` |
| 使用产品家族搜索 | `sys.family` | 模糊搜索 | `sys.family="TUF Gaming"` |
| 使用硬件制造商搜索 | `sys.manufacturer` | 模糊搜索 | `sys.manufacturer="ASUSTeK"` |
| 使用硬件型号搜索 | `sys.product_name` | 模糊搜索 | `sys.product_name="ASUS TUF Gaming"` |
| 使用设备序列号搜索 | `sys.serial_number` | 精确搜索 | `sys.serial_number="SSN12345678901234567"` |
| 使用SKU搜索 | `sys.sku` | 精确搜索 | `sys.sku="Default string"` |
| 使用UUID搜索 | `sys.uuid` | 精确搜索 | `sys.uuid="03000200-0400-0500-0006-000700080009"` |
| 使用硬件版本号搜索 | `sys.version` | 精确搜索 | `sys.version="1.0"` |
| 使用威胁等级分析时间搜索 | `threat.last_analysis_date` | 范围搜索 | `threat.last_analysis_date="2026/01/01-2026/12/31"` |
| 使用威胁等级搜索 | `threat.level` | 精确搜索 | `threat.level="SEVERITY_NONE"` |
| 使用威胁等级描述搜索 | `threat.level_description` | 模糊搜索 | `threat.level_description="No severity score data"` |
| 使用威胁评分版本搜索 | `threat.version` | 范围搜索 | `threat.version="1-10"` |
| 使用文件提交次数搜索 | `times_submit` | 范围搜索 | `times_submit="1-1000"` |
| 使用文档采集时间搜索 | `timestamp` | 范围搜索 | `timestamp="2026/03/01 00:00:00-2026/03/31 23:59:59"` |
| 使用独立提交源数量搜索 | `unique_sources` | 范围搜索 | `unique_sources="1-100"` |
| 使用厂商名称出现频次搜索 | `vendor.count` | 范围搜索 | `vendor.count="1-1000"` |
| 使用固件中出现的厂商名称搜索 | `vendor.name` | 模糊搜索 | `vendor.name="Lenovo"` |
| 使用vhash搜索 | `vhash` | 精确搜索 | `vhash="31db346edf9e18815009f887d0ae0818"` |

Count: 70
