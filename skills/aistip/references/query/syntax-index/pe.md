# Type-specific fields: pe

Source: authoring `syntax/pe.json` (latest index, 2026-08-04).
Query token = table **Field**; ES mapping is backend only (do not put ES path in `-q` unless example shows it).

## Index: `pe_latest_index`

| Field | Search kind | Example | ES (info) |
|-------|-------------|---------|-----------|
| `analysis.confirmed-timeout` | 范围搜索 | `analysis.confirmed-timeout="1-5"` | last_analysis.stats.confirmed-timeout=range |
| `analysis.failure` | 范围搜索 | `analysis.failure="1-5"` | last_analysis.stats.failure=range |
| `analysis.harmless` | 范围搜索 | `analysis.harmless="0-5"` | last_analysis.stats.harmless=range |
| `analysis.malicious` | 范围搜索 | `analysis.malicious="10-50"` | last_analysis.stats.malicious=range |
| `analysis.md_ml_confidence` | 精确搜索 | `analysis.md_ml_confidence="A"` | pop_threat_class.md_info.ml_confidence=term |
| `analysis.md_ml_result` | 模糊搜索 | `analysis.md_ml_result="Malware"` | pop_threat_class.md_info.ml_result=match_phrase |
| `analysis.md_yara_confidence` | 精确搜索 | `analysis.md_yara_confidence="A"` | pop_threat_class.md_info.yara_confidence=term |
| `analysis.md_yara_result` | 模糊搜索 | `analysis.md_yara_result="Greyware"` | pop_threat_class.md_info.yara_result=match_phrase |
| `analysis.suspicious` | 范围搜索 | `analysis.suspicious="5-20"` | last_analysis.stats.suspicious=range |
| `analysis.timeout` | 范围搜索 | `analysis.timeout="1-5"` | last_analysis.stats.timeout=range |
| `analysis.type-unsupported` | 范围搜索 | `analysis.type-unsupported="1-5"` | last_analysis.stats.type-unsupported=range |
| `analysis.undetected` | 范围搜索 | `analysis.undetected="0-10"` | last_analysis.stats.undetected=range |
| `authentihash` | 精确搜索 | `authentihash="d3fba1e8681f3696f2e6689a859d2c0241c8efee51841ca62eba765d4859504a"` | hash.authentihash=term |
| `autostart.entry` | 精确搜索 | `autostart.entry="Au_.exe"` | autostart_locations.entry=match_phrase |
| `autostart.location` | 精确搜索 | `autostart.location="HKCU\\Control Panel\\Desktop"` | autostart_locations.location=term |
| `compile_time` | 范围搜索 | `compile_time="2020/01/01-2020/05/01"` | fileinfo.compile_time=range |
| `compiler` | 模糊搜索 | `compiler="VC++ 6.0"` | fileinfo.compiler_product_versions=match_phrase... |
| `dhash` | 模糊搜索 | `dhash="004000736ce6cae4"` | icon.dhash=fuzzy_dhash |
| `domain` | 模糊搜索 | `domain="host.screenconnectsoftware.com"` | malware_config.net_info.domain=match_phrase |
| `domain.suffix` | 后缀搜索 | `domain.suffix="screenconnectsoftware.com"` | malware_config.net_info.domain.suffix=term |
| `entry_point` | 范围搜索 | `entry_point="0x1000-0x2000"` | fileinfo.entry_point=range |
| `exports` | 模糊搜索 | `exports="InstallHook"` | fileinfo.exports=match_phrase |
| `filename` | 模糊搜索 | `filename="XPKey"` | names=match_phrase |
| `filetype` | 模糊搜索 | `filetype="peexe"` | fileinfo.vt_filetype.type_tags.keyword=term, de... |
| `filetype_desc` | 模糊搜索 | `filetype_desc="Win32 DLL"` | fileinfo.vt_filetype.type_desc=match_phrase |
| `icon.dhash` | 模糊搜索 | `icon.dhash="004000736ce6cae4"` | icon.dhash=fuzzy_dhash |
| `imphash` | 精确搜索 | `imphash="18aa3bfaa84be1ab53e88f32ed87270c"` | hash.imphash=term |
| `import_libname` | 模糊搜索 | `import_libname="KERNEL32.dll"` | fileinfo.import_list.lib_name=match_phrase |
| `imports` | 模糊搜索 | `imports="Sleep"` | fileinfo.import_list.imported_funcs=match_phrase |
| `ip` | 精确搜索 | `ip="185.156.72.96"` | malware_config.net_info.ip=term |
| `last_submission_date` | 范围搜索 | `last_submission_date="2023/01/01-2023/12/31"` | last_submission_date=range |
| `machine` | 精确搜索 | `machine="332"` | fileinfo.machine_type=term |
| `magic_desc` | 模糊搜索 | `magic_desc="PE32 executable"` | fileinfo.magic_desc=match_phrase |
| `malware.mutexes` | 精确搜索 | `malware.mutexes=")!VoqA.I2"` | malware_config.mutexes=term |
| `malware.registry.key` | 模糊搜索 | `malware.registry.key="Software\\Microsoft\\Windows\\CurrentVersion\\Run"` | malware_config.registry.key=match_phrase |
| `malware.registry.value` | 模糊搜索 | `malware.registry.value="8VCXBFE7-MUN-76BY-4IP3-6D8PBZW7MP3X"` | malware_config.registry.value=match_phrase |
| `overlay.chi2` | 范围搜索 | `overlay.chi2="1000.22-16515.5"` | fileinfo.overlay.chi2=range |
| `overlay.entropy` | 范围搜索 | `overlay.entropy="6.0-8.0"` | fileinfo.overlay.entropy=range |
| `overlay.md5` | 精确搜索 | `overlay.md5="82dc6b164bc518cfaa018117acd39f5d"` | fileinfo.overlay.md5=term |
| `overlay.offset` | 范围搜索 | `overlay.offset="51000-52000"` | fileinfo.overlay.offset=range |
| `overlay.size` | 范围搜索 | `overlay.size="1000-2000"` | fileinfo.overlay.size=range |
| `pdb` | 模糊搜索 | `pdb="CNEXT.pdb"` | fileinfo.debug.codeview.name=match_phrase |
| `port` | 范围搜索 | `port="443"` | malware_config.net_info.port=term |
| `resource.chi2` | 范围搜索 | `resource.chi2="51336.23-55336.23"` | fileinfo.resource_details.chi2=range |
| `resource.entropy` | 范围搜索 | `resource.entropy="6.0-8.0"` | fileinfo.resource_details.entropy=range |
| `resource.filetype` | 精确搜索 | `resource.filetype="XML"` | fileinfo.resource_details.filetype=term |
| `resource.lang` | 模糊搜索 | `resource.lang="CHINESE SIMPLIFIED"` | fileinfo.resource_details.lang=match_phrase |
| `resource.sha256` | 精确搜索 | `resource.sha256="4bb79dcea0a901f7d9eac5aa05728ae92acb42e0cb22e5dd14134f4421a3d8df"` | fileinfo.resource_details.sha256=term |
| `rich_pe_header_hash` | 精确搜索 | `rich_pe_header_hash="a38a5aa41c1ebb7edbe065226fd1e502"` | hash.rich_pe_header_hash=term |
| `sandbox.cate` | 精确搜索 | `sandbox.cate="malicious"` | sandbox_verdicts.category=term |
| `sandbox.confidence` | 范围搜索 | `sandbox.confidence="90-100"` | sandbox_verdicts.confidence=range |
| `sandbox.malware_classification` | 精确搜索 | `sandbox.malware_classification="TROJAN"` | sandbox_verdicts.malware_classification=term |
| `sandbox.malware_names` | 精确搜索 | `sandbox.malware_names="AgentTesla"` | sandbox_verdicts.malware_names=term |
| `sandbox.name` | 精确搜索 | `sandbox.name="Zenbox"` | sandbox_verdicts.sandbox_name=term |
| `section.bss.chi2` | 范围搜索 | `section.bss.chi2="10000.01-100000.02"` | fileinfo.sections_common.bss.chi2=range |
| `section.bss.entropy` | 范围搜索 | `section.bss.entropy="6.0-8.0"` | fileinfo.sections_common.bss.entropy=range |
| `section.bss.flags` | 精确搜索 | `section.bss.flags="rx"` | fileinfo.sections_common.bss.flags.keyword=term |
| `section.bss.md5` | 精确搜索 | `section.bss.md5="4faa69869dd0e70e7b976fff6181d570"` | fileinfo.sections_common.bss.md5=term |
| `section.bss.raw_size` | 范围搜索 | `section.bss.raw_size="1000-2000"` | fileinfo.sections_common.bss.raw_size=range |
| `section.bss.virtual_addr` | 范围搜索 | `section.bss.virtual_addr="4096-4096"` | fileinfo.sections_common.bss.virtual_address=range |
| `section.bss.virtual_size` | 范围搜索 | `section.bss.virtual_size="10000-20000"` | fileinfo.sections_common.bss.virtual_size=range |
| `section.chi2` | 范围搜索 | `section.chi2="10000.01-100000.02"` | fileinfo.sections.chi2=range |
| `section.cormeta.chi2` | 范围搜索 | `section.cormeta.chi2="10000.01-100000.02"` | fileinfo.sections_common.cormeta.chi2=range |
| `section.cormeta.entropy` | 范围搜索 | `section.cormeta.entropy="6.0-8.0"` | fileinfo.sections_common.cormeta.entropy=range |
| `section.cormeta.flags` | 精确搜索 | `section.cormeta.flags="rx"` | fileinfo.sections_common.cormeta.flags.keyword=... |
| `section.cormeta.md5` | 精确搜索 | `section.cormeta.md5="4faa69869dd0e70e7b976fff6181d570"` | fileinfo.sections_common.cormeta.md5=term |
| `section.cormeta.raw_size` | 范围搜索 | `section.cormeta.raw_size="1000-2000"` | fileinfo.sections_common.cormeta.raw_size=range |
| `section.cormeta.virtual_addr` | 范围搜索 | `section.cormeta.virtual_addr="4096-4096"` | fileinfo.sections_common.cormeta.virtual_addres... |
| `section.cormeta.virtual_size` | 范围搜索 | `section.cormeta.virtual_size="10000-20000"` | fileinfo.sections_common.cormeta.virtual_size=r... |
| `section.data.chi2` | 范围搜索 | `section.data.chi2="10000.01-100000.02"` | fileinfo.sections_common.data.chi2=range |
| `section.data.entropy` | 范围搜索 | `section.data.entropy="6.0-8.0"` | fileinfo.sections_common.data.entropy=range |
| `section.data.flags` | 精确搜索 | `section.data.flags="rx"` | fileinfo.sections_common.data.flags.keyword=term |
| `section.data.md5` | 精确搜索 | `section.data.md5="4faa69869dd0e70e7b976fff6181d570"` | fileinfo.sections_common.data.md5=term |
| `section.data.raw_size` | 范围搜索 | `section.data.raw_size="1000-2000"` | fileinfo.sections_common.data.raw_size=range |
| `section.data.virtual_addr` | 范围搜索 | `section.data.virtual_addr="4096-4096"` | fileinfo.sections_common.data.virtual_address=r... |
| `section.data.virtual_size` | 范围搜索 | `section.data.virtual_size="10000-20000"` | fileinfo.sections_common.data.virtual_size=range |
| `section.debug.chi2` | 范围搜索 | `section.debug.chi2="10000.01-100000.02"` | fileinfo.sections_common.debug.chi2=range |
| `section.debug.entropy` | 范围搜索 | `section.debug.entropy="6.0-8.0"` | fileinfo.sections_common.debug.entropy=range |
| `section.debug.flags` | 精确搜索 | `section.debug.flags="rx"` | fileinfo.sections_common.debug.flags.keyword=term |
| `section.debug.md5` | 精确搜索 | `section.debug.md5="4faa69869dd0e70e7b976fff6181d570"` | fileinfo.sections_common.debug.md5=term |
| `section.debug.raw_size` | 范围搜索 | `section.debug.raw_size="1000-2000"` | fileinfo.sections_common.debug.raw_size=range |
| `section.debug.virtual_addr` | 范围搜索 | `section.debug.virtual_addr="4096-4096"` | fileinfo.sections_common.debug.virtual_address=... |
| `section.debug.virtual_size` | 范围搜索 | `section.debug.virtual_size="10000-20000"` | fileinfo.sections_common.debug.virtual_size=range |
| `section.edata.chi2` | 范围搜索 | `section.edata.chi2="10000.01-100000.02"` | fileinfo.sections_common.edata.chi2=range |
| `section.edata.entropy` | 范围搜索 | `section.edata.entropy="6.0-8.0"` | fileinfo.sections_common.edata.entropy=range |
| `section.edata.flags` | 精确搜索 | `section.edata.flags="rx"` | fileinfo.sections_common.edata.flags.keyword=term |
| `section.edata.md5` | 精确搜索 | `section.edata.md5="4faa69869dd0e70e7b976fff6181d570"` | fileinfo.sections_common.edata.md5=term |
| `section.edata.raw_size` | 范围搜索 | `section.edata.raw_size="1000-2000"` | fileinfo.sections_common.edata.raw_size=range |
| `section.edata.virtual_addr` | 范围搜索 | `section.edata.virtual_addr="4096-4096"` | fileinfo.sections_common.edata.virtual_address=... |
| `section.edata.virtual_size` | 范围搜索 | `section.edata.virtual_size="10000-20000"` | fileinfo.sections_common.edata.virtual_size=range |
| `section.entropy` | 范围搜索 | `section.entropy="6.0-8.0"` | fileinfo.sections.entropy=range |
| `section.flags` | 精确搜索 | `section.flags="rx"` | fileinfo.sections.flags.keyword=term |
| `section.idata.chi2` | 范围搜索 | `section.idata.chi2="10000.01-100000.02"` | fileinfo.sections_common.idata.chi2=range |
| `section.idata.entropy` | 范围搜索 | `section.idata.entropy="6.0-8.0"` | fileinfo.sections_common.idata.entropy=range |
| `section.idata.flags` | 精确搜索 | `section.idata.flags="rx"` | fileinfo.sections_common.idata.flags.keyword=term |
| `section.idata.md5` | 精确搜索 | `section.idata.md5="4faa69869dd0e70e7b976fff6181d570"` | fileinfo.sections_common.idata.md5=term |
| `section.idata.raw_size` | 范围搜索 | `section.idata.raw_size="1000-2000"` | fileinfo.sections_common.idata.raw_size=range |
| `section.idata.virtual_addr` | 范围搜索 | `section.idata.virtual_addr="4096-4096"` | fileinfo.sections_common.idata.virtual_address=... |
| `section.idata.virtual_size` | 范围搜索 | `section.idata.virtual_size="10000-20000"` | fileinfo.sections_common.idata.virtual_size=range |
| `section.md5` | 精确搜索 | `section.md5="4faa69869dd0e70e7b976fff6181d570"` | fileinfo.sections.md5=term |
| `section.name` | 模糊搜索 | `section.name=".text"` | fileinfo.sections.name=match_phrase |
| `section.pdata.chi2` | 范围搜索 | `section.pdata.chi2="10000.01-100000.02"` | fileinfo.sections_common.pdata.chi2=range |
| `section.pdata.entropy` | 范围搜索 | `section.pdata.entropy="6.0-8.0"` | fileinfo.sections_common.pdata.entropy=range |
| `section.pdata.flags` | 精确搜索 | `section.pdata.flags="rx"` | fileinfo.sections_common.pdata.flags.keyword=term |
| `section.pdata.md5` | 精确搜索 | `section.pdata.md5="4faa69869dd0e70e7b976fff6181d570"` | fileinfo.sections_common.pdata.md5=term |
| `section.pdata.raw_size` | 范围搜索 | `section.pdata.raw_size="1000-2000"` | fileinfo.sections_common.pdata.raw_size=range |
| `section.pdata.virtual_addr` | 范围搜索 | `section.pdata.virtual_addr="4096-4096"` | fileinfo.sections_common.pdata.virtual_address=... |
| `section.pdata.virtual_size` | 范围搜索 | `section.pdata.virtual_size="10000-20000"` | fileinfo.sections_common.pdata.virtual_size=range |
| `section.raw_size` | 范围搜索 | `section.raw_size="1000-2000"` | fileinfo.sections.raw_size=range |
| `section.rdata.chi2` | 范围搜索 | `section.rdata.chi2="10000.01-100000.02"` | fileinfo.sections_common.rdata.chi2=range |
| `section.rdata.entropy` | 范围搜索 | `section.rdata.entropy="6.0-8.0"` | fileinfo.sections_common.rdata.entropy=range |
| `section.rdata.flags` | 精确搜索 | `section.rdata.flags="rx"` | fileinfo.sections_common.rdata.flags.keyword=term |
| `section.rdata.md5` | 精确搜索 | `section.rdata.md5="4faa69869dd0e70e7b976fff6181d570"` | fileinfo.sections_common.rdata.md5=term |
| `section.rdata.raw_size` | 范围搜索 | `section.rdata.raw_size="1000-2000"` | fileinfo.sections_common.rdata.raw_size=range |
| `section.rdata.virtual_addr` | 范围搜索 | `section.rdata.virtual_addr="4096-4096"` | fileinfo.sections_common.rdata.virtual_address=... |
| `section.rdata.virtual_size` | 范围搜索 | `section.rdata.virtual_size="10000-20000"` | fileinfo.sections_common.rdata.virtual_size=range |
| `section.reloc.chi2` | 范围搜索 | `section.reloc.chi2="10000.01-100000.02"` | fileinfo.sections_common.reloc.chi2=range |
| `section.reloc.entropy` | 范围搜索 | `section.reloc.entropy="6.0-8.0"` | fileinfo.sections_common.reloc.entropy=range |
| `section.reloc.flags` | 精确搜索 | `section.reloc.flags="rx"` | fileinfo.sections_common.reloc.flags.keyword=term |
| `section.reloc.md5` | 精确搜索 | `section.reloc.md5="4faa69869dd0e70e7b976fff6181d570"` | fileinfo.sections_common.reloc.md5=term |
| `section.reloc.raw_size` | 范围搜索 | `section.reloc.raw_size="1000-2000"` | fileinfo.sections_common.reloc.raw_size=range |
| `section.reloc.virtual_addr` | 范围搜索 | `section.reloc.virtual_addr="4096-4096"` | fileinfo.sections_common.reloc.virtual_address=... |
| `section.reloc.virtual_size` | 范围搜索 | `section.reloc.virtual_size="10000-20000"` | fileinfo.sections_common.reloc.virtual_size=range |
| `section.rsrc.chi2` | 范围搜索 | `section.rsrc.chi2="10000.01-100000.02"` | fileinfo.sections_common.rsrc.chi2=range |
| `section.rsrc.entropy` | 范围搜索 | `section.rsrc.entropy="6.0-8.0"` | fileinfo.sections_common.rsrc.entropy=range |
| `section.rsrc.flags` | 精确搜索 | `section.rsrc.flags="rx"` | fileinfo.sections_common.rsrc.flags.keyword=term |
| `section.rsrc.md5` | 精确搜索 | `section.rsrc.md5="4faa69869dd0e70e7b976fff6181d570"` | fileinfo.sections_common.rsrc.md5=term |
| `section.rsrc.raw_size` | 范围搜索 | `section.rsrc.raw_size="1000-2000"` | fileinfo.sections_common.rsrc.raw_size=range |
| `section.rsrc.virtual_addr` | 范围搜索 | `section.rsrc.virtual_addr="4096-4096"` | fileinfo.sections_common.rsrc.virtual_address=r... |
| `section.rsrc.virtual_size` | 范围搜索 | `section.rsrc.virtual_size="10000-20000"` | fileinfo.sections_common.rsrc.virtual_size=range |
| `section.text.chi2` | 范围搜索 | `section.text.chi2="10000.01-100000.02"` | fileinfo.sections_common.text.chi2=range |
| `section.text.entropy` | 范围搜索 | `section.text.entropy="6.0-8.0"` | fileinfo.sections_common.text.entropy=range |
| `section.text.flags` | 精确搜索 | `section.text.flags="rx"` | fileinfo.sections_common.text.flags.keyword=term |
| `section.text.md5` | 精确搜索 | `section.text.md5="4faa69869dd0e70e7b976fff6181d570"` | fileinfo.sections_common.text.md5=term |
| `section.text.raw_size` | 范围搜索 | `section.text.raw_size="1000-2000"` | fileinfo.sections_common.text.raw_size=range |
| `section.text.virtual_addr` | 范围搜索 | `section.text.virtual_addr="4096-4096"` | fileinfo.sections_common.text.virtual_address=r... |
| `section.text.virtual_size` | 范围搜索 | `section.text.virtual_size="10000-20000"` | fileinfo.sections_common.text.virtual_size=range |
| `section.tls.chi2` | 范围搜索 | `section.tls.chi2="10000.01-100000.02"` | fileinfo.sections_common.tls.chi2=range |
| `section.tls.entropy` | 范围搜索 | `section.tls.entropy="6.0-8.0"` | fileinfo.sections_common.tls.entropy=range |
| `section.tls.flags` | 精确搜索 | `section.tls.flags="rx"` | fileinfo.sections_common.tls.flags.keyword=term |
| `section.tls.md5` | 精确搜索 | `section.tls.md5="4faa69869dd0e70e7b976fff6181d570"` | fileinfo.sections_common.tls.md5=term |
| `section.tls.raw_size` | 范围搜索 | `section.tls.raw_size="1000-2000"` | fileinfo.sections_common.tls.raw_size=range |
| `section.tls.virtual_addr` | 范围搜索 | `section.tls.virtual_addr="4096-4096"` | fileinfo.sections_common.tls.virtual_address=range |
| `section.tls.virtual_size` | 范围搜索 | `section.tls.virtual_size="10000-20000"` | fileinfo.sections_common.tls.virtual_size=range |
| `section.virtual_addr` | 范围搜索 | `section.virtual_addr="4096-4096"` | fileinfo.sections.virtual_address=range |
| `section.virtual_size` | 范围搜索 | `section.virtual_size="10000-20000"` | fileinfo.sections.virtual_size=range |
| `sig.signer_algorithm` | 精确搜索 | `sig.signer_algorithm="sha1RSA"` | signature.cert_info.algorithm=term |
| `sig.signer_from` | 范围搜索 | `sig.signer_from="2020/01/01-2025/01/01"` | signature.cert_info.from=range |
| `sig.signer_issuer` | 模糊搜索 | `sig.signer_issuer="VeriSign"` | signature.cert_info.issuer=match_phrase |
| `sig.signer_name` | 模糊搜索 | `sig.signer_name="NetSarang Computer, Inc"` | signature.cert_info.name=match_phrase |
| `sig.signer_serialnumber` | 精确搜索 | `sig.signer_serialnumber="14 D4 78 5D 09 B3 8E E8 D2 52 EB C0 2F B1 1E C1"` | signature.cert_info.serialnumber=term |
| `sig.signer_status` | 模糊搜索 | `sig.signer_status="valid"` | signature.cert_info.status=match_phrase |
| `sig.signer_thumbprint` | 精确搜索 | `sig.signer_thumbprint="B13B89BABC4F77D681ADEFB714EE6090146079D1"` | signature.cert_info.thumbprint=term |
| `sig.signer_to` | 范围搜索 | `sig.signer_to="2020/01/01-2025/01/01"` | signature.cert_info.to=range |
| `sig.signer_usage` | 精确搜索 | `sig.signer_usage="Code Signing"` | signature.cert_info.usage=term |
| `sig.signing_date` | 范围搜索 | `sig.signing_date="2020/01/01-2025/01/01"` | signature.signing_date=range |
| `sig.verified` | 精确搜索 | `sig.verified="Signed"` | signature.verified=term |
| `size` | 范围搜索 | `size="100-5000"` | fileinfo.size=range |
| `ssdeep_ngram` | 模糊搜索 | `ssdeep_ngram="pnLnp+SGhJJ67vlkaHICi/dvZj9JoaOu8Osa0CA8ztvwnoqdDQjes0061XibPpwvBLnprGhS7...` | sim_hash.ssdeep.ssdeep_ngram=fuzzy_ssdeep_ngram |
| `subsystem_ver` | 精确搜索 | `subsystem_ver="10.0"` | exiftool.target_environment.subsystem_version.k... |
| `times_submit` | 范围搜索 | `times_submit="1-10"` | times_submitted=range |

