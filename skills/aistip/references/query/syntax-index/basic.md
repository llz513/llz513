# Common query fields (basic — all sample types)

Source: authoring `syntax/basic.json` (latest index, 2026-08-04).
Query token = table **Field**; ES mapping is backend only (do not put ES path in `-q` unless example shows it).

## Index: `basic_latest_index`

| Field | Search kind | Example | ES (info) |
|-------|-------------|---------|-----------|
| `analysis.date` | 范围搜索 | `analysis.date="2026/07/01 00:00:00-2026/07/01 23:59:59"` | last_analysis.date=range |
| `analysis.md_confidence` | 精确搜索 | `analysis.md_confidence="A"` | pop_threat_class.md_info.confidence=term |
| `analysis.md_result` | 模糊搜索 | `analysis.md_result="Trojan.HTML.Ramnit"` | pop_threat_class.md_info.result=match_phrase |
| `analysis.result_infos` | 模糊搜索 | `analysis.result_infos="..."` | last_analysis.result_infos=match_phrase |
| `analysis.results.category` | 精确搜索 | `last_analysis.results.category="..."` | last_analysis.results.category=term |
| `analysis.results.engine_name` | 模糊搜索 | `last_analysis.results.engine_name="..."` | last_analysis.results.engine_name=match_phrase |
| `analysis.results.engine_update` | 范围搜索 | `last_analysis.results.engine_update="2026/07/01 00:00:00-2026/07/01 23:59:59"` | last_analysis.results.engine_update=range |
| `analysis.results.engine_version` | 模糊搜索 | `last_analysis.results.engine_version="..."` | last_analysis.results.engine_version=match_phrase |
| `analysis.results.method` | 精确搜索 | `last_analysis.results.method="..."` | last_analysis.results.method=term |
| `analysis.results.result` | 模糊搜索 | `last_analysis.results.result="..."` | last_analysis.results.result=match_phrase |
| `analysis.stats.harmless` | 范围搜索 | `last_analysis.stats.harmless="0-10"` | last_analysis.stats.harmless=range |
| `analysis.stats.malicious` | 范围搜索 | `last_analysis.stats.malicious="0-10"` | last_analysis.stats.malicious=range |
| `analysis.stats.suspicious` | 范围搜索 | `last_analysis.stats.suspicious="0-10"` | last_analysis.stats.suspicious=range |
| `analysis.stats.undetected` | 范围搜索 | `last_analysis.stats.undetected="0-10"` | last_analysis.stats.undetected=range |
| `autostart_locations.entry` | 模糊搜索 | `autostart_locations.entry="..."` | autostart_locations.entry=match_phrase |
| `autostart_locations.location` | 模糊搜索 | `autostart_locations.location="..."` | autostart_locations.location=match_phrase |
| `capabilities_tags` | 模糊搜索 | `capabilities_tags="..."` | capabilities_tags=match_phrase |
| `community_total_votes.harmless` | 范围搜索 | `community_total_votes.harmless="0-10"` | community_total_votes.harmless=range |
| `community_total_votes.malicious` | 范围搜索 | `community_total_votes.malicious="0-10"` | community_total_votes.malicious=range |
| `crowdsourced_ids_results.alert_severity` | 精确搜索 | `crowdsourced_ids_results.alert_severity="..."` | crowdsourced_ids_results.alert_severity=term |
| `crowdsourced_ids_results.rule_category` | 模糊搜索 | `crowdsourced_ids_results.rule_category="..."` | crowdsourced_ids_results.rule_category=match_ph... |
| `crowdsourced_ids_results.rule_id` | 精确搜索 | `crowdsourced_ids_results.rule_id="..."` | crowdsourced_ids_results.rule_id=term |
| `crowdsourced_ids_results.rule_msg` | 模糊搜索 | `crowdsourced_ids_results.rule_msg="..."` | crowdsourced_ids_results.rule_msg=match_phrase |
| `crowdsourced_ids_stats.high` | 范围搜索 | `crowdsourced_ids_stats.high="0-10"` | crowdsourced_ids_stats.high=range |
| `crowdsourced_ids_stats.info` | 范围搜索 | `crowdsourced_ids_stats.info="0-10"` | crowdsourced_ids_stats.info=range |
| `crowdsourced_ids_stats.low` | 范围搜索 | `crowdsourced_ids_stats.low="0-10"` | crowdsourced_ids_stats.low=range |
| `crowdsourced_ids_stats.medium` | 范围搜索 | `crowdsourced_ids_stats.medium="0-10"` | crowdsourced_ids_stats.medium=range |
| `crowdsourced_yara_results.match_date` | 范围搜索 | `crowdsourced_yara_results.match_date="2026/07/01 00:00:00-2026/07/01 23:59:59"` | crowdsourced_yara_results.match_date=range |
| `crowdsourced_yara_results.match_in_subfile` | 精确搜索 | `crowdsourced_yara_results.match_in_subfile="true"` | crowdsourced_yara_results.match_in_subfile=term |
| `crowdsourced_yara_results.rule_name` | 精确搜索 | `crowdsourced_yara_results.rule_name="..."` | crowdsourced_yara_results.rule_name=term |
| `crowdsourced_yara_results.ruleset_id` | 精确搜索 | `crowdsourced_yara_results.ruleset_id="..."` | crowdsourced_yara_results.ruleset_id=term |
| `detectiteasy.filetype` | 模糊搜索 | `detectiteasy.filetype="..."` | detectiteasy.filetype=match_phrase |
| `detectiteasy.values.info` | 模糊搜索 | `detectiteasy.values.info="..."` | detectiteasy.values.info=match_phrase |
| `detectiteasy.values.name` | 模糊搜索 | `detectiteasy.values.name="..."` | detectiteasy.values.name=match_phrase |
| `detectiteasy.values.type` | 模糊搜索 | `detectiteasy.values.type="..."` | detectiteasy.values.type=match_phrase |
| `detectiteasy.values.version` | 模糊搜索 | `detectiteasy.values.version="..."` | detectiteasy.values.version=match_phrase |
| `first_collection_time` | 范围搜索 | `first_collection_time="2026/07/01 00:00:00-2026/07/01 23:59:59"` | first_collection_time=range |
| `first_seen_date` | 范围搜索 | `first_seen_date="2026/07/01 00:00:00-2026/07/01 23:59:59"` | first_seen_date=range |
| `first_submission_date` | 范围搜索 | `first_submission_date="2026/07/01 00:00:00-2026/07/01 23:59:59"` | first_submission_date=range |
| `icon.md5` | 精确搜索 | `icon.md5="82a03754d826ef1c52a3ec6fade62f92"` | icon.md5=term |
| `magika` | 精确搜索 | `magika="..."` | magika=term |
| `malware.cate` | 模糊搜索 | `malware.cate="trojan"` | pop_threat_class.category=match_phrase |
| `malware.family` | 模糊搜索 | `malware.family="ramnit"` | pop_threat_class.name=match_phrase |
| `malware_config.alt_names` | 模糊搜索 | `malware_config.alt_names="..."` | malware_config.alt_names=match_phrase |
| `malware_config.campaign_ids` | 模糊搜索 | `malware_config.campaign_ids="..."` | malware_config.campaign_ids=match_phrase |
| `malware_config.family` | 模糊搜索 | `malware_config.family="..."` | malware_config.family=match_phrase |
| `malware_config.mutexes` | 模糊搜索 | `malware_config.mutexes="..."` | malware_config.mutexes=match_phrase |
| `malware_config.net_info.categories` | 模糊搜索 | `malware_config.net_info.categories="..."` | malware_config.net_info.categories=match_phrase |
| `malware_config.net_info.domain` | 模糊搜索 | `malware_config.net_info.domain="..."` | malware_config.net_info.domain=match_phrase |
| `malware_config.net_info.domain.suffix` | 模糊搜索 | `malware_config.net_info.domain.suffix="example.com"` | malware_config.net_info.domain.suffix=match_phrase |
| `malware_config.net_info.ip` | 精确搜索 | `malware_config.net_info.ip="1.1.1.1"` | malware_config.net_info.ip=term |
| `malware_config.net_info.port` | 范围搜索 | `malware_config.net_info.port="0-65535"` | malware_config.net_info.port=range |
| `malware_config.net_info.url` | 模糊搜索 | `malware_config.net_info.url="http://example.com/a/b"` | malware_config.net_info.url=match_phrase |
| `malware_config.registry.key` | 模糊搜索 | `malware_config.registry.key="..."` | malware_config.registry.key=match_phrase |
| `malware_config.registry.value` | 模糊搜索 | `malware_config.registry.value="..."` | malware_config.registry.value=match_phrase |
| `md5` | 精确搜索 | `md5="3f1568f7d63e6a6ef75daddc32219973"` | hash.md5=term |
| `meaningful_name` | 模糊搜索 | `meaningful_name="..."` | meaningful_name=match_phrase |
| `names` | 模糊搜索 | `names="..."` | names=match_phrase |
| `packers` | 模糊搜索 | `packers="..."` | packers=match_phrase |
| `pop_threat_class.category` | 精确搜索 | `pop_threat_class.category="..."` | pop_threat_class.category=term |
| `pop_threat_class.md_info.confidence` | 精确搜索 | `pop_threat_class.md_info.confidence="..."` | pop_threat_class.md_info.confidence=term |
| `pop_threat_class.md_info.ml_confidence` | 精确搜索 | `pop_threat_class.md_info.ml_confidence="..."` | pop_threat_class.md_info.ml_confidence=term |
| `pop_threat_class.md_info.ml_result` | 模糊搜索 | `pop_threat_class.md_info.ml_result="..."` | pop_threat_class.md_info.ml_result=match_phrase |
| `pop_threat_class.md_info.result` | 模糊搜索 | `pop_threat_class.md_info.result="..."` | pop_threat_class.md_info.result=match_phrase |
| `pop_threat_class.md_info.yara_confidence` | 精确搜索 | `pop_threat_class.md_info.yara_confidence="..."` | pop_threat_class.md_info.yara_confidence=term |
| `pop_threat_class.md_info.yara_result` | 模糊搜索 | `pop_threat_class.md_info.yara_result="..."` | pop_threat_class.md_info.yara_result=match_phrase |
| `pop_threat_class.name` | 精确搜索 | `pop_threat_class.name="..."` | pop_threat_class.name=term |
| `pop_threat_class.suggested_threat_label` | 模糊搜索 | `pop_threat_class.suggested_threat_label="..."` | pop_threat_class.suggested_threat_label=match_p... |
| `reputation` | 范围搜索 | `reputation="-100-100"` | reputation=range |
| `sandbox_verdicts.category` | 精确搜索 | `sandbox_verdicts.category="..."` | sandbox_verdicts.category=term |
| `sandbox_verdicts.confidence` | 范围搜索 | `sandbox_verdicts.confidence="0-100"` | sandbox_verdicts.confidence=range |
| `sandbox_verdicts.malware_classification` | 模糊搜索 | `sandbox_verdicts.malware_classification="..."` | sandbox_verdicts.malware_classification=match_p... |
| `sandbox_verdicts.malware_names` | 模糊搜索 | `sandbox_verdicts.malware_names="..."` | sandbox_verdicts.malware_names=match_phrase |
| `sandbox_verdicts.sandbox_name` | 模糊搜索 | `sandbox_verdicts.sandbox_name="..."` | sandbox_verdicts.sandbox_name=match_phrase |
| `sha1` | 精确搜索 | `sha1="e7fe164a2e2d52907db1df8754a3e0c35d2d1a66"` | hash.sha1=term |
| `sha256` | 精确搜索 | `sha256="eaeb33407e812209aac58bd6bf3f681472ffe6badea4080b406b04df2fa955ce"` | hash.sha256=term |
| `sigma_analysis_results.rule_id` | 精确搜索 | `sigma_analysis_results.rule_id="..."` | sigma_analysis_results.rule_id=term |
| `sigma_analysis_results.rule_level` | 精确搜索 | `sigma_analysis_results.rule_level="..."` | sigma_analysis_results.rule_level=term |
| `sigma_analysis_results.rule_title` | 模糊搜索 | `sigma_analysis_results.rule_title="..."` | sigma_analysis_results.rule_title=match_phrase |
| `sigma_analysis_stats.critical` | 范围搜索 | `sigma_analysis_stats.critical="0-10"` | sigma_analysis_stats.critical=range |
| `sigma_analysis_stats.high` | 范围搜索 | `sigma_analysis_stats.high="0-10"` | sigma_analysis_stats.high=range |
| `sigma_analysis_stats.low` | 范围搜索 | `sigma_analysis_stats.low="0-10"` | sigma_analysis_stats.low=range |
| `sigma_analysis_stats.medium` | 范围搜索 | `sigma_analysis_stats.medium="0-10"` | sigma_analysis_stats.medium=range |
| `sim_hash.tlsh.tlsh` | 精确搜索 | `sim_hash.tlsh.tlsh="..."` | sim_hash.tlsh.tlsh=term |
| `source` | 模糊搜索 | `source="..."` | source=match_phrase |
| `ssdeep` | 精确搜索 | `ssdeep="6144:pnLnp+SGhJJ67vlkaHICi/dvZj9JoaOu8Osa0CA8ztvwnoqdDQjes0061XibPpwv:BLnprGhS7...` | sim_hash.ssdeep.ssdeep=term |
| `submission_date` | 范围搜索 | `last_submission_date="2026/07/01 00:00:00-2026/07/01 23:59:59"` | last_submission_date=range |
| `threat_severity.data.can_be_detonated` | 精确搜索 | `threat_severity.data.can_be_detonated="true"` | threat_severity.data.can_be_detonated=term |
| `threat_severity.data.has_legit_tag` | 精确搜索 | `threat_severity.data.has_legit_tag="true"` | threat_severity.data.has_legit_tag=term |
| `threat_severity.data.num_av_detections` | 范围搜索 | `threat_severity.data.num_av_detections="0-100"` | threat_severity.data.num_av_detections=range |
| `threat_severity.data.num_gav_detections` | 范围搜索 | `threat_severity.data.num_gav_detections="0-100"` | threat_severity.data.num_gav_detections=range |
| `threat_severity.data.popular_threat_category` | 模糊搜索 | `threat_severity.data.popular_threat_category="..."` | threat_severity.data.popular_threat_category=ma... |
| `threat_severity.data.type_tag` | 精确搜索 | `threat_severity.data.type_tag="..."` | threat_severity.data.type_tag=term |
| `threat_severity.last_analysis_date` | 范围搜索 | `threat_severity.last_analysis_date="2026/07/01 00:00:00-2026/07/01 23:59:59"` | threat_severity.last_analysis_date=range |
| `threat_severity.level` | 精确搜索 | `threat_severity.level="HIGH"` | threat_severity.level=term |
| `threat_severity.level_description` | 模糊搜索 | `threat_severity.level_description="..."` | threat_severity.level_description=match_phrase |
| `threat_severity.level_raw` | 范围搜索 | `threat_severity.level_raw="2-2"` | threat_severity.level=range |
| `threat_severity.version` | 范围搜索 | `threat_severity.version="0-10"` | threat_severity.version=range |
| `times_submitted` | 范围搜索 | `times_submitted="0-100"` | times_submitted=range |
| `tlsh` | 模糊搜索 | `tlsh="T1B2741282EA88DB8CDF7E01B088C3CC43073224E54A9D674BB9DE16147FE6B99565F11D"` | sim_hash.tlsh=fuzzy_tlsh |
| `trid.file_type` | 模糊搜索 | `trid.file_type="..."` | trid.file_type=match_phrase |
| `trid.probability` | 范围搜索 | `trid.probability="0-100"` | trid.probability=range |
| `unique_sources` | 范围搜索 | `unique_sources="0-100"` | unique_sources=range |

