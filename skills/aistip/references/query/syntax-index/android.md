# Type-specific fields: android

Source: authoring `syntax/android.json` (latest index, 2026-08-04).
Query token = table **Field**; ES mapping is backend only (do not put ES path in `-q` unless example shows it).

## Index: `android_latest_index`

| Field | Search kind | Example | ES (info) |
|-------|-------------|---------|-----------|
| `andro.activities` | 模糊搜索 | `andro.activities="LoginActivity"` | fileinfo.androguard.activities=match_phrase |
| `andro.libraries` | 模糊搜索 | `andro.libraries="libnative-lib.so"` | fileinfo.androguard.libraries=match_phrase |
| `andro.main_activity` | 模糊搜索 | `andro.main_activity="MainActivity"` | fileinfo.androguard.main_activity=match_phrase |
| `andro.min_sdk` | 范围搜索 | `andro.min_sdk="16-34"` | fileinfo.androguard.min_sdk_version=range |
| `andro.package` | 精确搜索 | `andro.package="com.secure.banking.app"` | fileinfo.androguard.package=term |
| `andro.providers` | 模糊搜索 | `andro.providers="DataProvider"` | fileinfo.androguard.providers=match_phrase |
| `andro.receivers` | 模糊搜索 | `andro.receivers="BootReceiver"` | fileinfo.androguard.receivers=match_phrase |
| `andro.services` | 模糊搜索 | `andro.services="UpdateService"` | fileinfo.androguard.services=match_phrase |
| `andro.strings` | 模糊搜索 | `andro.strings="https://"` | fileinfo.androguard.strings_information=match_p... |
| `andro.target_sdk` | 范围搜索 | `andro.target_sdk="16-34"` | fileinfo.androguard.target_sdk_version=range |
| `andro.version_code` | 范围搜索 | `andro.version_code="1-999999"` | fileinfo.androguard.android_version_code=range |
| `andro.version_name` | 模糊搜索 | `andro.version_name="1.0.2"` | fileinfo.androguard.android_version_name=match_... |
| `dhash` | 模糊搜索 | `dhash="0000001e1e170600"` | icon.dhash=fuzzy_dhash |
| `filename` | 模糊搜索 | `filename="bank"` | names=match_phrase |
| `filetype` | 模糊搜索 | `filetype="apk"` | fileinfo.vt_filetype.type_tags.keyword=term, fi... |
| `filetype_desc` | 模糊搜索 | `filetype_desc="APK"` | fileinfo.vt_filetype.type_desc=match_phrase |
| `filetype_ext` | 精确搜索 | `filetype_ext="apk"` | fileinfo.vt_filetype.type_extension=term |
| `icon.dhash` | 模糊搜索 | `icon.dhash="0000001e1e170600"` | icon.dhash=fuzzy_dhash |
| `last_submission_date` | 范围搜索 | `last_submission_date="2026/01/01 00:00:00-2026/12/31 23:59:59"` | last_submission_date=range |
| `magic_desc` | 模糊搜索 | `magic_desc="Zip archive data"` | fileinfo.magic_desc=match_phrase |
| `permhash` | 精确搜索 | `permhash="f720508ae0ddf3df3efa76ba8ee24e6b0e2f41b09b2ffa3b7828654ee367c62f"` | hash.permhash=term |
| `sig.issuer` | 模糊搜索 | `sig.issuer="Thawte Code Signing"` | signature.cert_info.issuer=match_phrase |
| `sig.serialnumber` | 精确搜索 | `sig.serialnumber="38 25 D7 FA F8 61 AF 9E F4 90 E7 26 B5 D6 5A D5"` | signature.cert_info.serialnumber=term |
| `sig.signer` | 模糊搜索 | `sig.signer="NetSarang"` | signature.cert_info.name=match_phrase |
| `sig.thumbprint` | 精确搜索 | `sig.thumbprint="A706BA1ECAB6A2AB18699FC0D7DD8C7DE36F290F"` | signature.cert_info.thumbprint=term |
| `size` | 范围搜索 | `size="1000-50000000"` | fileinfo.size=range |
| `ssdeep_ngram` | 模糊搜索 | `ssdeep_ngram="v8PXmy9MV9JXM9fN30yDShgFKeqBbXCwr"` | sim_hash.ssdeep.ssdeep_ngram=fuzzy_ssdeep_ngram |
| `timestamp` | 范围搜索 | `timestamp="2026/03/01 00:00:00-2026/03/31 23:59:59"` | @timestamp=range |

