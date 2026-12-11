# Android fields (-t android, fields andro.*)

## 9. Android fields (-t android, fields andro.*)

Probed on fix CLI. PASS/EMPTY=39, REJECT=5, NO_GRANT=0.

| Field | Status | Verified example |
|-------|--------|------------------|
| `analysis.md_confidence` | PASS | `analysis.md_confidence="A"` |
| `analysis.md_result` | PASS | `analysis.md_result="Trojan"` |
| `andro.activities` | PASS | `andro.activities="LoginActivity"` |
| `andro.libraries` | EMPTY | `andro.libraries="libnative-lib.so"` |
| `andro.main_activity` | PASS | `andro.main_activity="MainActivity"` |
| `andro.min_sdk` | PASS | `andro.min_sdk="16-34"` |
| `andro.package` | EMPTY | `andro.package="com.secure.banking.app"` |
| `andro.providers` | PASS | `andro.providers="DataProvider"` |
| `andro.receivers` | PASS | `andro.receivers="BootReceiver"` |
| `andro.services` | PASS | `andro.services="UpdateService"` |
| `andro.strings` | PASS | `andro.strings="https://"` |
| `andro.target_sdk` | PASS | `andro.target_sdk="16-34"` |
| `andro.version_code` | PASS | `andro.version_code="1-999999"` |
| `andro.version_name` | PASS | `andro.version_name="1.0.2"` |
| `capabilities_tags` | PASS | `capabilities_tags="android"` |
| `filename` | PASS | `filename="bank"` |
| `filetype` | PASS | `filetype="apk"` |
| `filetype_desc` | EMPTY | `filetype_desc="APK"` |
| `filetype_ext` | PASS | `filetype_ext="apk"` |
| `icon.dhash` | EMPTY | `icon.dhash="0000001e1e170600"` |
| `icon.md5` | EMPTY | `icon.md5="4f3be525dd567160047b866da6b4387c"` |
| `magic_desc` | PASS | `magic_desc="Zip archive data"` |
| `malware.cate` | PASS | `malware.cate="trojan"` |
| `malware.family` | PASS | `malware.family="mirai"` |
| `md5` | EMPTY | `md5="34cce85908cb3b8aaf83b54289879a4b"` |
| `permhash` | PASS | `permhash="f720508ae0ddf3df3efa76ba8ee24e6b0e2f41b09b2ffa3b7828654ee367c62f"` |
| `sha1` | EMPTY | `sha1="6b135e140f17ea4c1fa73c73c2eaf6dc031f2b5a"` |
| `sha256` | EMPTY | `sha256="36c233c2756f9d430e15961c8e37ee1810506b407cf67d41e3d298df3f77af20"` |
| `sig.issuer` | PASS | `sig.issuer="Thawte Code Signing"` |
| `sig.serialnumber` | EMPTY | `sig.serialnumber="38 25 D7 FA F8 61 AF 9E F4 90 E7 26 B5 D6 5A D5"` |
| `sig.signer` | EMPTY | `sig.signer="NetSarang"` |
| `sig.thumbprint` | EMPTY | `sig.thumbprint="A706BA1ECAB6A2AB18699FC0D7DD8C7DE36F290F"` |
| `size` | PASS | `size="1000-50000000"` |
| `source` | PASS | `source="VirusTotal"` |
| `ssdeep` | EMPTY | `ssdeep="3072:v8PXmy9MV9JXM9fN30yDShgFKeqBbXCwrM/9Jwu/:EPXmy9M2T0yDShg4eWXCMM/9Jwu/"` |
| `ssdeep_ngram` | EMPTY | `ssdeep_ngram="v8PXmy9MV9JXM9fN30yDShgFKeqBbXCwr"` |
| `times_submitted` | PASS | `times_submitted="1-100000"` |
| `unique_sources` | PASS | `unique_sources="1-1000"` |
| `vhash` | EMPTY | `vhash="07781ef1f6534b30b8360f38801bb489"` |

### Help examples still REJECT (do not teach as-is)

| Field | Help example |
|-------|--------------|
| `analysis.date` | `analysis.date="2026/03/01 00:00:00-2026/03/31 23:59:59"` |
| `first_submission_date` | `first_submission_date="2026/01/01 00:00:00-2026/12/31 23:59:59"` |
| `last_submission_date` | `last_submission_date="2026/01/01 00:00:00-2026/12/31 23:59:59"` |
| `reputation` | `reputation="-100-0"` |
| `timestamp` | `timestamp="2026/03/01 00:00:00-2026/03/31 23:59:59"` |

