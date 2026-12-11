# Field enums — lookup index

**Non-semantic tokens must be looked up here.** Do not invent engine IDs, tag strings, or family spellings.

Upstream source (authoring only): `docs/query/field-enums.md`.  
Full lists live under **`references/enums/`** (loaded on demand).

## When to open which file

| Need | File |
|------|------|
| AV/engine name in `analysis.result_infos` (e.g. Google Safe Browsing → **`google_safebrowsing`**, 火绒 → **`huorong`**, 腾讯 → **`Tencent`**) | [enums/pe-engine-names.md](enums/pe-engine-names.md) (PE) or [enums/elf-engine-names.md](enums/elf-engine-names.md) (ELF) |
| Category word in result_infos (`malicious` / `undetected` / …) | [enums/pe-analysis-category.md](enums/pe-analysis-category.md) |
| `subsystem_ver` | [enums/pe-subsystem-ver.md](enums/pe-subsystem-ver.md) |
| `filetype` (PE/ELF) | [enums/pe-filetype.md](enums/pe-filetype.md) / [enums/elf-filetype.md](enums/elf-filetype.md) |
| `capabilities_tags` | [enums/pe-capabilities-tags.md](enums/pe-capabilities-tags.md) / [enums/elf-capabilities-tags.md](enums/elf-capabilities-tags.md) |
| `source` | [enums/pe-source.md](enums/pe-source.md) / [enums/elf-source.md](enums/elf-source.md) |
| `malware.family` (large list; may not match PTN names) | [enums/pe-malware-families.md](enums/pe-malware-families.md) / [enums/elf-malware-families.md](enums/elf-malware-families.md) |
| Packer / protector keywords for `packers=` | [packer-keywords.md](packer-keywords.md) |

## How to use engines in queries (3.x)

Do **not** use nested `analysis.engine_name` / `analysis.category`.  
Use string field **`analysis.result_infos`** (Elasticsearch **flat** string: category+engine bound).

| Intent | Query |
|--------|--------|
| Engine X says malicious | `analysis.result_infos=malicious X` |
| Engine X undetected | `analysis.result_infos=undetected X` |
| Engine X present (any verdict) | `analysis.result_infos=X` |
| X black **and** Y clean | `analysis.result_infos=malicious X&&analysis.result_infos=undetected Y` |

**Not** `engine=X&&category=malicious` — that would mean “X appears” ∧ “some engine malicious”.

**Compact product style** (preferred):

```text
analysis.result_infos=malicious huorong&&analysis.result_infos=undetected Tencent
analysis.result_infos=malicious google_safebrowsing
analysis.result_infos=undetected BitDefender
analysis.result_infos=google_safebrowsing
```

Details: [query-operators.md](query-operators.md) § analysis.result_infos.

**Common engine ID mistakes (do not invent):**

| User says | Exact token in enum |
|-----------|---------------------|
| Google Safe Browsing / 谷歌安全浏览 | `google_safebrowsing` (not `Google Safe Browsing`) |
| 火绒 | `huorong` (lowercase in enum) |
| 腾讯 | `Tencent` |
| Bitdefender | `BitDefender` / `BitDefenderFalx` / `BitDefenderTheta` |
| Microsoft | `Microsoft` |
| Kaspersky | `Kaspersky` |
| ESET | `ESET-NOD32` |
| Qihoo / 360 | check enum file (may appear as product-specific tokens) |

Always **search `enums/pe-engine-names.md`** for the exact string before building `-q`.

## Category tokens (quick)

`malicious`, `undetected`, `type-unsupported`, `timeout`, `failure`, `confirmed-timeout`  
→ full list: [enums/pe-analysis-category.md](enums/pe-analysis-category.md)

## Agent procedure

1. User names an engine/family/tag in natural language.  
2. Open the matching enum file and **find the exact token** (grep/search).  
3. If not found: say so; do not guess a token; try `aistip help <type>` or ask user for the exact string.  
4. Build compact `analysis.result_infos=…` or `malware.family=…` query.  
5. Validate with `-hc` (rate limit 100/min).

## Coverage note

| Upstream docs section | In skill? |
|-----------------------|-----------|
| PE/ELF analysis.category | yes → enums/*-analysis-category.md |
| PE/ELF analysis.engine_name | yes → enums/*-engine-names.md (**full list, 95**) |
| PE subsystem_ver | yes |
| PE/ELF filetype | yes |
| PE/ELF capabilities_tags | yes (full PE ~432 tags) |
| PE/ELF source | yes |
| PE/ELF malware family lists | yes (full ~6667 tokens each) |
| Packer survey | yes → packer-keywords.md |
| Query field tables by type | yes → references/query/query-*.md |
| SDK HTTP / response codes | yes → api.md, response-codes.md |
| sample_search portal dialect AND/OR | intentionally **not** taught as CLI dialect (see query-operators) |
