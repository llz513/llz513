# Query syntax index

**Start here for query construction.** Core rules: [query-operators.md](query-operators.md).

## Catalog layout (product)

| Layer | Content | Open |
|-------|---------|------|
| **basic** | **Common** fields shared across sample types | [query/syntax-index/basic.md](query/syntax-index/basic.md) |
| **Type file** | **Only** type-unique fields | [query/syntax-index/pe.md](query/syntax-index/pe.md) … |
| **Raw JSON** (full ES `fields` map) | same catalog, machine-complete | [query/syntax-json/](query/syntax-json/README.md) — **one file at a time** |
| Operators / 模糊·精确·范围 | [query-operators.md](query-operators.md) §0 | |
| Live PASS/EMPTY notes (older probes) | [query/query-pe.md](query/query-pe.md) … | optional |

**Default:** markdown tables (fast). **Deep:** open `syntax-json/basic.json` and/or `syntax-json/<type>.json` when you need exact ES mapping or a field not listed in md.

**`-t pe` query space = basic ∪ pe.** Same pattern for elf/android/…

## When to open which file

| If you need… | Read |
|--------------|------|
| Operators, **模糊/精确/范围**, result_infos semantics, pitfalls | [query-operators.md](query-operators.md) |
| Common analysis/malware/votes/yara fields | [query/syntax-index/basic.md](query/syntax-index/basic.md) |
| PE-only / ELF-only / … | [query/syntax-index/pe.md](query/syntax-index/pe.md) / `elf.md` / … |
| ICP | [query/syntax-index/icp.md](query/syntax-index/icp.md) or [query/query-icp.md](query/query-icp.md) |
| Legacy per-type probe matrix | [query/query-pe.md](query/query-pe.md) etc. |
| 亚信扫描器 / 火绒 / 谷歌安全浏览… | [field-name-map.md](field-name-map.md) |
| Engine / family **tokens** | [field-enums.md](field-enums.md) → `enums/*` |
| Packers | [packer-keywords.md](packer-keywords.md) |
| Hash paste | [hash-lookup.md](hash-lookup.md) |

## Default query path

1. Pick `-t` type (or `icp`).  
2. Load **basic** + **type** syntax-index (not type alone).  
3. Note each field’s **search kind** (模糊/精确/范围).  
4. `-hc` before large download.  
5. Rate limit **100/min**.  
6. Dates from real local clock.

Do **not** load every type table into context at once.
