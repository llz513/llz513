# Query syntax — core (operators, rules, pitfalls)

Load field tables only when needed under `references/query/`.

## 0. Field catalog architecture (mandatory)

Upstream latest index (authoring `syntax/*.json`, distilled under
`query/syntax-index/`):

| Layer | Meaning | Human table | Full JSON (+ ES object) |
|-------|---------|--------------|-------------------------|
| **basic** | **Common** fields | [syntax-index/basic.md](query/syntax-index/basic.md) | [syntax-json/basic.json](query/syntax-json/basic.json) |
| **pe / elf / …** | **Type-unique only** | [syntax-index/pe.md](query/syntax-index/pe.md) … | [syntax-json/pe.json](query/syntax-json/pe.json) … |
| **icp** | ICP subcommand | [syntax-index/icp.md](query/syntax-index/icp.md) | [syntax-json/icp.json](query/syntax-json/icp.json) |

Prefer **md** first. Open **one** JSON when you need complete `fields: { es_path: term|match_phrase|range }` or class metadata. See [syntax-json/README.md](query/syntax-json/README.md).

**How to build a query for `-t pe`:**

1. Fields may come from **basic ∪ pe** (common + type-unique).  
2. Open `syntax-index/basic.md` for engines/md_/stats/…  
3. Open `syntax-index/pe.md` for PE-only (imphash, sections, …).  
4. Legacy probe tables `query/query-pe.md` still useful for PASS/EMPTY notes.

Do **not** assume every field lives only in the type file — **most analysis.* are basic.**

### 0.1 Search kind（精确 / 模糊 / 范围 / 后缀）

Each field has a **search kind** (from product index). Backend is Elasticsearch:

| 中文 kind | ES typical | Behavior | Agent rule |
|-----------|------------|----------|------------|
| **精确搜索** | `term` | Whole-value equality | Use full token (`A`, full hash); truncation → 0 hits |
| **模糊搜索** | `match_phrase` | Phrase / partial match | Substrings OK (family name, detection snippet, `result_infos`) |
| **范围搜索** | `range` | Numeric or datetime range | Always `low-high` or date range form |
| **后缀搜索** | suffix | Suffix match | Rare (see pe index) |

Examples:

```text
# 精确
analysis.md_confidence=A
sha256=<64hex>

# 模糊 (match_phrase)
analysis.md_result=Trojan
analysis.result_infos=malicious Kaspersky
analysis.results.result=Agent
malware.family=silverfox

# 范围
size=1000-5000
analysis.stats.malicious=5-70
analysis.date=2026/07/01-2026/08/05
```

**Fuzzy is first-class** — many high-value fields are 模糊搜索 (`result_infos`, `md_result`, detection `result`, tags, …).  
Do not treat all fields as exact-only.

### 0.2 Query token vs ES path

Index rows include an ES mapping (info only), e.g.:

| Query field (`-q`) | ES field (backend) |
|--------------------|--------------------|
| `analysis.result_infos` | `last_analysis.result_infos` |
| `analysis.md_result` | `pop_threat_class.md_info.result` |
| `analysis.stats.malicious` | `last_analysis.stats.malicious` |

**Prefer the query field name in `-q`** (left column). Some examples show ES-style paths — if unsure, use the **Field** column token from syntax-index / help.

---

## 1. Hard rules

1. Copy **type** and **field** tokens from help or `query/syntax-index/` — never invent names.  
2. Shell: wrap the whole `-q` value in **single quotes** (PowerShell/bash).  
3. Get **real local time** before building date ranges.  
4. Prefer `-hc=true` **before** `-q` (see `cli-flag-order.md`).  
5. **All flags before `-q`; `-q` always last.**  
6. Do not mix portal dialect (AND/OR/NOT) with CLI dialect (`&&` / `||`).  
7. Respect field **search kind** (精确/模糊/范围) — §0.1.  

### Type vs field naming (common trap)

| Role | Token | Example |
|------|--------|---------|
| Type (`-t` / help topic) | `android` | `-t android` |
| Android fields | `andro.*` | `andro.package="com.secure.banking.app"` |
| Wrong | `-t andro` or `android.package=...` | invalid |

---


## 2. Operators (verified on pe)

| Operator | Example | Result |
|----------|---------|--------|
| `=` | `size=100-200` | PASS |
| `=` + quotes | `size="100-200"` | PASS |
| `&&` | `filetype=peexe&&size=100-5000` | PASS |
| `||` | `size=100-200||size=300-400` | PASS |
| `()` | `(size=100-200||size=300-400)&&filetype=peexe` | PASS |
| `::` multi-query | `size=100-200::size=300-400` | PASS |
| `!=` (string field) | `filetype!=xxx` | PASS (**extra probe**) |
| `!=` (string field) | `malware.family!=nonexistent_family_xyz` | PASS (**extra probe**) |
| `!=` on size | `size!=0` | **REJECT** - do not teach |
| unknown field | `this_field_does_not_exist=1` | **REJECT** (expected) |

### analysis.result_infos (3.x — Elasticsearch flat string, **模糊**)

**basic** catalog field. ES: `last_analysis.result_infos` / `match_phrase`.

Preferred way to bind **category + engine in one phrase** (not independent nested &&):

**Canonical forms:**

```text
analysis.result_infos=BitDefender
analysis.result_infos=malicious BitDefender
analysis.result_infos=undetected BitDefender
```

(Quotes optional in compact product style; help often shows quoted examples.)

#### Semantics — why the string order matters

| Query | Means (correct) | Does **not** mean |
|-------|-----------------|-------------------|
| `analysis.result_infos=malicious BitDefender` | **This engine’s** verdict is malicious: BitDefender labeled the sample malicious (category+engine bound in one token string) | “any engine malicious” and separately “BitDefender appeared” |
| `analysis.result_infos=undetected BitDefender` | BitDefender’s row is undetected | global clean |
| `analysis.result_infos=BitDefender` | BitDefender appears in result_infos (any category substring match) | a specific verdict |
| ~~`analysis.engine_name=BitDefender&&analysis.category=malicious`~~ | **Removed / wrong mental model** | Would be ES-style **independent** clauses: “has BitDefender **somewhere**” **AND** “**some** engine is malicious” — **not** “BitDefender says malicious” |

**User intent mapping:**

| User says | Build |
|-----------|--------|
| 卡巴/BitDefender 报毒、判黑 | `analysis.result_infos=malicious Kaspersky` / `…=malicious BitDefender` |
| 某引擎未检出 | `analysis.result_infos=undetected <Engine>` |
| 火绒黑且腾讯未检出（两引擎各自条件） | **two** result_infos clauses: `analysis.result_infos=malicious huorong&&analysis.result_infos=undetected Tencent` — each clause is still a **bound pair**, `&&` combines pairs |
| 不要写成 | `engine=X&&category=malicious` 或拆成两个无关字段 |

**Why `&&` of two fields was dangerous (legacy nested era):**  
In nested/object query dialects, `engine_name=X && category=malicious` often
matches documents where X exists **and** *any* nested row is malicious — false
positives for “X detected it”. Flat `malicious X` string avoids that by storing
**category and engine together** in one searchable value.

**Report JSON (read path)** still has structured rows:
`last_analysis.results[]` with `engine_name` / `category` / `result`.

**Also in basic catalog (optional alternate query fields):**  
`analysis.results.engine_name` / `.category` / `.result` / `.method` / stats —  
use when user needs one dimension only (e.g. detection **name** fuzzy).  
For “engine X says malicious”, **still prefer** bound  
`analysis.result_infos=malicious X`.  
Exact engine tokens: `enums/pe-engine-names.md`.

---


## 3. Types (-t)

| Type | Live (fix CLI 3.0.0, authoring key) | List fields |
|------|--------------------------------------|-------------|
| `pe` | yes (full field table below) | `aistip help pe` |
| `elf` | yes (full field table below) | `aistip help elf` |
| `icp` | yes (subcommand `icp`, not `-t`) | `aistip help icp` |
| `android` | yes — type `android`, fields `andro.*` | `aistip help android` |
| `apple` | yes | `aistip help apple` |
| `archives` | yes | `aistip help archives` |
| `common` | yes | `aistip help common` |
| `rombios` | yes | `aistip help rombios` |
| `script` | yes | `aistip help script` |
| `office` | yes | `aistip help office` |
| `webshell` | live HC verified when module granted | `aistip help webshell` |

Older CLI builds may return `Type value invalid` for non-pe/elf — upgrade the binary first.


## 4. Command templates

    aistip report -t pe -q 'malware.family="poisonivy"' -hc -r=false -o tmp/reports
    aistip report -t pe -q 'size="100-5000"' -c 5 -r=false -o tmp/reports
    aistip download -t pe -q 'filetype=peexe&&size=1000-5000' -c 10 -r=false -o tmp/downloads -p infected
    aistip report -t android -q 'andro.package="com.secure.banking.app"' -hc -r=false -o tmp/reports

---


## 5. Pitfalls (verified)

| Issue | Detail | Teach |
|-------|--------|-------|
| Rate limit | **100 req/min** | space calls >=600ms; mass REJECT may be throttle |
| entry_point help hex | `entry_point="0x1000-0x2000"` **REJECT** | decimal `entry_point=4096-8192` (**extra probe** PASS) |
| != + bare size | `size!=0` **REJECT** | != on string/categorical fields |
| Datetime help examples | some `timestamp` / `*.date` with `YYYY/MM/DD HH:MM:SS-...` **REJECT** on several types | prefer date-only ranges proven on pe, or try alternate forms; do not assume help datetime always works |
| Multi-query | `::` separates independent queries | PASS |
| Resume default | true; empty pages use `-r=false` | CLI behavior |
| HTTP fields | JSON **array** required | see api.md |
| webshell | `unsupported type webshell` | not usable until product enables type |

---

## 17. Rate limit (mandatory)

**100 requests per minute** (product team confirmation).

| Guidance | Value |
|----------|--------|
| Hard cap | 100 calls / 60 seconds |
| Recommended spacing | **≥700ms** between requests (≥600ms minimum) |
| Bulk jobs | batches of ≤90 then pause ≥5s |
| Symptom of throttle | sudden mass `REJECT` / empty worker failures — wait, retry slowly |
| Agent behavior | never burst help-example matrices; prefer `-hc` over full download when validating |

Applies to CLI and HTTP API.


## 18. Date/time forms (verified)

| Form | Where | Result |
|------|--------|--------|
| `YYYY/MM/DD-YYYY/MM/DD` | pe dates; android/apple/archives/common/script `first_submission_date`, `last_submission_date`, `analysis.date` | **PASS** (date-only alt) |
| `YYYY/MM/DD HH:MM:SS-...` (many help examples) | same fields | often **REJECT** — do not copy blindly |
| `timestamp=...` | android/apple/archives/common/script/office | still **REJECT** (help + date-only) |
| `openxml.created` / `openxml.modified` | office | still **REJECT** |
| `reputation="0-100"` | rombios | **PASS** |
| `reputation="-100-0"` | android/rombios help | **REJECT** |

Always compute range bounds from **real local time** (`Get-Date` / `date`) first.


## 19. Enums and packers

- Category/engine/filetype samples: `field-enums.md`
- Packer keywords for `packers=`: `packer-keywords.md`


## 20. Portal dialect (do not mix)

Portal sample search may use AND / OR / NOT.
**aistip CLI / ti_sdk** use && || = != :: as in section 2.

## exists (field presence)

Verified on pe:

| Form | Status |
|------|--------|
| `exists=analysis.md_result` | PASS |
| `exists="analysis.md_result"` | PASS (same) |
| `exists:analysis.md_result` | FAIL |
| `exists:"analysis.md_result"` | FAIL |

梦蝶判黑 (legacy): only black-judged samples have `analysis.md_*` → prefer `exists=analysis.md_result`.