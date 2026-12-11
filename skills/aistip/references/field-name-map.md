# Product language → query fields (systematic)

## The problem this solves

Users (and CLI help) speak in **product language** (Chinese descriptions).  
Queries need **exact field tokens**. Agents that only see field names like `analysis.md_result` **cannot** invent the link to「亚信扫描器」unless that string is **inside the skill package**.

This is the same class of problem as:

| Class | Example user words | Exact token |
|-------|-------------------|-------------|
| Product scanner labels | 亚信扫描器 | `analysis.md_*` |
| Non-semantic engine IDs | 谷歌安全浏览 | `google_safebrowsing` |
| Non-semantic engine IDs | 火绒 | `huorong` |
| Help 描述 column | 使用恶意软件家族搜索 | `malware.family` |
| Type vs field prefix | Android / 包名 | `-t android` + `andro.package` |

**Rule:** Never guess. Open the maps below and match.

---

## How to resolve (mandatory procedure)

When the user uses natural language or product wording:

1. Identify sample **type** (`pe`, `archives`, `android`, …) — or ask if unclear.  
2. Open **`field-maps/map-<type>.md`** (full 描述→字段 table from `help <type>`).  
3. Match user words against the **描述** column (substring match is OK).  
4. Use the **字段** token in `-q` with the **示例** shape (prefer compact product style).  
5. If the need is an **engine/family/tag ID** that is not a plain English word → also open `field-enums.md` / `enums/*`.  
6. If still ambiguous → run `aistip help <type>` live, or ask the user one clarifying question.  
7. Do **not** invent field names or engine spellings.

---

## Index: type maps (full help 描述 → 字段)

Generated from CLI help description column (+ sample-search extras).

| Type | File | Rows |
|------|------|------|
| pe | [field-maps/map-pe.md](field-maps/map-pe.md) | ~171 |
| elf | [field-maps/map-elf.md](field-maps/map-elf.md) | ~152 |
| android | [field-maps/map-android.md](field-maps/map-android.md) | ~44 |
| office | [field-maps/map-office.md](field-maps/map-office.md) | ~56 |
| rombios | [field-maps/map-rombios.md](field-maps/map-rombios.md) | ~70 |
| webshell | [field-maps/map-webshell.md](field-maps/map-webshell.md) | ~10 |
| apple | [field-maps/map-apple.md](field-maps/map-apple.md) | ~11 |
| archives | [field-maps/map-archives.md](field-maps/map-archives.md) | ~11 |
| common | [field-maps/map-common.md](field-maps/map-common.md) | ~11 |
| script | [field-maps/map-script.md](field-maps/map-script.md) | ~11 |
| icp | [field-maps/map-icp.md](field-maps/map-icp.md) | ~6 |
| hash (portal) | [field-maps/map-hash.md](field-maps/map-hash.md) | ~7 |

Machine-readable: [field-maps/product-language-map.csv](field-maps/product-language-map.csv), [field-maps/keyword-index.csv](field-maps/keyword-index.csv).

---

## High-frequency product phrases (quick card)

Use this only as a shortcut; full authority is `field-maps/map-*.md`.

### 亚信扫描器 / 梦蝶 → `analysis.md_*` (NOT result_infos)

**Same product line.** Treat these as equivalent aliases:

| Alias |
|-------|
| 亚信扫描器、亚信引擎、亚信检出、AsiaInfo scanner |
| **梦蝶**、梦蝶扫描器、梦蝶引擎、梦蝶研判、Mengdie |

CLI help 描述 uses「亚信扫描器…」; family enum notes use「梦蝶研判…」. Both → **`analysis.md_*`**, never `analysis.result_infos`.

#### Legacy rule (critical): 梦蝶判黑 = field exists

**Historical product behavior:** only samples that 梦蝶 **judged black** get `analysis.md_*` fields populated.  
Therefore “有梦蝶研判 / 梦蝶判黑” is **not** primarily `analysis.md_result=malicious`.

| Intent | Query (verified) | Notes |
|--------|------------------|-------|
| 梦蝶判黑（有 md 结果） | `exists=analysis.md_result` | **Preferred.** Quotes optional: `exists="analysis.md_result"` same |
| 收紧高置信 | `exists=analysis.md_result&&analysis.md_confidence=A` | or `analysis.md_confidence=A` alone (almost same corpus) |
| 指定结果串 | `analysis.md_result=malicious` | **Narrow** string match only (~hundreds on pe), not “all 梦蝶 black” |
| webshell 类型 | `analysis.md_result=webshell` or `exists=analysis.md_result` | type-specific |

**Operator form (live pe `-hc`, 2026-07-29 / retest):**

| Form | Result |
|------|--------|
| `exists=analysis.md_result` | PASS — use this |
| `exists="analysis.md_result"` | PASS — same count |
| `exists:analysis.md_result` | **FAIL** — do not use colon |
| `exists:"analysis.md_result"` | **FAIL** — do not use colon |

```text
exists=analysis.md_result
exists=analysis.md_result&&analysis.md_confidence=A
analysis.md_confidence=A
analysis.md_result=malicious
analysis.md_result=webshell
```

| User / help 描述 contains | Field |
|---------------------------|--------|
| 亚信扫描器分类结果 / 梦蝶分类结果 | `analysis.md_result` |
| 亚信扫描器分类置信度 / 梦蝶置信度 | `analysis.md_confidence` |
| 亚信扫描器机器学习… / 梦蝶 ML | `analysis.md_ml_result` |
| 亚信 ML 置信度 / 梦蝶 ML 置信度 | `analysis.md_ml_confidence` |
| 亚信扫描器YARA… / 梦蝶 YARA | `analysis.md_yara_result` |
| 亚信 YARA 置信度 / 梦蝶 YARA 置信度 | `analysis.md_yara_confidence` |

**Note:** `malware.family` enum is labeled 梦蝶研判 upstream — still query field **`malware.family`** + tokens from `enums/pe-malware-families.md` (family labels, not a different scanner field).

### 第三方杀软 / 扫描引擎名称 → `analysis.result_infos`

Help 描述:「使用**扫描引擎名称**搜索」→ field `analysis.result_infos`.

**ES flat semantics:** `malicious BitDefender` = **that engine** judged malicious (bound pair).  
Not nested `engine&&category` (that would be “engine present ∧ any malicious”).  
See [query-operators.md](query-operators.md).

Exact engine IDs: [enums/pe-engine-names.md](enums/pe-engine-names.md)  
Examples: `huorong`, `Tencent`, `google_safebrowsing`, `BitDefender`, `Kaspersky`, `ESET-NOD32`.

```text
analysis.result_infos=malicious huorong&&analysis.result_infos=undetected Tencent
analysis.result_infos=malicious google_safebrowsing
analysis.result_infos=malicious Kaspersky
```

### Other frequent 描述 → field

| 描述 contains | Field | See also |
|---------------|--------|----------|
| 恶意软件家族 | `malware.family` | enums/pe-malware-families.md |
| 恶意软件分类 | `malware.cate` | |
| 打包器或壳 / 加壳 | `packers` | packer-keywords.md |
| 文件大小 | `size` | |
| 文件类型分类 / 压缩包文件类型描述 | `filetype` / `filetype_desc` | |
| 导入函数 / 导入库 | `imports` / `import_libname` | map-pe |
| 导出函数 | `exports` | map-pe |
| 域名 | `domain` / `domain.suffix` / `domain.contains` | map-pe / map-icp |
| 备案 | icp fields | map-icp |
| Android 包名 | `andro.package` | map-android, `-t android` |
| 签名 / 证书 | `sig.*` | map-pe / map-android |
| 沙箱 | `sandbox.*` | map-pe / map-office |

---

## Type vs field naming (not product language, but same “don’t invent” class)

| Wrong | Right |
|-------|--------|
| `-t andro` | `-t android` |
| `android.package` | `andro.package` |
| nested `analysis.engine_name` | `analysis.result_infos` string (3.x) |

---

## Search field vs report JSON (`-fld`)

| Search / query name | Report JSON (verify live) |
|---------------------|---------------------------|
| `analysis.result_infos` | `last_analysis.results[]` — array of `{engine_name,category,result}` |
| `analysis.md_*` / 梦蝶 | `md_info` or absent (no 梦蝶-md on that sample) |
| `sha256` / `sha1` / `md5` | `hash.sha256` / `hash.sha1` / `hash.md5` |

Procedure: one full report without `-fld` → copy exact JSON paths → `-fld`.  
Hash paste workflow: [hash-lookup.md](hash-lookup.md).
---

## Maintenance (authoring)

When upstream help tables change: re-run the help-description extractor into `field-maps/`, bump skill version, update EN/ZH CHANGELOG.  
Do not leave「see CLI help Chinese」as the only mapping — **cold skill must contain the 描述 text**.
