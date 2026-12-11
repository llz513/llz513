# Raw syntax index JSON (optional deep load)

**Product field catalog** with full Elasticsearch mapping objects.

| File | Role |
|------|------|
| `basic.json` | **Common** fields (all sample types) |
| `pe.json`, `elf.json`, … | **Type-unique** fields only |
| `icp.json` | ICP subcommand |

## When to open

| Prefer first | Use this JSON when |
|--------------|-------------------|
| [../syntax-index/*.md](../syntax-index/basic.md) tables | Need **full** `fields` map, `class`, or a field missing from md |
| [../../query-operators.md](../../query-operators.md) | Need operators / 模糊·精确 semantics |

**Load at most one type JSON + basic** — do not ingest every file into context.

## Record shape

```json
"<query_field>": {
  "fields": { "<es_path>": "term|match_phrase|range|..." },
  "desc": "中文描述",
  "type": "精确搜索|模糊搜索|范围搜索|后缀搜索",
  "example": "query_field=...",
  "class": "...",
  "class_desc": "..."
}
```

| `type` (中文) | ES value (typical) | `-q` habit |
|---------------|-------------------|------------|
| 精确搜索 | `term` | full token |
| 模糊搜索 | `match_phrase` | phrase / partial OK |
| 范围搜索 | `range` | `a-b` or date range |
| 后缀搜索 | suffix | rare |

**`-q` uses the outer key** (query field), e.g. `analysis.result_infos=…`.  
ES path under `fields` is backend mapping — do not invent nested `&&` from ES paths alone.

## Query space

```text
-t pe   →  fields in basic.json  ∪  pe.json
-t elf  →  basic ∪ elf
icp     →  icp.json only (subcommand)
```

## Maintenance

Authoring source may also live at repo `syntax/*.json`.  
On product update: replace these files, regenerate `../syntax-index/*.md`, bump skill version.
