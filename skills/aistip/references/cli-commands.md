# CLI command matrix (aistip 3.0.5)

Self-contained reference for agents. Verified against CLI 3.0.5 help + live runs
(3.0.5 upload storage and `report -t all` probe-verified 2026-10-30).

## Global

| Item | Value |
|------|--------|
| Subcommands | `init`, `help`, `update`/`upgrade`, `upload`, `download`, `report`, `icp` |
| Flag forms | `-k value` or `-k=value` |
| Help | `aistip help <topic>` or `aistip -m help -i <topic>` |
| Not help | `-h` means **hashes** |
| Config | **`config.json` only in the same directory as the CLI** (tipcli/aistip sibling). Never search the whole disk. Contains key — do not commit/print |
| `help init` | May print key — always redact |
| **Rate limit** | **100 requests / minute** — space automated calls ≥600ms; back off on sudden mass failures |

### Help topics

`version`, `init`, `pe`, `elf`, `webshell`, `icp`, `android`, `apple`, `archives`, `common`, `rombios`, `script`, `office`

## init

```text
aistip init -k <key> [-u <url>] [-cert <path>] [-sv] [-w 1-5]
```

**Only run `init` when not already configured.**  
If `config.json` already sits beside the CLI with a key → **skip init and do not ask for API key**.  
If missing: use env `AISTIP_API_KEY` / `TIP_API_KEY`, else **ask once**, then `init -k`.

Defaults often used:

- URL: `https://api.tip.asiainfo-sec.com:443`
- worker: `1` (max `5`)

## help

```text
aistip help version
aistip help init
aistip help pe
```

## update / upgrade

```text
aistip upgrade              # auto-detect
aistip upgrade windows|linux|mac|arm
aistip update -pl windows
```

## upload

```text
aistip upload -f <zip> [-p <password>] [-fs <fileSource>] [-uth <bool>] [-bn <bucket>]
```

| Flag | Meaning | Values / default |
|------|---------|------------------|
| `-uth` / `-uploadToHot` | Load the uploaded sample into hot storage | `true` / `false` or `1` / `0`; default `true` |
| `-bn` / `-bucketName` | Target bucket for the uploaded sample | `samples` / `tip-pcap` / `tip-report`; default `samples` |

Examples:

```text
aistip upload -f samples.zip -uth=false -bn samples
aistip upload -f samples.zip -uploadToHot=1 -bucketName=samples
```

Limits: zip ≤1000 files, ≤1GB. Default password commonly `infected`.  
`-uth` / `-bn` are **upload-only** (CLI 3.0.5+). Invalid `-uth` fails locally;
an unknown bucket returns HTTP 400.

## download

```text
aistip download (-h <hashes> | -q <query>) [-t type] [-c n] [-o dir] [-p pwd] [-r=false]
```

| Rule | Detail |
|------|--------|
| selector | exactly one of `-h` / `-q` |
| `-h` + `-c` | **forbidden** |
| defaults | type `pe`, count `200`, resume `true`, password `infected` |

Hashes: sha256 / sha1 / md5; comma-separated, or `.txt` one hash per line; Windows may read clipboard.

**Hash download (opt-in only):** `download -h <hash> -r=false -o tmp/...` — run **only** if the user asked for the file. Default hash work is `report -h` only. Zip is malware; success ≠ report exists.
## report

```text
aistip report (-h <hashes> | -q <query>) [-t <type|all>] [-c n] [-o dir] [-r=false] [-om] [-fld fields] [-ag] [-hc]
```

| Rule | Detail |
|------|--------|
| selector | exactly one of `-h` / `-q` |
| `-h` + `-c` | **forbidden** |
| `-hc` + `-c` | **forbidden** |
| defaults | type `pe`, count `10`, resume `true` |
| `-t all` | **All sample types** in one report run (CLI 3.0.5+); `-hc` also works |

`-hc`: return hit count for query without downloading full batch.

```text
aistip report -t all -c 1 -r=false -o tmp/reports -q "size=100-200"
```

`-t all` is cross-type: prefer **basic/common** query fields. Type-only fields
(e.g. `andro.*`, `imphash`) may not exist on every type.

**Hash report:** `report -h <hash> -r=false -o tmp/...` (no `-c`).  
Empty / `no sample report found` while download works → **sample without analysis report**.  
Detection names: parse JSON `last_analysis.results[]` — see [hash-lookup.md](hash-lookup.md).
## icp

```text
aistip icp -q <query> [-o dir]
```

## Types (`-t`)

`pe`, `elf`, `webshell`, `android`, `apple`, `archives`, `common`, `rombios`, `script`, `office`

`report -t all` selects **all sample types** (3.0.5+); it is not a query field
namespace. Use `pe` / `elf` / … when type-specific fields are required.

Live access depends on API key module grants. `help <type>` can work even when download/report for that type is denied.

## Shell

See `shell-quoting.md`. Prefer:

```text
aistip report -r=false -t pe -c 1 -o tmp/reports -q "size=100-200"
aistip report -t pe -q "size=100-200" -hc -r=false
```

Prefer compact `-q` (`&&` without spaces). See `cli-flag-order.md`.