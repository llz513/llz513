# Shell quoting (short)

**Canonical:** [runtime-environment.md](runtime-environment.md), [cli-flag-order.md](cli-flag-order.md).

`<cli>` = **resolved** executable path from preflight (whatever file the user actually has).

## Product compact `-q`

No spaces around `&&`; no inner quotes on multi-word values.

### PowerShell

```powershell
# after: $cli = resolved full path to the real file
& $cli report -t pe -q "analysis.result_infos=malicious Huorong&&analysis.result_infos=undetected Tencent" -hc -r=false
& $cli report -r=false -t pe -c 5 -o tmp\reports -q "malware.family=silverfox"
```

Never bare `help` → `& $cli help pe`.

### bash / zsh

```bash
# after: CLI=/resolved/path
"$CLI" report -t pe -q "analysis.result_infos=malicious Huorong&&analysis.result_infos=undetected Tencent" -hc -r=false
"$CLI" report -r=false -t pe -c 5 -o tmp/reports -q "malware.family=silverfox"
```

### cmd.exe

```bat
REM after set EXE= to the real file
"%EXE%" report -t pe -q "analysis.result_infos=malicious Huorong&&analysis.result_infos=undetected Tencent" -hc -r=false
```

## Runners

```powershell
.\scripts\run_aistip.ps1 -SleepMs 700 -- report -t pe -q "size=100-200" -hc -r=false
```

```bash
python scripts/run_aistip.py --sleep-ms 700 -- report -t pe -q "size=100-200" -hc -r=false
```
