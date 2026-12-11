#!/bin/bash
# snap-123633.sh <before|after> — worker 状态快照（pid + error.log 行数 + 进程表）
set -u
D=/opt/cve-2026-123633/evidence-mine
mkdir -p "$D"
PH="$1"
for c in vuln fixed; do
  name="cve-2026-123633-$c"
  timeout 10 docker exec "$name" sh -c 'for p in /proc/[0-9]*; do c=$(tr "\0" " " < $p/cmdline 2>/dev/null); [ -n "$c" ] && echo "$c (pid=${p#/proc/})"; done' > "$D/procs-$PH-$c.txt" 2>&1 || echo snap-timeout >> "$D/procs-$PH-$c.txt"
  timeout 10 docker exec "$name" sh -c 'wc -l < /var/log/nginx/error.log' > "$D/loglines-$PH-$c.txt" 2>&1 || echo 0 > "$D/loglines-$PH-$c.txt"
done
echo "snapshot $PH done:"
cat "$D/loglines-$PH-vuln.txt" "$D/loglines-$PH-fixed.txt"
