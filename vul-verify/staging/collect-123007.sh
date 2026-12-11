#!/bin/bash
# collect-123007.sh — 服务端证据采集（日志/进程/容器状态/版本）
set -u
D=/root/cve-2026-123007/evidence
mkdir -p "$D"
for c in vuln fixed; do
  name="cve-2026-123007-$c"
  docker exec "$name" sh -c 'tail -20 /var/log/nginx/error.log' > "$D/error-$c.log" 2>&1
  docker exec "$name" sh -c 'tail -5 /var/log/nginx/access.log' > "$D/access-$c.log" 2>&1
  docker exec "$name" sh -c 'for p in /proc/[0-9]*; do c=$(tr "\0" " " < $p/cmdline 2>/dev/null); [ -n "$c" ] && echo "$c (pid=${p#/proc/})"; done' > "$D/procs-$c.txt" 2>&1
done
docker ps --filter name=cve-2026-123007 --format '{{.Names}} {{.Image}} {{.Status}} {{.Ports}}' > "$D/containers.txt"
docker exec cve-2026-123007-vuln nginx -v > "$D/version-vuln.txt" 2>&1
docker exec cve-2026-123007-fixed nginx -v > "$D/version-fixed.txt" 2>&1
echo '--- error-vuln:'; cat "$D/error-vuln.log"
echo '--- procs-vuln:'; cat "$D/procs-vuln.txt"
echo '--- containers:'; cat "$D/containers.txt"
