#!/bin/bash
# connmap-123633.sh — vuln 容器连接实况：fd 链接 + /proc/net/tcp 解码
set -u
WPID=$(docker exec cve-2026-123633-vuln sh -c 'ls /proc | grep -E "^[0-9]+$" | while read p; do if grep -qa "worker process" /proc/$p/cmdline 2>/dev/null; then echo $p; fi; done' | head -1)
echo "worker=$WPID"
docker exec cve-2026-123633-vuln sh -c "for f in /proc/$WPID/fd/*; do readlink \$f; done | sort | uniq -c | sort -rn"
echo '--- tcp (container netns, decoded) ---'
docker exec cve-2026-123633-vuln sh -c 'cat /proc/net/tcp /proc/net/tcp6 2>/dev/null' | awk 'NR>1 {split($2,l,":"); split($3,r,":"); lp=strtonum("0x" l[2]); rp=strtonum("0x" r[2]); if (lp!=0) print $4, "local:" lp, "remote:" rp}' | sort | uniq -c | sort -k2
