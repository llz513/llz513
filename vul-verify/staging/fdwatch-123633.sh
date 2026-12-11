#!/bin/bash
# fdwatch-123633.sh <秒数> — 观察 vuln 容器 worker 的 fd 数（连接槽占用实况）
set -u
N="${1:-15}"
WPID=$(docker exec cve-2026-123633-vuln sh -c 'ls /proc | grep -E "^[0-9]+$" | while read p; do if grep -qa "worker process" /proc/$p/cmdline 2>/dev/null; then echo $p; fi; done' | head -1)
echo "worker pid: $WPID"
for i in $(seq 1 "$N"); do
  C=$(docker exec cve-2026-123633-vuln sh -c "ls /proc/$WPID/fd 2>/dev/null | wc -l")
  echo "$(date +%H:%M:%S) fds=$C"
  sleep 1
done
