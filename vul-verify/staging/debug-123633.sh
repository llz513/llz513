#!/bin/bash
# debug-123633.sh <on|off> — 切换 vuln 容器 error_log debug（官方镜像含 --with-debug）
set -u
CONF=/opt/cve-2026-123633/nginx.conf
case "${1:-on}" in
  on)
    sed -i 's#error_log /var/log/nginx/error.log info;#error_log /var/log/nginx/error.log debug;#' "$CONF"
    docker exec cve-2026-123633-vuln nginx -V 2>&1 | tr ' ' '\n' | grep -m1 with-debug || echo NO-DEBUG-BUILD
    docker restart cve-2026-123633-vuln
    ;;
  off)
    sed -i 's#error_log /var/log/nginx/error.log debug;#error_log /var/log/nginx/error.log info;#' "$CONF"
    docker restart cve-2026-123633-vuln
    ;;
esac
sleep 2
curl -s -m 5 --http2-prior-knowledge -o /dev/null -w 'vuln=%{http_code}\n' http://127.0.0.1:18081/
