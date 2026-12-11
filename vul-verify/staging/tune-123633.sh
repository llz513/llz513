#!/bin/bash
# tune-123633.sh — 服务端 listen 加 sndbuf=8k（实验室确定性：封堵服务端冲刷，等效真实攻击者的停读慢客户端）
set -u
CONF=/opt/cve-2026-123633/nginx.conf
grep -q sndbuf "$CONF" || sed -i 's/listen 80 http2;/listen 80 http2 sndbuf=8k;/' "$CONF"
grep listen "$CONF"
docker restart cve-2026-123633-vuln cve-2026-123633-fixed
sleep 3
curl -s -m 5 --http2-prior-knowledge -o /dev/null -w 'vuln=%{http_code} ' http://127.0.0.1:18081/
curl -s -m 5 --http2-prior-knowledge -o /dev/null -w 'fixed=%{http_code}\n' http://127.0.0.1:18082/
