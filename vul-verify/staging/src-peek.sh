#!/bin/bash
# src-peek.sh — 拉取 nginx release-1.30.6 源码关键区段（Wiz 引用行号）
set -u
D=/opt/cve-2026-123633/src
mkdir -p "$D"
F="$D/ngx_http_v2.c"
[ -s "$F" ] || curl -s --max-time 30 -o "$F" https://raw.githubusercontent.com/nginx/nginx/release-1.30.6/src/http/v2/ngx_http_v2.c
wc -l "$F"
echo '=== 350-400 (error path / close) ==='
sed -n '350,400p' "$F"
echo '=== 615,685 (handle_connection reusable tail) ==='
sed -n '615,685p' "$F"
echo '=== 2880,2950 (frame alloc / internal limit) ==='
sed -n '2880,2950p' "$F"
