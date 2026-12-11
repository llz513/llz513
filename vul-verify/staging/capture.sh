#!/bin/bash
# capture.sh <start|stop> <tag> <port>  — CVE-2026-123007/123633 通用抓包控制
set -u
ACTION="$1"; TAG="$2"; PORT="${3:-}"
case "$TAG" in
  *123007*|diff*|flood*|chain*) DIR=/root/cve-2026-123007/captures ;;
  *) DIR=/opt/cve-2026-123633/captures ;;
esac
mkdir -p "$DIR"
IFACE=$(ip route | awk '/^default/ {print $5; exit}')
case "$ACTION" in
  start)
    rm -f "$DIR/$TAG.pcap"
    setsid nohup tcpdump -i "$IFACE" -n -s0 -w "$DIR/$TAG.pcap" tcp port "$PORT" </dev/null >"$DIR/$TAG.tcpdump.log" 2>&1 &
    sleep 1
    pgrep -af "tcpdump.*$TAG" && echo "capture started iface=$IFACE file=$DIR/$TAG.pcap"
    ;;
  stop)
    pkill -f "tcpdump.*$TAG" ; sleep 1
    ls -la "$DIR/$TAG.pcap"
    ;;
  verify)
    tcpdump -A -r "$DIR/$TAG.pcap" 2>/dev/null | grep -m1 -E 'HTTP/|PRI \*'
    tcpdump -nn -r "$DIR/$TAG.pcap" 2>/dev/null | wc -l
    ;;
esac
