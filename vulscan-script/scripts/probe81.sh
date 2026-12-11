#!/bin/bash
R=$(readlink -f /usr/bin/sdpython)
echo "real=$R"
echo "--- ldd libs ---"
ldd $R | awk '{print $3}' | grep -v '^$' | sort -u
echo "--- sysinfo ---"
$R - <<'EOF'
import sys
print("prefix:", sys.prefix)
print("exec_prefix:", sys.exec_prefix)
for p in sys.path:
    if p: print("path:", p)
EOF
echo "--- sdcc tree ---"
du -sh /opt/cloudone_agent/sdcc/* 2>/dev/null | sort -rh | head -8
echo "--- loader libs ---"
du -sh /etc/sdcloudagent/libs/sdcommon 2>/dev/null
ls /etc/sdcloudagent/libs/sdcommon | head
echo "--- plugin ---"
ls /opt/cloudone_agent/sdcc/plugin/command/CommTask/sdcommon/