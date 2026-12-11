#!/usr/bin/env python3
"""Minimal paramiko SSH/SFTP CLI for the vuln VM.
Usage:
  vssh.py exec "cmd" [timeout_sec]     -> prints stdout+stderr, exit = remote rc
  vssh.py get <remote> <local>         -> sftp download
  vssh.py put <local> <remote>         -> sftp upload
"""
import sys
import paramiko

HOST, PORT, USER, PW = '127.0.0.1', 12222, 'debian', 'debian'

def client():
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, PORT, USER, PW, timeout=15, banner_timeout=15,
              auth_timeout=15, look_for_keys=False, allow_agent=False)
    return c

if sys.argv[1] == 'exec':
    cmd = sys.argv[2]
    tmo = int(sys.argv[3]) if len(sys.argv) > 3 else 120
    c = client()
    stdin, stdout, stderr = c.exec_command(cmd, timeout=tmo)
    out = stdout.read().decode('utf-8', 'replace')
    err = stderr.read().decode('utf-8', 'replace')
    rc = stdout.channel.recv_exit_status()
    sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    c.close()
    sys.exit(rc)
elif sys.argv[1] == 'get':
    c = client(); s = c.open_sftp(); s.get(sys.argv[2], sys.argv[3]); s.close(); c.close()
    print('got', sys.argv[2])
elif sys.argv[1] == 'put':
    c = client(); s = c.open_sftp(); s.put(sys.argv[2], sys.argv[3]); s.close(); c.close()
    print('put', sys.argv[3])
