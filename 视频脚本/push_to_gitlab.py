# -*- coding: utf-8 -*-
r"""一键推送脱敏代码到内网 GitLab

用法（三种任选）：

  1) 直接给 IP + token
     python push_to_gitlab.py --host 10.22.16.90 --token glpat-xxxx

  2) 给完整域名（解析得通时）
     python push_to_gitlab.py --host gitlab.asiainfo-sec.com --token glpat-xxxx

  3) 先只检查连通性，不推送
     python push_to_gitlab.py --host <IP> --check-only

可选：--protocol http（默认 https）、--project 项目名、--user GitLab 用户名
"""
import argparse
import os
import socket
import subprocess
import sys

sys.stdout.reconfigure(encoding='utf-8')

REPO = r'E:\AI\tmp\upload-src'
DEFAULT_USER = 'wangrong3'
DEFAULT_PROJECT = 'AI-emergency-response-system'


def run(cmd, cwd=None, mask=None):
    """执行命令；mask 用于在输出里遮蔽 token"""
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                       encoding='utf-8', errors='replace', shell=False)
    out = (p.stdout or '') + (p.stderr or '')
    if mask:
        out = out.replace(mask, '***TOKEN***')
    return p.returncode, out.strip()


def check(host, port):
    print('检查连通性：%s:%d' % (host, port))
    try:
        ip = socket.gethostbyname(host)
        print('  DNS 解析: %s' % ip)
    except Exception as e:
        print('  ✗ DNS 解析失败: %s' % str(e)[:80])
        print('  → 若 host 是域名，请改用 IP；或先配 hosts')
        return False
    s = socket.socket()
    s.settimeout(4)
    try:
        ok = s.connect_ex((host, port)) == 0
    finally:
        s.close()
    print('  端口 %d: %s' % (port, '通' if ok else '不通'))
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--host', required=True, help='GitLab 域名或 IP')
    ap.add_argument('--token', default='', help='Personal Access Token')
    ap.add_argument('--user', default=DEFAULT_USER, help='GitLab 用户名')
    ap.add_argument('--project', default=DEFAULT_PROJECT, help='项目名')
    ap.add_argument('--protocol', default='https', choices=['http', 'https'])
    ap.add_argument('--check-only', action='store_true')
    args = ap.parse_args()

    port = 443 if args.protocol == 'https' else 80
    if not check(args.host, port):
        print('\n✗ 连通性检查未通过，先解决网络再推')
        return 2

    base = '%s://%s' % (args.protocol, args.host)
    print('\nGitLab 地址: %s' % base)

    if args.check_only:
        print('（--check-only，仅检查不推送）')
        return 0

    if not args.token:
        print('\n✗ 缺少 --token（GitLab → Preferences → Access Tokens，勾 api + write_repository）')
        return 2

    if not os.path.isdir(os.path.join(REPO, '.git')):
        print('\n✗ %s 不是 git 仓库' % REPO)
        return 2

    # 1) 建项目（已存在会返回 400，不视为失败）
    print('\n[1/4] 确保项目存在')
    body = ('{"name":"%s","visibility":"private","initialize_with_readme":false}'
            % args.project)
    rc, out = run(['curl.exe', '-s', '-o', '-', '-w', '\n%{http_code}',
                   '--max-time', '20',
                   '-H', 'PRIVATE-TOKEN: %s' % args.token,
                   '-H', 'Content-Type: application/json',
                   '-X', 'POST', '%s/api/v4/projects' % base,
                   '--data', body], mask=args.token)
    code = out.strip().split('\n')[-1] if out.strip() else '?'
    print('  HTTP %s' % code)
    if code in ('400', '409'):
        print('  项目已存在，继续')
    elif code == '201':
        print('  项目已创建: %s/%s' % (args.user, args.project))
    elif code == '401':
        print('  ✗ token 无效或权限不足')
        return 2
        # 200 等也继续，交给 push 判断

    # 2) 配 remote（token 写进 URL，推完建议改回）
    print('\n[2/4] 配置 remote')
    url = '%s://oauth2:%s@%s/%s/%s.git' % (
        args.protocol, args.token, args.host, args.user, args.project)
    run(['git', 'remote', 'remove', 'origin'], cwd=REPO)
    rc, out = run(['git', 'remote', 'add', 'origin', url], cwd=REPO, mask=args.token)
    if rc != 0:
        print('  ✗ %s' % out[:150])
        return 2
    rc, out = run(['git', 'remote', '-v'], cwd=REPO, mask=args.token)
    print('  %s' % out.replace(args.token, '***')[:160])

    # 3) 推送
    print('\n[3/4] 推送 main')
    rc, out = run(['git', 'push', '-u', 'origin', 'main'], cwd=REPO, mask=args.token)
    print('  %s' % out[:600])
    if rc != 0:
        print('\n✗ 推送失败')
        return 2

    # 4) 回读验证
    print('\n[4/4] 回读验证')
    rc, out = run(['curl.exe', '-s', '--max-time', '20',
                   '-H', 'PRIVATE-TOKEN: %s' % args.token,
                   '%s/api/v4/projects/%s%%2F%s' % (base, args.user, args.project)],
                  mask=args.token)
    try:
        import json
        d = json.loads(out)
        print('  项目名  : %s' % d.get('path_with_namespace'))
        print('  可见性  : %s' % d.get('visibility'))
        print('  默认分支: %s' % d.get('default_branch'))
        print('  地址    : %s' % d.get('web_url'))
    except Exception:
        print('  回读失败（推送本身已成功，可到网页确认）')

    # 收尾：把 token 从 remote URL 移除
    run(['git', 'remote', 'set-url', 'origin',
         '%s/%s/%s.git' % (base, args.user, args.project)], cwd=REPO)
    print('\n✓ 完成。remote 已改为不含 token 的地址')
    return 0


if __name__ == '__main__':
    sys.exit(main())
