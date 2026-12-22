#!/usr/bin/env python3
"""MCP server (stdio) with one tool, bash, that runs commands on a worker lane over ssh.

It is the only tool the AI gets in a worker run: plugin code and CVE texts are untrusted, so nothing the AI does can
touch the machine worker.py runs on. usage: lane_mcp.py <remote work dir> -- <ssh command...>
"""
import json, re, subprocess, sys

workdir, ssh = sys.argv[1], sys.argv[3:]
CAP = 24000
# same commands as the deny list of claude-settings.json: the AI works only with the local test site
DENY = re.compile(r'(?:^|[;&|(`\n])\s*(?:sudo\s+)?(curl|wget|ssh|scp|git|svn|nc|sudo)\s')
TOOL = {'name': 'bash',
        'description': 'Run a bash script on the test machine. The working directory is always the work directory of this '
                       'CVE (src/, fix.diff); paths of the machine you were started on do not exist there. Write files with a quoted heredoc. curl, wget, ssh, scp, git, svn are not available.',
        'inputSchema': {'type': 'object', 'required': ['command'], 'properties': {
            'command': {'type': 'string'}, 'timeout': {'type': 'integer', 'description': 'seconds, default 300, at most 900'}}}}


def bash(a):
    cmd = str(a.get('command') or '')
    m = DENY.search(cmd)
    if m:
        return f'{m[1]} is not allowed here; use ~/vp/bin/probe for requests to the test site', True
    t = min(int(a.get('timeout') or 300), 900)
    r = subprocess.run(ssh + [f'cd {workdir} && timeout -k 5 {t} bash -s'], input=cmd, capture_output=True, text=True, errors='replace')
    out = r.stdout + (('\n[stderr]\n' + r.stderr) if r.stderr.strip() else '')
    if len(out) > CAP:
        out = out[:CAP // 2] + f'\n[... {len(out) - CAP} characters left out ...]\n' + out[-CAP // 2:]
    return (out or '(no output)') + (f'\n[exit code {r.returncode}]' if r.returncode else ''), False


for line in sys.stdin:
    try:
        q = json.loads(line)
    except ValueError:
        continue
    if 'id' not in q:
        continue
    m, p, ans = q.get('method'), q.get('params') or {}, {}
    if m == 'initialize':
        ans = {'result': {'protocolVersion': p.get('protocolVersion', '2025-06-18'), 'capabilities': {'tools': {}},
                          'serverInfo': {'name': 'lane', 'version': '1'}}}
    elif m == 'tools/list':
        ans = {'result': {'tools': [TOOL]}}
    elif m == 'tools/call':
        try:
            text, err = bash(p.get('arguments') or {})
        except Exception as e:
            text, err = f'{type(e).__name__}: {e}', True
        ans = {'result': {'content': [{'type': 'text', 'text': text}], 'isError': err}}
    elif m == 'ping':
        ans = {'result': {}}
    else:
        ans = {'error': {'code': -32601, 'message': 'unknown method'}}
    print(json.dumps({'jsonrpc': '2.0', 'id': q['id'], **ans}), flush=True)
