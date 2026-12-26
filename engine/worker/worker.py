#!/usr/bin/env python3
"""Second worker for the backlog: test environments on another machine, the AI on this one.

usage: worker.py <user@host> [<user@host> ...]        one test environment ("lane", see lane-setup.sh) per argument

Takes CVEs from the public queue (data/status.json on main), its share of the plugins first (queue.py worker_share);
CVEs collected in the last 2 days are left to the pipeline server. For each: ai_rule.sh prepares the lane, `claude -p` runs
here with the lane's bash as its only tool, ai_rule.sh judges with runner.py on the lane. Results go to results.json on the
worker-results branch; the pipeline server imports and publishes them (queue.py import). On a usage limit all lanes wait.
Settings: VP_AI_MODEL, VP_AI_MAX_STEPS, VP_AI_MAX_MTOK (see config.env.example), VP_WORKER_STATE (default ~/.local/share/vp-worker).
Stop: touch <state>/stop (lanes finish what they are doing).
"""
import importlib.util, json, os, re, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.realpath(__file__))
ENGINE = os.path.dirname(HERE)
REPO = os.path.dirname(ENGINE)
STATE = os.environ.get('VP_WORKER_STATE', os.path.expanduser('~/.local/share/vp-worker'))
OUT = os.path.join(STATE, 'results')          # checkout of the worker-results branch
MODEL = os.environ.get('VP_AI_MODEL', 'sonnet')
STEPS, MTOK = int(os.environ.get('VP_AI_MAX_STEPS', 60)), float(os.environ.get('VP_AI_MAX_MTOK', 3))
os.makedirs(os.path.join(STATE, 'ai'), exist_ok=True)


def load(name):
    s = importlib.util.spec_from_file_location('vp_' + name, os.path.join(ENGINE, 'pipeline', name + '.py'))
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


Q, C = load('queue'), load('collect')
lock, git_lock = threading.RLock(), threading.Lock()
busy, wait_until = set(), [0]


def log(*a):
    print(time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), *a, flush=True)


def jload(p, d):
    try:
        return json.load(open(p))
    except (OSError, ValueError):
        return d


def jsave(p, x):
    json.dump(x, open(p + '.tmp', 'w'), indent=1)
    os.replace(p + '.tmp', p)


SKIP = os.path.join(STATE, 'skip.json')       # CVE -> why this worker does not take it (again)
VERSIONS = os.path.join(STATE, 'versions.json')
TRIES = os.path.join(STATE, 'tries.json')     # CVE -> runs without a result
skip, versions, tries = jload(SKIP, {}), jload(VERSIONS, {}), jload(TRIES, {})


def run(args, **k):
    return subprocess.run(args, capture_output=True, text=True, errors='replace', **{'stdin': subprocess.DEVNULL, **k} if 'input' not in k else k)


def git(*a, cwd=REPO):
    r = run(['git', '-C', cwd, *a])
    if r.returncode:
        raise RuntimeError('git ' + a[0] + ': ' + r.stderr.strip()[:300])
    return r.stdout


def results():
    return jload(os.path.join(OUT, 'results.json'), {})


def setup_results():
    if os.path.isdir(OUT):
        return
    url = git('remote', 'get-url', 'origin').strip()
    if run(['git', 'clone', '-q', '--single-branch', '-b', 'worker-results', url, OUT]).returncode:
        os.makedirs(OUT)
        git('init', '-q', '-b', 'worker-results', cwd=OUT)
        git('remote', 'add', 'origin', url, cwd=OUT)


def publish(new):
    with git_lock:
        jsave(os.path.join(OUT, 'results.json'), {**results(), **new})
        git('add', 'results.json', cwd=OUT)
        git('commit', '-q', '-m', 'worker: ' + ', '.join(f"{c} {x['status']}" for c, x in new.items()), cwd=OUT)
        try:
            git('push', '-q', 'origin', 'worker-results', cwd=OUT)
        except RuntimeError as e:
            log('push failed, goes with the next result:', e)


def vulnerable(x):
    slug = x['slug']
    if slug not in versions:
        st, d = C.http_json(C.WPORG['plugin'].format(s=slug))
        if st not in (200, 404):
            return None
        vs = (d or {}).get('versions') if st == 200 else {}
        versions[slug] = list(vs) if isinstance(vs, dict) else []
        jsave(VERSIONS, versions)
    vs = versions[slug]
    if x['affected_op'] != 'lt' and x['affected_max'] in vs:
        return x['affected_max']
    below = [v for v in vs if v != 'trunk' and Q.safe_vkey(v) < Q.safe_vkey(x['fixed_version'])]
    return max(below, key=Q.safe_vkey) if below else None


def tier(x):
    """Same order as queue.py TIER_SQL."""
    c, pr = x['class'], x['pr']
    access = c in ('authz', 'auth-bypass', 'privesc')
    direct = c in ('upload', 'rce', 'ssrf', 'lfi')
    if pr == 'N' and (access or direct):
        return 0
    if direct or (c == 'sqli' and pr == 'N'):
        return 1
    return 2 if access or c in ('sqli', 'deserialization') else 3


def take():
    """Next CVEs of one plugin version: [records], vulnerable version, rule id base; None when there is nothing."""
    with lock:
        git('fetch', '-q', 'origin', 'main')
        todo = json.loads(git('show', 'origin/main:data/status.json'))['testing']
        done, recent = results(), time.strftime('%Y-%m-%d', time.gmtime(time.time() - 2 * 86400))
        todo = [x for x in todo if x['type'] == 'plugin' and x['slug'] and x['fixed_version'] and x['first_seen'] < recent
                and x['cve'] not in done and x['cve'] not in skip and x['slug'] not in busy]
        todo.sort(key=lambda x: (not Q.worker_share(x['slug']), tier(x), -(x['score'] or 0)))
        for x in todo:
            v = vulnerable(x)
            if not v:
                continue      # the pipeline server records these as no-version
            group = [x] + [y for y in todo if y is not x and y['slug'] == x['slug'] and y['fixed_version'] == x['fixed_version']
                           and vulnerable(y) == v][:Q.MAX_EXTRA]
            p = os.path.join(STATE, 'next_id')
            base = jload(p, Q.WORKER_ID_BASE)
            jsave(p, base + 10 * len(group))
            busy.add(x['slug'])
            return group, v, base
    return None


def process(lane, group, vuln, base):
    ssh = ['ssh', '-o', 'BatchMode=yes', '-o', 'ControlMaster=auto', '-o', 'ControlPersist=300', '-o', 'ServerAliveInterval=30',
           '-o', f'ControlPath={STATE}/ssh-%r', lane]
    sh = lambda script, **k: run(ssh + [script], **k)
    cves = [x['cve'] for x in group]
    slug, fixed = group[0]['slug'], group[0]['fixed_version']
    args = ' '.join([cves[0], slug, vuln, fixed, str(base)] + cves[1:])
    if not re.fullmatch(r'[A-Za-z0-9 ._+~-]+', args):
        raise RuntimeError('odd characters in ' + args)
    for x in group:
        full = C.fetch_cve(x['cve']) or {}
        rec = [{k: x.get(k) for k in ('cve', 'type', 'slug', 'class', 'score', 'cvss', 'pr', 'ui', 'affected_max', 'fixed_version',
                                      'published', 'title', 'description')} | {'refs': full.get('refs', [])}]
        sh(f"mkdir -p vp/ai/{x['cve']} && cat > vp/ai/{x['cve']}/cve.json", input=json.dumps(rec))
        os.makedirs(os.path.join(STATE, 'ai', x['cve']), exist_ok=True)
        json.dump(rec, open(os.path.join(STATE, 'ai', x['cve'], 'cve.json'), 'w'))   # run_ai.py reads the class here
        sh(f"sqlite3 pipeline/state.db \"INSERT OR REPLACE INTO cves(cve,status) VALUES('{x['cve']}','running')\"")
    r = sh(f'VP_PHASE=prep nice ./ai_rule.sh {args}')
    if r.returncode or 'env setup incomplete' in r.stdout:
        raise RuntimeError('lane not ready: ' + (r.stdout + r.stderr)[-300:] + sh(f'tail -5 vp/ai/{cves[0]}/env.log').stdout[-300:])
    work = os.path.join(STATE, 'ai', cves[0])
    open(os.path.join(work, 'prompt.txt'), 'w').write(sh(f'cat vp/ai/{cves[0]}/prompt.txt').stdout)
    mcp = {'mcpServers': {'lane': {'command': 'python3', 'args': ['-I', os.path.join(HERE, 'lane_mcp.py'), f'vp/ai/{cves[0]}', '--'] + ssh}}}
    n = len(group) - 1
    ai = run(['python3', '-I', os.path.join(ENGINE, 'run_ai.py'), work, os.path.join(STATE, 'ai_usage.log'), '+'.join(cves),
              str(STEPS + 25 * n), str(MTOK + n), str(1800 + 480 * n), '--', os.path.expanduser('~/.local/bin/claude'), '-p',
              '--model', MODEL, '--tools', '', '--strict-mcp-config', '--mcp-config', json.dumps(mcp), '--allowedTools', 'mcp__lane__bash',
              '--setting-sources', '', '--disable-slash-commands', '--permission-mode', 'default'],
             env={**os.environ, 'VP_REMOTE': ' '.join(ssh), 'MCP_TOOL_TIMEOUT': '960000'})
    sh(f'cat > vp/ai/{cves[0]}/claude.log', input=open(os.path.join(work, 'claude.log')).read() if os.path.exists(os.path.join(work, 'claude.log')) else '')
    judged = sh(f'VP_PHASE=judge nice ./ai_rule.sh {args}').stdout
    runlog = ai.stdout + f'\nAI_EXIT={ai.returncode}\n' + judged
    new, again = {}, []
    for i, x in enumerate(group):
        c = x['cve']
        sh(f'cat > vp/ai/{c}.run.log', input=runlog)
        said = sh(f"rm -f pipeline/.ai_cooldown_until; python3 -I pipeline/queue.py finish {c} {'extra' if i else ''}").stdout.strip()
        log(lane.split('@')[0], said or f'{c}: finish failed')
        got = sh(f"""python3 -I - <<'P'
import json, os, sqlite3
h = os.path.expanduser('~/'); c = {c!r}
rd = lambda p: open(h + p, errors='replace').read() if os.path.exists(h + p) else None
s = sqlite3.connect(h + 'pipeline/state.db').execute('select status, reason from cves where cve=?', (c,)).fetchone()
v = next((x for x in json.loads(rd('vp/out/verdicts.json') or '[]') if x['cve'] == c), None)
print(json.dumps({{'status': s[0], 'reason': s[1], 'verdict': v, 'evidence': json.loads(rd('vp/out/evidence/' + c + '.json') or 'null'),
                  'rule': rd('vp/out/rules/' + c + '.conf'), 'cooldown': int(rd('pipeline/.ai_cooldown_until') or 0)}}))
P""").stdout
        res = json.loads(got)
        cool = res.pop('cooldown')
        if cool:
            wait_until[0] = max(wait_until[0], cool)
            log('AI usage limit, all lanes wait until', time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(cool)))
        if res['status'] in ('ready', 'running') or not res['verdict']:
            again.append(c)
            with lock:
                tries[c] = tries.get(c, 0) + (not cool)     # a usage limit is not the CVE's fault
                jsave(TRIES, tries)
                if tries[c] >= 2:
                    skip[c] = 'no result in 2 runs'          # left to the pipeline server
                    jsave(SKIP, skip)
        else:
            res['reason'] = res['reason'] or res['status']
            new[c] = res
    if new:
        publish(new)
    return again


def lane_loop(lane):
    fails = 0
    while not os.path.exists(os.path.join(STATE, 'stop')) and fails < 3:
        if time.time() < wait_until[0]:
            time.sleep(60)
            continue
        slug = None
        try:
            t = take()
            if not t:
                log(lane, 'nothing left for the worker')
                return
            group, vuln, base = t
            slug = group[0]['slug']
            log(lane.split('@')[0], 'testing', '+'.join(x['cve'] for x in group), f"({slug} {vuln} -> {group[0]['fixed_version']})")
            process(lane, group, vuln, base)
            fails = 0
        except Exception as e:
            fails += 1
            log(lane, 'error:', type(e).__name__, str(e)[:500])
            if slug:
                with lock:      # leave these to the pipeline server
                    skip.update({x['cve']: str(e)[:200] for x in group})
                    jsave(SKIP, skip)
            time.sleep(30)
        finally:
            with lock:
                busy.discard(slug)
    log(lane, 'stopped')


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    setup_results()
    ts = [threading.Thread(target=lane_loop, args=(a,)) for a in sys.argv[1:]]
    for t in ts:
        t.start()
        time.sleep(5)
    for t in ts:
        t.join()
