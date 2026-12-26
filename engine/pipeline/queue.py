#!/usr/bin/env python3
"""Work queue on top of state.db for the hourly cycle.

  queue.py sync              apply engine verdicts to cves.status; reset a 'running' left by a crash
  queue.py next              print "CVE SLUG VULN FIXED IDBASE" of the next CVE to test (exit 1 if none)
  queue.py mark CVE STATUS
  queue.py import            take over results of the worker (engine/worker) from the worker-results branch
  queue.py finish CVE        read the AI/runner result for CVE and record the final status

Priority: CVEs from the daily feed (source 'delta') first, then the backlog. Within each, the attack
classes where OWASP CRS is weakest come first (that is where our own rules add protection), see TIER_SQL;
then highest CVSS.
Final statuses (never overwritten by collect.py): rule-verified, crs-covered, cannot-reproduce,
not-applicable, rule-failed, needs-rule, fix-mismatch, timeout, over-budget, no-version, ai-error.
"""
import calendar, glob, json, os, re, sqlite3, subprocess, sys, time, zlib

HOME = os.path.expanduser('~')
DB = os.path.join(HOME, 'pipeline', 'state.db')
VP = os.path.join(HOME, 'vp')
VERDICTS = os.path.join(VP, 'out', 'verdicts.json')
RULES_OUT = os.path.join(VP, 'out', 'rules')
REPO_RULES = os.path.join(HOME, 'virtual-patching', 'rules', 'wordpress.conf')
LIMIT_RE = re.compile(r"hit your .{0,20}limit|usage limit|rate limit|limit · resets|credit balance", re.I)
# our rule ids: 41,000,000-41,099,999. The first rules used 4,100,000-4,199,999, which is reserved for Fastly.
ID_BASE = 41000000
WORKER_ID_BASE = 41050000   # from here on: ids given out by the worker
ID_RE = re.compile(r'\bid:(410\d{5})\b')
OLD_ID_RE = re.compile(r'\b(id:)(41\d{5})\b')
RUNNER_VERDICTS = {'rule-verified', 'crs-covered', 'cannot-reproduce', 'rule-failed', 'needs-rule', 'fix-mismatch'}


RESET_RE = re.compile(r"resets\s+(?:(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}),?\s+(?:at\s+)?)?"
                      r"(?P<h>\d{1,2})(?::(?P<m>\d{2}))?\s*(?P<ap>am|pm)", re.I)


def limit_reset(text, t=None):
    """Epoch when the AI limit resets, from claude's 'resets 10am (UTC)' / 'resets Dec 16, 10am (UTC)'
    message (+2 min margin); 3h from now if it cannot be parsed. The server runs in UTC."""
    t = time.time() if t is None else t
    m = None
    for m in RESET_RE.finditer(text):
        pass   # the last message is the relevant one
    if not m:
        return int(t) + 3 * 3600
    h = int(m['h']) % 12 + (12 if m['ap'].lower() == 'pm' else 0)
    mi = int(m['m'] or 0)
    g = time.gmtime(t)
    if m['mon']:
        mon = time.strptime(m['mon'], '%b').tm_mon
        year = g.tm_year + (1 if mon < g.tm_mon else 0)
        ts = calendar.timegm((year, mon, int(m['day']), h, mi, 0))
    else:
        ts = calendar.timegm((g.tm_year, g.tm_mon, g.tm_mday, h, mi, 0))
        if ts <= t - 3600:      # "10am" said after 10am means tomorrow
            ts += 86400
    return int(max(ts, t)) + 120


MAX_LIMIT_RETRIES = 1
MAX_EXTRA = 2
ATTEMPTS = os.path.join(HOME, 'pipeline', '.ai_limit_hits.json')


def limit_hits(cve):
    """Count one more usage-limit interruption for cve; return the new total."""
    try:
        d = json.load(open(ATTEMPTS))
    except (OSError, ValueError):
        d = {}
    d[cve] = d.get(cve, 0) + 1
    json.dump(d, open(ATTEMPTS, 'w'))
    return d[cve]


def conclusion_summary(concl):
    """First paragraph of CONCLUSION.txt (the AI writes it as the public one-paragraph summary)."""
    para = concl.strip().split('\n\n', 1)[0]
    return ' '.join(para.split())[:600]


def now():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def vkey(v):
    return [int(x) if x.isdigit() else x for x in re.split(r'[.\-]', v)]


def safe_vkey(v):
    return [(0, x, '') if isinstance(x, int) else (1, 0, x) for x in vkey(v)]


def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


def load_verdicts():
    return json.load(open(VERDICTS)) if os.path.exists(VERDICTS) else []


def save_verdict(v):
    allv = {x['cve']: x for x in load_verdicts()}
    allv[v['cve']] = {**allv.get(v['cve'], {}), **v}
    json.dump(list(allv.values()), open(VERDICTS, 'w'), indent=2)


def drop_verdict(cve):
    """Forget what the runner said during a run that did not finish; it is not a result."""
    allv = load_verdicts()
    if any(x['cve'] == cve for x in allv):
        json.dump([x for x in allv if x['cve'] != cve], open(VERDICTS, 'w'), indent=2)


def set_status(c, cve, status, reason):
    c.execute('UPDATE cves SET status=?, reason=?, checked=? WHERE cve=?', (status, reason, now(), cve))
    c.commit()


def new_id(old):
    return str(ID_BASE + int(old) - 4100000)


def renumber(text):
    return OLD_ID_RE.sub(lambda m: m[1] + new_id(m[2]), text)


def migrate_ids():
    """Move rules and verdicts still on the old id range to the new one (no-op once done). Without this
    assemble.py would put the old ids back into the repo."""
    for f in glob.glob(os.path.join(RULES_OUT, '*.conf')) + glob.glob(os.path.join(VP, 'cases', '*.conf')):
        old = open(f).read()
        new = renumber(old)
        if new != old:
            open(f, 'w').write(new)
            print('renumbered', f)
    for v in load_verdicts():
        if re.fullmatch(r'41\d{5}', str(v.get('rule_id') or '')):
            save_verdict({'cve': v['cve'], 'rule_id': new_id(v['rule_id'])})


def sync():
    migrate_ids()
    c = db()
    for r in c.execute("SELECT cve FROM cves WHERE status='running'").fetchall():
        drop_verdict(r['cve'])   # interrupted run
    for v in load_verdicts():
        r = c.execute('SELECT status FROM cves WHERE cve=?', (v['cve'],)).fetchone()
        if r and r['status'] in ('ready', 'running') and v.get('verdict'):
            set_status(c, v['cve'], v['verdict'], 'engine verdict ' + v.get('tested', ''))
    c.execute("UPDATE cves SET status='ready', reason='reset after interrupted run' WHERE status='running'")
    c.commit()


def worker_share(slug):
    """3 of 4 plugins are the worker's to start with; both sides turn to the other's when their own are done."""
    return zlib.crc32(slug.encode()) % 4 != 0


def import_worker():
    """Record results from results.json on the worker-results branch for CVEs still waiting here."""
    repo = os.path.join(HOME, 'virtual-patching')
    git = ['git', '-C', repo]
    if subprocess.run(git + ['fetch', '-q', 'origin', 'worker-results'], capture_output=True).returncode:
        return   # no such branch
    r = subprocess.run(git + ['show', 'FETCH_HEAD:results.json'], capture_output=True, text=True)
    if r.returncode:
        return
    c = db()
    for cve, x in json.loads(r.stdout).items():
        row = c.execute('SELECT status FROM cves WHERE cve=?', (cve,)).fetchone()
        v, rule = x.get('verdict') or {}, x.get('rule')
        if not row or row['status'] != 'ready' or not re.fullmatch(r'CVE-\d{4}-\d+', cve) or v.get('cve') != cve:
            continue
        if v.get('verdict') == 'rule-verified':
            ids = re.findall(r'\bid:(\d+)', rule or '')
            if not ids or any(not WORKER_ID_BASE <= int(i) < ID_BASE + 100000 for i in ids):
                print(cve, 'worker rule ignored: ids', ids)
                continue
            os.makedirs(RULES_OUT, exist_ok=True)
            open(os.path.join(RULES_OUT, cve + '.conf'), 'w').write(rule)
        if x.get('evidence'):
            ev = os.path.join(VP, 'out', 'evidence')
            os.makedirs(ev, exist_ok=True)
            json.dump(x['evidence'], open(os.path.join(ev, cve + '.json'), 'w'), indent=2)
        drop_verdict(cve)
        save_verdict(v)
        set_status(c, cve, x['status'], x['reason'])
        print(cve, '->', x['status'], '(worker)')


def next_id_base():
    ids = []
    for f in [REPO_RULES] + glob.glob(os.path.join(RULES_OUT, '*.conf')):
        if os.path.exists(f):
            ids += [int(x) for x in ID_RE.findall(renumber(open(f).read()))]
    ids = [i for i in ids if i < WORKER_ID_BASE]
    base = max(ids) + 1 if ids else ID_BASE
    return (base + 9) // 10 * 10


def vulnerable_version(c, r):
    w = c.execute('SELECT versions FROM wporg WHERE type=? AND slug=?', (r['type'], r['slug'])).fetchone()
    versions = json.loads(w['versions'] or '[]') if w else []
    fixed = r['fixed_version']
    if r['affected_op'] != 'lt' and r['affected_max'] in versions:
        return r['affected_max']
    below = [v for v in versions if v != 'trunk' and safe_vkey(v) < safe_vkey(fixed)]
    return max(below, key=safe_vkey) if below else None


# Order of the backlog, from the results of 2026-12-22..26 (612 CVEs): share that ended in a rule / cost per CVE.
# 0  no account needed: access control (34 %, cheapest), upload, rce, ssrf, lfi (43-62 %)
# 1  the same kinds with an account (43-80 %), and sqli without one
# 2  other sqli, deserialization (CRS blocks many), access control that needs an account (a WAF cannot tell roles apart)
# 3  xss and anything else: 28 %, expensive, often covered by CRS or not reproducible
TIER_SQL = """CASE
    WHEN pr = 'N' AND class IN ('authz', 'auth-bypass', 'privesc', 'upload', 'rce', 'ssrf', 'lfi') THEN 0
    WHEN class IN ('upload', 'rce', 'ssrf', 'lfi') OR (class = 'sqli' AND pr = 'N') THEN 1
    WHEN class IN ('sqli', 'deserialization', 'authz', 'auth-bypass', 'privesc') THEN 2
    ELSE 3 END"""


def next_():
    c = db()
    rows = c.execute(f"""SELECT * FROM cves WHERE status='ready' AND type='plugin' AND slug IS NOT NULL
                        AND fixed_version IS NOT NULL
                        ORDER BY (source='delta') DESC, {TIER_SQL}, score DESC, published DESC""").fetchall()
    if os.environ.get('VP_WORKER') == '1':   # only while a worker runs: without one its 3/4 would wait for nothing
        rows.sort(key=lambda r: r['source'] != 'delta' and worker_share(r['slug']))   # stable: the order above within each half
    for r in rows:
        vuln = vulnerable_version(c, r)
        if not vuln:
            set_status(c, r['cve'], 'no-version', 'no vulnerable version on wordpress.org svn')
            continue
        # up to MAX_EXTRA more CVEs of the same plugin and versions share this run (one site, one diff)
        extra = [x['cve'] for x in rows if x['cve'] != r['cve'] and x['slug'] == r['slug']
                 and x['fixed_version'] == r['fixed_version'] and vulnerable_version(c, x) == vuln][:MAX_EXTRA]
        print(r['cve'], r['slug'], vuln, r['fixed_version'], next_id_base(), *extra)
        return 0
    return 1


def finish(cve, extra=False):
    """Record the result of a run. extra: cve was a further CVE of the run, after the first one."""
    c = db()
    work = os.path.join(VP, 'ai', cve)
    log = open(os.path.join(work, 'claude.log'), errors='replace').read() if os.path.exists(os.path.join(work, 'claude.log')) else ''
    run_log = os.path.join(VP, 'ai', cve + '.run.log')
    run = open(run_log, errors='replace').read() if os.path.exists(run_log) else ''
    concl_p = os.path.join(work, 'CONCLUSION.txt')
    concl = open(concl_p, errors='replace').read().strip() if os.path.exists(concl_p) else ''
    tested = time.strftime('%Y-%m-%d', time.gmtime())

    if not concl and LIMIT_RE.search(log[-2000:] + run[-2000:]):
        cool = os.path.join(HOME, 'pipeline', '.ai_cooldown_until')
        until = limit_reset(log[-2000:] + run[-2000:])
        open(cool, 'w').write(str(until))
        when = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(until))
        # one retry only: a CVE whose runs keep getting cut off by the limit is the expensive kind
        if limit_hits(cve) >= MAX_LIMIT_RETRIES + 1:
            set_status(c, cve, 'ai-error', 'AI usage limit cut off every attempt; set it back to ready by hand')
            print(cve, '-> ai-error (AI usage limit again; cooldown until', when + ')')
        else:
            drop_verdict(cve)
            set_status(c, cve, 'ready', 'AI usage limit reached, will retry')
            print(cve, '-> ready (AI usage limit; cooldown until', when + ')')
        return

    v = next((x for x in load_verdicts() if x['cve'] == cve and x.get('tested') == tested), None)
    case = os.path.join(VP, 'cases', cve + '.json')
    if extra and not concl and not (v and v.get('verdict') in ('rule-verified', 'crs-covered')):
        # the run ended before (or while) it got to this one: it gets a run of its own
        drop_verdict(cve)
        set_status(c, cve, 'ready', 'not finished in a shared run')
        print(cve, '-> ready (not finished in a shared run)')
        return

    if v and os.path.exists(case) and v.get('verdict') in RUNNER_VERDICTS:
        verdict, reason = v['verdict'], 'runner: ' + v['verdict']
    else:
        prefix = concl.split(':', 1)[0].strip().lower() if concl else ''
        if prefix == 'cannot-reproduce':
            verdict = 'cannot-reproduce'
            m = re.search(r'\bsteps=(\d+) ', run)
            if m and int(m[1]) < 8 and limit_hits(cve + ' gave up early') == 1:
                # concluded without really trying: one more run
                set_status(c, cve, 'ready', 'gave up without testing, one retry')
                print(cve, '-> ready (cannot-reproduce after', m[1], 'steps, one retry)')
                return
        elif prefix == 'not-waf':
            verdict = 'not-applicable'
        elif not concl and 'AI_EXIT=124' in run:
            verdict = 'timeout'   # hit the time cap
        elif not concl and 'AI_EXIT=125' in run:
            verdict = 'over-budget'   # hit the step/token cap of run_ai.py; can be set back to ready by hand
        else:
            # AI claimed something the runner could not confirm (no case file) -> not trusted
            verdict = 'ai-error'
        reason = (conclusion_summary(concl) if concl else
                  'stopped by Claude cyber safeguards' if 'cyber-safeguards' in log else 'no conclusion written')
        save_verdict({'cve': cve, 'verdict': verdict, 'tested': tested, 'reason': reason})

    if verdict == 'rule-verified':
        rule = os.path.join(VP, 'cases', cve + '.conf')
        os.makedirs(RULES_OUT, exist_ok=True)
        open(os.path.join(RULES_OUT, cve + '.conf'), 'w').write(open(rule).read())
        ids = ID_RE.findall(open(rule).read())
        mode = 'deny' if re.search(r'\bdeny\b', open(rule).read()) else 'pass'
        save_verdict({'cve': cve, 'rule_id': ids[0] if ids else None, 'mode': mode})
    set_status(c, cve, verdict, reason)
    print(cve, '->', verdict)


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    if cmd == 'sync':
        sync()
    elif cmd == 'next':
        sys.exit(next_())
    elif cmd == 'import':
        import_worker()
    elif cmd == 'mark':
        set_status(db(), sys.argv[2], sys.argv[3], 'cycle ' + now())
    elif cmd == 'finish':
        finish(sys.argv[2], 'extra' in sys.argv[3:])
    else:
        print(__doc__)
        sys.exit(2)
