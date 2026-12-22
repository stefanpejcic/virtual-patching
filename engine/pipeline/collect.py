#!/usr/bin/env python3
"""Daily collection for the virtual patching pipeline (steps 1-3).

1. slugs in use      <- api.openpanel.com cache, via the restricted slug-feed key
2. CVEs              <- cvelistV5 deltaLog (new/updated since last run) + backlog from the feed
3. classify          <- WAF candidate? free on wordpress.org? patched? -> status in state.db

Statuses: ready | unpatched | premium | not-waf | not-in-use | no-slug
"""
import json, os, re, sqlite3, subprocess, sys, time, urllib.request, urllib.error, urllib.parse
from concurrent.futures import ThreadPoolExecutor

HOME = os.path.expanduser('~/pipeline')   # state lives here; the code may be a symlink into the repo checkout
DB = os.path.join(HOME, 'state.db')
# ssh target of the restricted slug-feed key: server-only setting, from ~/pipeline/config.env (see config.env.example)
FEED_HOST = os.environ.get('VP_FEED_HOST', '')
DELTA = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json'
RAW = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{b}xxx/{id}.json'
WPORG = {'plugin': 'https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]={s}&request[fields][versions]=1',
         'theme': 'https://api.wordpress.org/themes/info/1.2/?action=theme_information&request[slug]={s}&request[fields][versions]=1'}
UA = 'openpanel-virtual-patching/0.1'
BACKLOG_PER_RUN = int(os.environ.get('BACKLOG_PER_RUN', '150'))

# CWE -> attack class; only these are worth a WAF rule
CWE_CLASS = {
    '89': 'sqli', '564': 'sqli',
    '434': 'upload', '351': 'upload',
    '22': 'lfi', '23': 'lfi', '35': 'lfi', '73': 'lfi', '98': 'lfi',
    '77': 'rce', '78': 'rce', '94': 'rce', '95': 'rce', '96': 'rce',
    '502': 'deserialization',
    '862': 'authz', '863': 'authz', '285': 'authz', '639': 'authz', '284': 'authz',
    '269': 'privesc', '266': 'privesc', '287': 'auth-bypass', '288': 'auth-bypass', '306': 'auth-bypass', '290': 'auth-bypass',
    '918': 'ssrf', '611': 'xxe', '79': 'xss', '80': 'xss',
}
WAF_CLASSES = {'sqli', 'upload', 'lfi', 'rce', 'deserialization', 'privesc', 'auth-bypass', 'authz', 'ssrf', 'xxe', 'xss'}

SLUG_RES = [
    ('plugin', re.compile(r'plugins\.trac\.wordpress\.org/(?:browser|changeset/\d+|log)/([a-z0-9._-]+)', re.I)),
    ('plugin', re.compile(r'(?:www\.)?wordpress\.org/plugins/([a-z0-9._-]+)', re.I)),
    ('plugin', re.compile(r'wordfence\.com/threat-intel/vulnerabilities/wordpress-plugins/([a-z0-9._-]+)', re.I)),
    ('plugin', re.compile(r'patchstack\.com/database/(?:wordpress/plugin|vulnerability)/([a-z0-9._-]+)', re.I)),
    ('plugin', re.compile(r'wpscan\.com/plugin/([a-z0-9._-]+)', re.I)),
    ('theme', re.compile(r'themes\.trac\.wordpress\.org/(?:browser|changeset/\d+|log)/([a-z0-9._-]+)', re.I)),
    ('theme', re.compile(r'(?:www\.)?wordpress\.org/themes/([a-z0-9._-]+)', re.I)),
    ('theme', re.compile(r'wordfence\.com/threat-intel/vulnerabilities/wordpress-themes/([a-z0-9._-]+)', re.I)),
    ('theme', re.compile(r'patchstack\.com/database/(?:wordpress/theme)/([a-z0-9._-]+)', re.I)),
]
CHANGESET_RE = re.compile(r'https?://(?:plugins|themes)\.trac\.wordpress\.org/changeset[^\s"\']*', re.I)
CORE_RE = re.compile(r'\bwordpress core\b|core\.trac\.wordpress\.org', re.I)


def log(*a):
    print(time.strftime('%H:%M:%S'), *a, flush=True)


def http_json(url, timeout=20):
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode('utf-8', 'replace'))
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode('utf-8', 'replace'))
        except Exception:
            return e.code, None
    except Exception:
        return 0, None


def vkey(v):
    """Rough PHP version_compare: numeric parts compared as ints, suffixes as strings."""
    parts = re.findall(r'\d+|[a-z]+', (v or '').lower())
    return [(0, int(p)) if p.isdigit() else (-1, p) for p in parts]


def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.executescript('''
    CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS slugs (type TEXT, slug TEXT, name TEXT, first_seen TEXT, last_seen TEXT,
        feed_vulns TEXT, backlog_done INTEGER DEFAULT 0, PRIMARY KEY (type, slug));
    CREATE TABLE IF NOT EXISTS wporg (type TEXT, slug TEXT, fetched INTEGER, found INTEGER, latest TEXT,
        versions TEXT, PRIMARY KEY (type, slug));
    CREATE TABLE IF NOT EXISTS cves (cve TEXT PRIMARY KEY, type TEXT, slug TEXT, cna TEXT, title TEXT,
        description TEXT, cwe TEXT, class TEXT, cvss TEXT, score REAL, pr TEXT, ui TEXT,
        affected_max TEXT, affected_op TEXT, fixed_version TEXT, changesets TEXT, refs TEXT,
        in_use INTEGER, status TEXT, reason TEXT, source TEXT, published TEXT, updated TEXT,
        first_seen TEXT, checked TEXT);
    CREATE INDEX IF NOT EXISTS cves_status ON cves(status);
    ''')
    return c


def meta_get(c, k, d=None):
    r = c.execute('SELECT v FROM meta WHERE k=?', (k,)).fetchone()
    return r['v'] if r else d


def meta_set(c, k, v):
    c.execute('INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', (k, v))


# ---------------------------------------------------------------- step 1
def sync_slugs(c):
    if not FEED_HOST:
        raise SystemExit('VP_FEED_HOST is not set (put it in ~/pipeline/config.env)')
    out = subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=20', FEED_HOST],
                         capture_output=True, text=True, timeout=300)
    feed = json.loads(out.stdout)
    today = time.strftime('%Y-%m-%d')
    new = 0
    for x in feed:
        r = c.execute('SELECT 1 FROM slugs WHERE type=? AND slug=?', (x['type'], x['slug'])).fetchone()
        if not r:
            new += 1
        c.execute('''INSERT INTO slugs(type,slug,name,first_seen,last_seen,feed_vulns) VALUES(?,?,?,?,?,?)
                     ON CONFLICT(type,slug) DO UPDATE SET name=excluded.name, last_seen=excluded.last_seen,
                     feed_vulns=excluded.feed_vulns''',
                  (x['type'], x['slug'], x.get('name'), today, x['seen'], json.dumps(x.get('vulns') or [])))
    c.commit()
    log(f'slugs: {len(feed)} in feed, {new} new')
    return {(x['type'], x['slug']) for x in feed}


# ---------------------------------------------------------------- step 2
def parse_cve(rec):
    meta = rec.get('cveMetadata', {})
    cna = rec.get('containers', {}).get('cna', {})
    adp = rec.get('containers', {}).get('adp', []) or []
    refs = [r.get('url', '') for r in cna.get('references', [])]
    desc = next((d.get('value', '') for d in cna.get('descriptions', []) if d.get('lang', '').startswith('en')), '')
    title = cna.get('title', '')
    cwes = []
    for pt in cna.get('problemTypes', []) + [p for a in adp for p in a.get('problemTypes', [])]:
        for d in pt.get('descriptions', []):
            m = re.match(r'CWE-(\d+)', d.get('cweId') or d.get('description') or '')
            if m:
                cwes.append(m.group(1))
    vector, score = None, None
    for m in cna.get('metrics', []) + [m for a in adp for m in a.get('metrics', [])]:
        for k in ('cvssV3_1', 'cvssV3_0', 'cvssV4_0'):
            if k in m:
                vector, score = m[k].get('vectorString'), m[k].get('baseScore')
                break
        if vector:
            break
    pr = (re.search(r'/PR:([NLH])', vector or '') or [None, None])[1]
    ui = (re.search(r'/UI:([NRPA])', vector or '') or [None, None])[1]
    typ, slug = None, None
    for t, rx in SLUG_RES:
        for u in refs:
            m = rx.search(u)
            if m:
                typ, slug = t, m.group(1).lower().strip('/')
                break
        if slug:
            break
    if not slug and (CORE_RE.search(desc) or CORE_RE.search(' '.join(refs))):
        typ, slug = 'core', 'wordpress'
    amax, aop = None, None
    for a in cna.get('affected', []):
        for v in a.get('versions', []):
            if v.get('status') != 'affected':
                continue
            if v.get('lessThanOrEqual'):
                amax, aop = v['lessThanOrEqual'], 'le'
            elif v.get('lessThan'):
                amax, aop = v['lessThan'], 'lt'
    wp = bool(slug) or 'wordpress' in (desc + ' ' + json.dumps(cna.get('affected', []))).lower()
    return {
        'cve': meta.get('cveId'), 'state': meta.get('state'), 'wp': wp, 'type': typ, 'slug': slug,
        'cna': (cna.get('providerMetadata') or {}).get('shortName'), 'title': title, 'description': desc,
        'cwe': ','.join(sorted(set(cwes))), 'cvss': vector, 'score': score, 'pr': pr, 'ui': ui,
        'affected_max': amax, 'affected_op': aop, 'refs': refs,
        'changesets': sorted(set(m.group(0) for u in refs for m in CHANGESET_RE.finditer(u))),
        'published': meta.get('datePublished'), 'updated': meta.get('dateUpdated'),
    }


def fetch_cve(cid):
    y, n = cid.split('-')[1], cid.split('-')[2]
    st, rec = http_json(RAW.format(y=y, b=n[:-3] or '0', id=cid))
    return parse_cve(rec) if st == 200 and rec else None


def delta_ids(c):
    since = meta_get(c, 'delta_since', time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(time.time() - 2 * 86400)))
    st, log_ = http_json(DELTA, timeout=60)
    if st != 200 or not isinstance(log_, list):
        log('deltaLog fetch failed', st)
        return [], since
    ids, newest = set(), since
    for e in log_:
        if e.get('fetchTime', '') <= since:
            continue
        newest = max(newest, e['fetchTime'])
        for k in ('new', 'updated'):
            for x in e.get(k) or []:
                ids.add(x['cveId'])
    return sorted(ids), newest


# ---------------------------------------------------------------- step 3
def wporg(c, typ, slug):
    r = c.execute('SELECT * FROM wporg WHERE type=? AND slug=?', (typ, slug)).fetchone()
    if r and time.time() - r['fetched'] < 86400:
        return r
    st, d = http_json(WPORG[typ].format(s=urllib.parse.quote(slug)))
    found = int(st == 200 and isinstance(d, dict) and not d.get('error') and bool(d.get('version')))
    versions = sorted((d.get('versions') or {}).keys(), key=vkey) if found and isinstance(d.get('versions'), dict) else []
    c.execute('''INSERT INTO wporg(type,slug,fetched,found,latest,versions) VALUES(?,?,?,?,?,?)
                 ON CONFLICT(type,slug) DO UPDATE SET fetched=excluded.fetched, found=excluded.found,
                 latest=excluded.latest, versions=excluded.versions''',
              (typ, slug, int(time.time()), found, d.get('version') if found else None, json.dumps(versions)))
    return c.execute('SELECT * FROM wporg WHERE type=? AND slug=?', (typ, slug)).fetchone()


def classify(c, p, in_use_set):
    klass = next((CWE_CLASS[w] for w in p['cwe'].split(',') if w in CWE_CLASS), None)
    in_use = int((p['type'], p['slug']) in in_use_set) if p['slug'] else 0
    fixed = None
    if not p['slug']:
        return 'no-slug', 'no plugin/theme slug in CVE record', klass, in_use, fixed
    if klass not in WAF_CLASSES:
        return 'not-waf', f'class {klass or "unknown"} (CWE {p["cwe"] or "-"})', klass, in_use, fixed
    if p['pr'] in ('L', 'H') and klass in ('xss', 'authz'):
        return 'not-waf', f'{klass} needs privileges (PR:{p["pr"]})', klass, in_use, fixed
    if p['pr'] == 'H':
        return 'not-waf', 'needs high privileges (PR:H)', klass, in_use, fixed
    if not in_use and p['type'] != 'core':
        return 'not-in-use', 'no OpenPanel site looked it up in 30 days', klass, in_use, fixed
    if p['type'] == 'core':
        return 'ready', 'core', klass, in_use, fixed
    w = wporg(c, p['type'], p['slug'])
    if not w['found']:
        return 'premium', 'not on wordpress.org', klass, in_use, fixed
    if not p['affected_max']:
        return 'unpatched', 'no affected version range in CVE', klass, in_use, fixed
    if p['affected_max'] == '*':
        return 'unpatched', 'every version is affected', klass, in_use, fixed
    versions = [v for v in json.loads(w['versions'] or '[]') if v != 'trunk']   # trunk is not a release
    if p['affected_op'] == 'lt':
        cand = [v for v in versions if vkey(v) >= vkey(p['affected_max'])]
    else:
        cand = [v for v in versions if vkey(v) > vkey(p['affected_max'])]
    if not cand and w['latest'] and vkey(w['latest']) > vkey(p['affected_max']):
        cand = [w['latest']]
    if not cand:
        return 'unpatched', f'latest {w["latest"]} still affected (<= {p["affected_max"]})', klass, in_use, fixed
    fixed = cand[0]
    return 'ready', f'fixed in {fixed}', klass, in_use, fixed


def store(c, p, status, reason, klass, in_use, fixed, source):
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    old = c.execute('SELECT status FROM cves WHERE cve=?', (p['cve'],)).fetchone()
    if old and old['status'] not in ('ready', 'unpatched', 'premium', 'not-waf', 'not-in-use', 'no-slug'):
        return  # already past collection (generated/verified/...), later stages own it
    c.execute('''INSERT INTO cves(cve,type,slug,cna,title,description,cwe,class,cvss,score,pr,ui,affected_max,affected_op,
                 fixed_version,changesets,refs,in_use,status,reason,source,published,updated,first_seen,checked)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                 ON CONFLICT(cve) DO UPDATE SET type=excluded.type, slug=excluded.slug, cvss=excluded.cvss,
                 score=excluded.score, pr=excluded.pr, ui=excluded.ui, cwe=excluded.cwe, class=excluded.class,
                 affected_max=excluded.affected_max, affected_op=excluded.affected_op, fixed_version=excluded.fixed_version,
                 changesets=excluded.changesets, refs=excluded.refs, in_use=excluded.in_use, status=excluded.status,
                 reason=excluded.reason, updated=excluded.updated, checked=excluded.checked''',
              (p['cve'], p['type'], p['slug'], p['cna'], p['title'], p['description'], p['cwe'], klass, p['cvss'],
               p['score'], p['pr'], p['ui'], p['affected_max'], p['affected_op'], fixed, json.dumps(p['changesets']),
               json.dumps(p['refs']), in_use, status, reason, source, p['published'], p['updated'], now, now))


def fetch_many(ids):
    with ThreadPoolExecutor(max_workers=8) as ex:
        yield from ex.map(fetch_cve, ids)


def process(c, ids, in_use_set, source):
    n = 0
    for p in fetch_many(ids):
        if not p or p['state'] != 'PUBLISHED' or not p['wp']:
            continue
        status, reason, klass, in_use, fixed = classify(c, p, in_use_set)
        store(c, p, status, reason, klass, in_use, fixed, source)
        n += 1
        if n % 50 == 0:
            c.commit()
            log(f'  {source}: {n} WordPress CVEs processed')
    c.commit()
    return n


def main():
    c = db()
    in_use = sync_slugs(c)

    ids, newest = delta_ids(c)
    log(f'delta: {len(ids)} new/updated CVEs since {meta_get(c, "delta_since", "start")}')
    n = process(c, ids, in_use, 'delta')
    meta_set(c, 'delta_since', newest)
    c.commit()
    log(f'delta: {n} WordPress CVEs')

    # backlog: CVEs the feed already knows for slugs in use, a slice per run
    todo = c.execute('SELECT type, slug, feed_vulns FROM slugs WHERE backlog_done=0 ORDER BY last_seen DESC LIMIT ?',
                     (BACKLOG_PER_RUN,)).fetchall()
    ids = set()
    for r in todo:
        for v in json.loads(r['feed_vulns'] or '[]'):
            ids.update(v.get('ids') or [])
    known = {r['cve'] for r in c.execute('SELECT cve FROM cves')}
    ids = sorted(ids - known)
    log(f'backlog: {len(todo)} slugs, {len(ids)} CVEs to fetch')
    n = process(c, ids, in_use, 'backlog')
    c.executemany('UPDATE slugs SET backlog_done=1 WHERE type=? AND slug=?', [(r['type'], r['slug']) for r in todo])
    c.commit()
    log(f'backlog: {n} WordPress CVEs')

    # unpatched ones get re-checked once a week
    due = time.time() - float(meta_get(c, 'unpatched_checked', 0)) > 7 * 86400
    re_ = c.execute("SELECT cve FROM cves WHERE status='unpatched'").fetchall() if due else []
    for p in fetch_many([r['cve'] for r in re_]):
        if p:
            store(c, p, *classify(c, p, in_use), 'recheck')
    if due:
        meta_set(c, 'unpatched_checked', str(int(time.time())))
    c.commit()

    summary = {r['status']: r['n'] for r in c.execute('SELECT status, COUNT(*) n FROM cves GROUP BY status')}
    left = c.execute('SELECT COUNT(*) n FROM slugs WHERE backlog_done=0').fetchone()['n']
    log('status:', json.dumps(summary), f'| backlog slugs left: {left}')


if __name__ == '__main__':
    main()
