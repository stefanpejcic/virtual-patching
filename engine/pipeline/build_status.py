#!/usr/bin/env python3
"""Produce data/status.json for the public site from the pipeline state + engine verdicts.

Lists:
  rules        - verdict rule-verified (a dedicated rule shipped)
  crs_covered  - verdict crs-covered  (OWASP CRS already blocks it)
  awaiting_fix - db status 'unpatched' (no released fix to verify against yet)
  testing      - db status 'ready', not yet run through the engine (the backlog queue)
  reviewed     - taken from the queue and tested, but no rule and not CRS: not fixable by a WAF,
                 could not reproduce, vulnerable version no longer downloadable, or inconclusive;
                 with the reason, so nothing silently disappears from the site

Internal-only states (not published, never queued): not-in-use, not-waf (CWE class a WAF cannot help),
premium, no-slug.
No per-site data is read or emitted.
"""
import json, os, sqlite3, sys, time

HOME = os.path.expanduser('~')
DB = os.path.join(HOME, 'pipeline', 'state.db')
VERDICTS = os.path.join(HOME, 'vp', 'out', 'verdicts.json')
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HOME, 'virtual-patching', 'data', 'status.json')

verdicts = {}
if os.path.exists(VERDICTS):
    for v in json.load(open(VERDICTS)):
        verdicts[v['cve']] = v

db = sqlite3.connect(DB)
db.row_factory = sqlite3.Row
cols = 'cve,type,slug,class,score,cvss,pr,ui,affected_max,affected_op,fixed_version,first_seen,published,title,description,status,reason,checked'
rows = {r['cve']: r for r in db.execute('select ' + cols + ' from cves')}

rules, crs_covered, awaiting, testing, reviewed = [], [], [], [], []

# db/verdict status -> public result label of the 'reviewed' list
REVIEWED = {
    'not-applicable': 'Not fixable by a WAF',
    'cannot-reproduce': 'Could not reproduce',
    'no-version': 'Vulnerable version unavailable',
    'ai-error': 'Inconclusive', 'timeout': 'Inconclusive', 'over-budget': 'Inconclusive', 'rule-failed': 'Inconclusive',
    'needs-rule': 'Inconclusive', 'fix-mismatch': 'Inconclusive', 'runner-error': 'Inconclusive',
}
DEFAULT_REASON = {
    'no-version': 'The vulnerable version is no longer available on wordpress.org, so it cannot be installed and tested.',
    'Inconclusive': 'The automated test did not reach a verified result.',
}


def public_reason(text):
    """First paragraph of the AI conclusion, without the verdict prefix, for the site."""
    t = (text or '').strip()
    for p in ('not-waf:', 'cannot-reproduce:', 'runner:', 'engine verdict'):
        if t.lower().startswith(p):
            t = t[len(p):].strip()
    return t[:600]

for cve, r in rows.items():
    v = verdicts.get(cve, {})
    # shared metadata so every CVE can render a full detail page
    base = {'cve': cve, 'type': r['type'], 'slug': r['slug'], 'class': r['class'], 'score': r['score'],
            'cvss': r['cvss'], 'pr': r['pr'], 'ui': r['ui'],
            'affected_max': r['affected_max'], 'affected_op': r['affected_op'],
            'fixed_version': r['fixed_version'], 'first_seen': (r['first_seen'] or '')[:10],
            'published': (r['published'] or '')[:10], 'title': r['title'], 'description': r['description']}
    if v.get('verdict') == 'rule-verified':
        rules.append({**base, 'state': 'published', 'id': v.get('rule_id'), 'mode': v.get('mode', 'deny'),
                      'tested': v.get('tested')})
    elif v.get('verdict') == 'crs-covered':
        crs_covered.append({**base, 'state': 'crs-covered', 'crs_rules': v.get('crs_rules', []),
                            'tested': v.get('tested')})
    elif r['status'] == 'unpatched':
        awaiting.append({**base, 'state': 'awaiting'})
    elif r['status'] in ('ready', 'running'):
        testing.append({**base, 'state': 'testing'})
    else:
        st = v.get('verdict') if v.get('verdict') in REVIEWED else r['status']
        if st in REVIEWED:
            result = REVIEWED[st]
            reason = public_reason(v.get('reason')) if v.get('verdict') == st else ''
            if not reason or reason.startswith(('engine verdict', 'runner:')):
                reason = DEFAULT_REASON.get(st) or DEFAULT_REASON.get(result) or public_reason(r['reason'])
            reviewed.append({**base, 'state': 'reviewed', 'result': result, 'reason': reason,
                             'tested': v.get('tested') or (r['checked'] or '')[:10]})

sev = lambda x: (x['score'] or 0)
for lst in (rules, crs_covered, awaiting, testing, reviewed):
    lst.sort(key=sev, reverse=True)

def openpanel_version():
    try:
        import urllib.request
        d = json.load(urllib.request.urlopen('https://api.openpanel.com/v2/statistics/', timeout=10))
        return d.get('latest_version')
    except Exception:
        return None


now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
status = {'generated': now, 'last_checked': now, 'openpanel_version': openpanel_version(),
          'rules': rules, 'crs_covered': crs_covered, 'awaiting_fix': awaiting, 'testing': testing,
          'reviewed': reviewed}
json.dump(status, open(OUT, 'w'), indent=2)
print({k: len(status[k]) for k in ('rules', 'crs_covered', 'awaiting_fix', 'testing', 'reviewed')})
