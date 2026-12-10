#!/usr/bin/env python3
"""Produce data/status.json for the public site from the pipeline state + engine verdicts.

Lists:
  rules        - verdict rule-verified (a dedicated rule shipped)
  crs_covered  - verdict crs-covered  (OWASP CRS already blocks it)
  awaiting_fix - db status 'unpatched' (no released fix to verify against yet)
  testing      - db status 'ready', not yet run through the engine (the backlog queue)

Internal-only states (not published): not-in-use, not-waf, premium, no-slug, cannot-reproduce.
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
cols = 'cve,type,slug,class,score,cvss,pr,ui,affected_max,affected_op,fixed_version,first_seen,published,title,description,status'
rows = {r['cve']: r for r in db.execute('select ' + cols + ' from cves')}

rules, crs_covered, awaiting, testing = [], [], [], []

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

sev = lambda x: (x['score'] or 0)
for lst in (rules, crs_covered, awaiting, testing):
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
          'rules': rules, 'crs_covered': crs_covered, 'awaiting_fix': awaiting, 'testing': testing}
json.dump(status, open(OUT, 'w'), indent=2)
print({k: len(status[k]) for k in ('rules', 'crs_covered', 'awaiting_fix', 'testing')})
