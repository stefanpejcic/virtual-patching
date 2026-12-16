#!/usr/bin/env python3
"""Build the GitHub Pages site: ruleset, manifest.json and an index page listing the rules."""
import hashlib, html, json, os, re, shutil, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, '_site')
DOMAIN = 'virtual-patching.openpanel.com'
RULES = os.path.join(ROOT, 'rules', 'wordpress.conf')

os.makedirs(OUT, exist_ok=True)
data = open(RULES, 'rb').read()
text = data.decode('utf-8')

# one entry per rule group: first line of a chain carries id, msg, tags
# (join backslash-continued lines first, the id is often not on the SecRule line itself)
rules = []
for line in re.sub(r'\\\r?\n[ \t]*', '', text).splitlines():
    if not line.startswith('SecRule') and not line.startswith('SecAction'):
        continue
    m = re.search(r'\bid:(\d+)', line)
    if not m:
        continue
    cves = re.findall(r"tag:'(CVE-\d{4}-\d+)'", line)
    msg = (re.search(r"msg:'([^']*)'", line) or [None, ''])[1]
    mode = 'deny' if re.search(r'[",]deny[,"]', line) else 'detect'
    rules.append({'id': int(m.group(1)), 'cves': cves, 'msg': msg, 'mode': mode})

version = os.environ.get('VP_VERSION') or time.strftime('%Y.%m.%d-', time.gmtime()) + os.environ.get('GITHUB_RUN_NUMBER', '0')
sig_file = RULES + '.sig'
manifest = {
    'version': version,
    'released': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
    'file': 'wordpress.conf',
    'url': f'https://{DOMAIN}/wordpress.conf',
    'sha256': hashlib.sha256(data).hexdigest(),
    'size': len(data),
    'sig': open(sig_file).read().strip() if os.path.exists(sig_file) else None,
    'rules': len(rules),
    'changes': json.load(open(os.path.join(ROOT, 'rules', 'changes.json'))) if os.path.exists(os.path.join(ROOT, 'rules', 'changes.json')) else [],
    'revoked': json.load(open(os.path.join(ROOT, 'rules', 'revoked.json'))) if os.path.exists(os.path.join(ROOT, 'rules', 'revoked.json')) else [],
}

shutil.copy(RULES, os.path.join(OUT, 'wordpress.conf'))
if manifest['sig']:
    shutil.copy(sig_file, os.path.join(OUT, 'wordpress.conf.sig'))
json.dump(manifest, open(os.path.join(OUT, 'manifest.json'), 'w'), indent=2)
open(os.path.join(OUT, 'CNAME'), 'w').write(DOMAIN + '\n')

def cve_links(cves):
    if isinstance(cves, str):
        cves = [cves]
    # link to our own CVE detail page (internal linking for SEO); the page links out to cve.org/NVD
    return ', '.join('<a href="cve/%s.html">%s</a>' % (c, c) for c in cves) or '-'


# pipeline-produced lists
status_path = os.path.join(ROOT, 'data', 'status.json')
status = json.load(open(status_path)) if os.path.exists(status_path) else {}
crs_covered = status.get('crs_covered', [])
awaiting = status.get('awaiting_fix', [])
testing = status.get('testing', [])
reviewed = status.get('reviewed', [])
openpanel_version = status.get('openpanel_version')
last_checked = status.get('last_checked') or status.get('generated') or manifest['released']


def esc(v):
    return html.escape(str(v)) if v not in (None, '') else '-'


def severity(score):
    try:
        s = float(score)
    except (TypeError, ValueError):
        return '-'
    label = 'Critical' if s >= 9 else 'High' if s >= 7 else 'Medium' if s >= 4 else 'Low'
    # NVD/CVSS convention: white text on a solid severity-coloured pill
    color = {'Critical': '#c0202a', 'High': '#df3d03', 'Medium': '#f9a009', 'Low': '#6c757d'}[label]
    return '<span class="sev" style="background:%s">%s %s</span>' % (color, label.upper(), ('%.1f' % s))


def sev_td(score):
    """Severity cell with a numeric data-sort so the column sorts by score, not label text."""
    try:
        n = float(score)
    except (TypeError, ValueError):
        n = -1
    return '<td data-sort="%s">%s</td>' % (n, severity(score))


def num_td(v):
    return '<td data-sort="%s">%s</td>' % (v if v not in (None, '') else -1, esc(v))


def crs_rule_links(ids):
    base = 'https://github.com/coreruleset/coreruleset/search?q='
    return ', '.join('<a href="%s%s" target="_blank" rel="noopener">%s</a>' % (base, i, i) for i in ids) or '-'


crs_rows = '\n'.join(
    '<tr><td>%s</td><td>%s</td><td>%s</td>%s<td>%s</td><td>%s</td><td>%s</td></tr>'
    % (cve_links(c.get('cve')), esc(c.get('slug')), esc(c.get('type')), sev_td(c.get('score')),
       esc(c.get('class')), crs_rule_links(c.get('crs_rules', [])), esc(c.get('tested')))
    for c in crs_covered)

awaiting_rows = '\n'.join(
    '<tr><td>%s</td><td>%s</td><td>%s</td>%s<td>%s</td><td>%s</td><td>%s</td></tr>'
    % (cve_links(a.get('cve')), esc(a.get('slug')), esc(a.get('type')), sev_td(a.get('score')),
       esc(a.get('class')), esc(a.get('affected_max')), esc(a.get('first_seen')))
    for a in awaiting)

testing_rows = '\n'.join(
    '<tr><td>%s</td><td>%s</td><td>%s</td>%s<td>%s</td><td>%s</td><td>%s</td></tr>'
    % (cve_links(t.get('cve')), esc(t.get('slug')), esc(t.get('type')), sev_td(t.get('score')),
       esc(t.get('class')), esc(t.get('affected_max')), esc(t.get('fixed_version')))
    for t in testing)

reviewed_rows = '\n'.join(
    '<tr><td>%s</td><td>%s</td>%s<td>%s</td><td><strong>%s</strong><br><span class="why">%s</span></td><td>%s</td></tr>'
    % (cve_links(r.get('cve')), esc(r.get('slug')), sev_td(r.get('score')), esc(r.get('class')),
       esc(r.get('result')), esc(r.get('reason')), esc(r.get('tested')))
    for r in reviewed)

# score lookup for the published-rules table, keyed by CVE
score_by_cve = {}
for e in crs_covered + awaiting + testing + reviewed + status.get('rules', []):
    for c in ([e['cve']] if isinstance(e.get('cve'), str) else e.get('cve', [])):
        score_by_cve[c] = e.get('score')


def rule_score(cves):
    vals = [score_by_cve.get(c) for c in cves if score_by_cve.get(c) is not None]
    return max(vals) if vals else None


rows = '\n'.join('<tr><td data-sort="%d">%d</td><td>%s</td>%s<td>%s</td><td>%s</td></tr>'
                 % (r['id'], r['id'], cve_links(r['cves']), sev_td(rule_score(r['cves'])), html.escape(r['msg']), r['mode'])
                 for r in rules)
page = f'''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Virtual Patching for WordPress</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:980px;margin:0 auto;padding:2rem 1rem;color:#111;line-height:1.5;min-height:100vh;box-sizing:border-box;display:flex;flex-direction:column}}
table{{border-collapse:collapse;width:100%;font-size:14px}}th,td{{border-bottom:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}}
code{{background:#f4f4f4;padding:1px 4px;border-radius:3px}}input{{width:100%;padding:8px;margin:8px 0 12px;box-sizing:border-box}}
.tabs{{display:flex;gap:4px;border-bottom:2px solid #ddd;margin:4px 0}}
.tabs button{{flex:1;font:inherit;background:none;border:none;padding:10px 14px;cursor:pointer;color:#555;border-bottom:2px solid transparent;margin-bottom:-2px;text-align:center;white-space:nowrap}}
.tabs button.active{{color:#111;font-weight:600;border-bottom-color:#111}}
.badge{{display:inline-block;min-width:18px;padding:0 6px;margin-left:6px;border-radius:10px;background:#e0a800;color:#fff;font-size:12px;font-weight:600;text-align:center}}
.panel{{display:none}}.panel.active{{display:block}}
.panel h3{{display:none;margin:12px 0 0}}
body.searching .tabs{{display:none}}
body.searching .panel{{display:none}}
body.searching .panel.match{{display:block}}
body.searching .panel h3{{display:block}}
th{{cursor:pointer;user-select:none;white-space:nowrap}}
th.sorted-asc::after{{content:" \\2191"}}th.sorted-desc::after{{content:" \\2193"}}
footer{{margin-top:auto;padding-top:12px;border-top:1px solid #eee;color:#888;font-size:13px}}
.sev{{display:inline-block;width:92px;text-align:center;padding:2px 0;border-radius:4px;color:#fff;font-size:12px;font-weight:700;white-space:nowrap;letter-spacing:.3px}}
.why{{color:#555;font-size:13px}}
#noresults{{display:none;color:#888;padding:12px 0}}body.searching #noresults.show{{display:block}}
</style></head><body>
<h1>AI Virtual Patching for WordPress</h1>
<p>AI-generated WAF rules (Coraza / ModSecurity syntax) that block exploitation of known WordPress vulnerabilities until the site is updated, only for attacks the OWASP Core Rule Set does not already block.
Source and docs: <a href="https://github.com/stefanpejcic/virtual-patching">github.com/stefanpejcic/virtual-patching</a>.</p>
<p>Version <code>{version}</code> &middot; {len(rules)} rules &middot; <a href="wordpress.conf">wordpress.conf</a> &middot; <a href="manifest.json">manifest.json</a></p>

<input id="q" autofocus placeholder="Search all lists by CVE, plugin, class or rule ID">

<div class="tabs">
  <button class="active" data-tab="published">Published rules ({len(rules)})</button>
  <button data-tab="testing">In testing{('<span class="badge">%d</span>' % len(testing)) if testing else ''}</button>
  <button data-tab="awaiting">Awaiting a fix{('<span class="badge">%d</span>' % len(awaiting)) if awaiting else ''}</button>
  <button data-tab="crs">Blocked by OWASP CRS ({len(crs_covered)})</button>
  <button data-tab="reviewed">Reviewed, no rule ({len(reviewed)})</button>
</div>
<p id="noresults">No matches in any list.</p>

<div id="published" class="panel active">
<h3>Published rules</h3>
<p>Specific rules for attacks the OWASP Core Rule Set does not already block. {len(rules)} published.</p>
<table><thead><tr><th>ID</th><th>CVE</th><th>Severity</th><th>Rule</th><th>Mode</th></tr></thead><tbody>
{rows or '<tr class="empty"><td colspan="5">No rules published yet.</td></tr>'}
</tbody></table>
</div>

<div id="testing" class="panel">
<h3>In testing</h3>
<p>Vulnerabilities collected from the daily CVE feed (priority) and from the plugins in use on OpenPanel servers, queued to run through the test pipeline. Each moves to one of the other lists once verified.</p>
<table><thead><tr><th>CVE</th><th>Plugin / theme</th><th>Type</th><th>Severity</th><th>Class</th><th>Affected up to</th><th>Fix</th></tr></thead><tbody>
{testing_rows or '<tr class="empty"><td colspan="7">Queue is empty.</td></tr>'}
</tbody></table>
</div>

<div id="awaiting" class="panel">
<h3>Awaiting a fix</h3>
<p>Vulnerabilities with no released fix yet. A rule can only be verified against a fixed version, so these are rechecked hourly and move to one of the other lists once a fix is published.</p>
<table><thead><tr><th>CVE</th><th>Plugin / theme</th><th>Type</th><th>Severity</th><th>Class</th><th>Affected up to</th><th>First seen</th></tr></thead><tbody>
{awaiting_rows or '<tr class="empty"><td colspan="7">Nothing waiting.</td></tr>'}
</tbody></table>
</div>

<div id="crs" class="panel">
<h3>Blocked by OWASP CRS</h3>
<p>These CVEs were reproduced in a test install and the generic OWASP Core Rule Set blocked the attack on its own, so no dedicated rule is shipped. The CRS rule that blocked it and the test date are shown.</p>
<table><thead><tr><th>CVE</th><th>Plugin / theme</th><th>Type</th><th>Severity</th><th>Class</th><th>CRS rule</th><th>Tested</th></tr></thead><tbody>
{crs_rows or '<tr class="empty"><td colspan="7">Nothing recorded yet.</td></tr>'}
</tbody></table>
</div>

<div id="reviewed" class="panel">
<h3>Reviewed, no rule</h3>
<p>These CVEs went through the test pipeline but no rule is shipped: the flaw cannot be told apart from normal use at the HTTP level (logic and access-control flaws a WAF cannot see), the exploit could not be reproduced, the vulnerable version is no longer downloadable, or the test was inconclusive. The reason is shown for each. Updating the plugin is the fix.</p>
<table><thead><tr><th>CVE</th><th>Plugin / theme</th><th>Severity</th><th>Class</th><th>Result</th><th>Tested</th></tr></thead><tbody>
{reviewed_rows or '<tr class="empty"><td colspan="6">Nothing reviewed yet.</td></tr>'}
</tbody></table>
</div>

<script>
const tabs = [...document.querySelectorAll('.tabs button')];
const HASH = {{published: 'published', testing: 'testing', awaiting: 'awaiting', crs: 'owasp', reviewed: 'reviewed'}};
const TAB_OF = {{published: 'published', testing: 'testing', awaiting: 'awaiting', owasp: 'crs', reviewed: 'reviewed'}};

function updateUrl() {{
  const p = new URLSearchParams(location.search);
  const t = q.value.trim();
  if (t) p.set('search', t); else p.delete('search');
  const active = (tabs.find(x => x.classList.contains('active')) || {{}}).dataset;
  const hash = active ? '#' + HASH[active.tab] : '';
  history.replaceState(null, '', location.pathname + (p.toString() ? '?' + p.toString() : '') + hash);
}}

function activateTab(id) {{
  tabs.forEach(x => x.classList.toggle('active', x.dataset.tab === id));
  document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.id === id));
}}

tabs.forEach(b => b.onclick = () => {{ activateTab(b.dataset.tab); updateUrl(); }});

const q = document.getElementById('q');
function applySearch() {{
  const t = q.value.trim().toLowerCase();
  document.body.classList.toggle('searching', t !== '');
  let any = false;
  document.querySelectorAll('.panel').forEach(p => {{
    let hits = 0;
    p.querySelectorAll('tbody tr').forEach(r => {{
      if (r.classList.contains('empty')) {{ r.hidden = true; return; }}
      const show = !t || r.textContent.toLowerCase().includes(t);
      r.hidden = !show;
      if (show) hits++;
    }});
    p.classList.toggle('match', hits > 0);
    if (hits > 0) any = true;
  }});
  document.getElementById('noresults').classList.toggle('show', t !== '' && !any);
}}
q.oninput = () => {{ applySearch(); updateUrl(); }};

// restore tab + search from the URL on load
(function initFromUrl() {{
  const hash = (location.hash || '').replace('#', '');
  if (TAB_OF[hash]) activateTab(TAB_OF[hash]);
  const s = new URLSearchParams(location.search).get('search');
  if (s) {{ q.value = s; applySearch(); }}
}})();

// sortable columns
document.querySelectorAll('table').forEach(table => {{
  const tbody = table.querySelector('tbody');
  table.querySelectorAll('th').forEach((th, i) => th.onclick = () => {{
    const asc = !th.classList.contains('sorted-asc');
    table.querySelectorAll('th').forEach(h => h.classList.remove('sorted-asc', 'sorted-desc'));
    th.classList.add(asc ? 'sorted-asc' : 'sorted-desc');
    const rows = [...tbody.querySelectorAll('tr')].filter(r => !r.classList.contains('empty'));
    const key = r => {{
      const c = r.children[i];
      const d = c.getAttribute('data-sort');
      return d !== null ? d : c.textContent.trim();
    }};
    rows.sort((a, b) => {{
      const x = key(a), y = key(b), nx = parseFloat(x), ny = parseFloat(y);
      const cmp = (!isNaN(nx) && !isNaN(ny)) ? nx - ny : String(x).localeCompare(String(y));
      return asc ? cmp : -cmp;
    }});
    rows.forEach(r => tbody.appendChild(r));
  }});
}});
</script>
<footer>Updated hourly &middot; CVE lists last checked {last_checked}</footer>
</body></html>
'''
open(os.path.join(OUT, 'index.html'), 'w').write(page)

# ---- per-CVE detail pages (SEO) ----
DOMAIN_URL = 'https://' + DOMAIN
os.makedirs(os.path.join(OUT, 'cve'), exist_ok=True)
ev_dir = os.path.join(ROOT, 'evidence')
all_entries = {e['cve']: e for e in (status.get('rules', []) + crs_covered + awaiting + testing + reviewed) if isinstance(e.get('cve'), str)}

STATE_LABEL = {
    'published': ('Patched', '#459605', 'A dedicated virtual-patch rule is published and active.'),
    'crs-covered': ('Blocked by OWASP CRS', '#0073aa', 'The generic OWASP Core Rule Set already blocks this attack, so no dedicated rule is needed.'),
    'awaiting': ('Awaiting a fix', '#e0a800', 'No upstream fix has been released yet; a rule can only be verified against a fixed version.'),
    'testing': ('In testing', '#6c757d', 'Collected and queued to run through the automated test pipeline.'),
    'reviewed': ('Reviewed, no rule', '#555', 'Tested, but no rule is shipped; see the reason below.'),
}


def days_between(a, b):
    try:
        from datetime import date
        da = date.fromisoformat(a[:10]); db_ = date.fromisoformat(b[:10])
        return (db_ - da).days
    except Exception:
        return None


def cve_page(e):
    cve = e['cve']
    label, lcolor, ldesc = STATE_LABEL.get(e.get('state'), ('Tracked', '#888', ''))
    ev = {}
    evp = os.path.join(ev_dir, cve + '.json')
    if os.path.exists(evp):
        ev = json.load(open(evp))
    title = '%s in %s (%s) - AI Virtual Patching' % (cve, e.get('slug') or e.get('type'), e.get('class'))
    desc = (e.get('description') or '')[:300]
    aff = esc(e.get('affected_max'))
    affline = ('%s and below' % aff) if aff != '-' else '-'
    fixed = esc(e.get('fixed_version'))
    ttp = None
    if e.get('state') == 'published' and e.get('published') and e.get('tested'):
        ttp = days_between(e['published'], e['tested'])

    what_we_did = []
    if e.get('state') == 'published':
        ids = [str(r['id']) for r in rules if cve in r['cves']] or [esc(e.get('id'))]
        what_we_did.append('We wrote a dedicated WAF rule (id %s, %s mode) and verified it in a disposable WordPress install.' % (', '.join(ids), esc(e.get('mode'))))
    elif e.get('state') == 'crs-covered':
        rids = ', '.join(e.get('crs_rules', [])) or 'the OWASP CRS'
        what_we_did.append('We reproduced the attack in a test install and confirmed the OWASP Core Rule Set already blocks it (rule %s), so no dedicated rule is shipped.' % rids)
    elif e.get('state') == 'reviewed':
        what_we_did.append('Result: <strong>%s</strong>. %s' % (esc(e.get('result')), esc(e.get('reason'))))
        what_we_did.append('No virtual patch is shipped for this CVE: update %s to %s or later.' % (esc(e.get('slug')), esc(e.get('fixed_version'))))
    elif e.get('state') == 'awaiting':
        what_we_did.append('No upstream fix is available yet. We recheck hourly and will verify a rule as soon as a fixed version is released.')
    else:
        what_we_did.append('This CVE is in the test queue. Once processed it will be marked as patched, blocked by OWASP CRS, or awaiting a fix.')
    if ev.get('reproduce'):
        what_we_did.append('Reproduction: ' + esc(ev['reproduce']))
    if ev.get('env'):
        op = ''
        opv = ev['env'].get('openpanel') or openpanel_version
        if opv:
            op = ' and <a href="https://openpanel.com" target="_blank" rel="noopener">OpenPanel</a> %s' % esc(opv)
        what_we_did.append('Tested with OWASP CRS %s on Coraza%s.' % (esc(ev['env'].get('crs')), op))

    jsonld = json.dumps({
        '@context': 'https://schema.org', '@type': 'TechArticle',
        'headline': title, 'about': cve,
        'datePublished': e.get('published') or None, 'dateModified': e.get('tested') or last_checked[:10],
        'description': desc,
        'url': '%s/cve/%s.html' % (DOMAIN_URL, cve),
    })

    rows_meta = [
        ('CVE', '<a href="https://www.cve.org/CVERecord?id=%s" target="_blank" rel="noopener">%s</a> &middot; <a href="https://nvd.nist.gov/vuln/detail/%s" target="_blank" rel="noopener">NVD</a>' % (cve, cve, cve)),
        ('Severity', severity(e.get('score')) + (' <code>%s</code>' % esc(e['cvss']) if e.get('cvss') else '')),
        ('Type', '%s &middot; %s' % (esc(e.get('type')), esc(e.get('slug')))),
        ('Vulnerability class', esc(e.get('class'))),
        ('Affected versions', affline),
        ('Fixed in', fixed),
        ('Disclosed', esc(e.get('published'))),
        ('Our status', '<span class="sev" style="width:auto;padding:2px 10px;background:%s">%s</span>' % (lcolor, label)),
    ]
    if ttp is not None:
        rows_meta.append(('Time to protection', '%d day%s after disclosure' % (ttp, '' if ttp == 1 else 's')))
    meta_rows = '\n'.join('<tr><th>%s</th><td>%s</td></tr>' % (k, v) for k, v in rows_meta)
    did = '\n'.join('<li>%s</li>' % w for w in what_we_did)
    ev_link = ('<p><a href="../evidence/%s.json">Machine-readable verification record (JSON)</a></p>' % cve) if ev else ''

    return '''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s</title>
<meta name="description" content="%s">
<link rel="canonical" href="%s/cve/%s.html">
<script type="application/ld+json">%s</script>
<style>
body{font-family:system-ui,sans-serif;max-width:820px;margin:0 auto;padding:2rem 1rem;color:#111;line-height:1.55}
a{color:#0a58ca}table{border-collapse:collapse;width:100%%;margin:12px 0}th,td{border-bottom:1px solid #eee;padding:8px;text-align:left;vertical-align:top}
th{white-space:nowrap;width:190px;color:#555}code{background:#f4f4f4;padding:1px 4px;border-radius:3px;font-size:13px}
.sev{display:inline-block;color:#fff;border-radius:4px;font-size:12px;font-weight:700;padding:2px 8px}
.desc{background:#f8f8f8;border-left:3px solid #ddd;padding:10px 14px;margin:14px 0}
footer{margin-top:28px;padding-top:12px;border-top:1px solid #eee;color:#888;font-size:13px}
</style></head><body>
<p><a href="../">&larr; AI Virtual Patching for WordPress</a></p>
<h1>%s</h1>
<p>%s</p>
<div class="desc">%s</div>
<h2>Details</h2>
<table>%s</table>
<h2>What we did</h2>
<ul>%s</ul>
%s
<p>Virtual patch rules: <a href="../wordpress.conf">wordpress.conf</a> &middot; project <a href="https://github.com/stefanpejcic/virtual-patching" target="_blank" rel="noopener">source on GitHub</a>.</p>
<footer>Part of the OpenPanel AI Virtual Patching project. Data from public CVE records; verified automatically.</footer>
</body></html>
''' % (esc(title), esc(desc), DOMAIN_URL, cve, jsonld, esc(cve),
       esc(e.get('title') or ('%s vulnerability in %s' % (e.get('class'), e.get('slug')))),
       esc(e.get('description')), meta_rows, did, ev_link)


for e in all_entries.values():
    open(os.path.join(OUT, 'cve', e['cve'] + '.html'), 'w').write(cve_page(e))

# sitemap + robots for SEO
urls = [DOMAIN_URL + '/'] + ['%s/cve/%s.html' % (DOMAIN_URL, c) for c in sorted(all_entries)]
sitemap = '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
sitemap += '\n'.join('<url><loc>%s</loc><lastmod>%s</lastmod></url>' % (u, last_checked[:10]) for u in urls)
sitemap += '\n</urlset>\n'
open(os.path.join(OUT, 'sitemap.xml'), 'w').write(sitemap)
open(os.path.join(OUT, 'robots.txt'), 'w').write('User-agent: *\nAllow: /\nSitemap: %s/sitemap.xml\n' % DOMAIN_URL)

# copy evidence files so pages can link the raw record
if os.path.isdir(ev_dir):
    out_ev = os.path.join(OUT, 'evidence')
    os.makedirs(out_ev, exist_ok=True)
    for f in os.listdir(ev_dir):
        if f.endswith('.json'):
            shutil.copy(os.path.join(ev_dir, f), os.path.join(out_ev, f))

print(json.dumps({**{k: manifest[k] for k in ('version', 'sha256', 'size', 'rules')}, 'cve_pages': len(all_entries)}))
