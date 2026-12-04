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
rules = []
for line in text.splitlines():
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
    return ', '.join('<a href="https://www.cve.org/CVERecord?id=%s" target="_blank" rel="noopener">%s</a>' % (c, c) for c in cves) or '-'


rows = '\n'.join('<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (r['id'], cve_links(r['cves']), html.escape(r['msg']), r['mode'])
                 for r in rules)

# extra, pipeline-produced lists: CVEs OWASP CRS already blocks, and CVEs waiting for a fix
status_path = os.path.join(ROOT, 'data', 'status.json')
status = json.load(open(status_path)) if os.path.exists(status_path) else {}
crs_covered = status.get('crs_covered', [])
awaiting = status.get('awaiting_fix', [])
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


def crs_rule_links(ids):
    base = 'https://github.com/coreruleset/coreruleset/search?q='
    return ', '.join('<a href="%s%s" target="_blank" rel="noopener">%s</a>' % (base, i, i) for i in ids) or '-'


crs_rows = '\n'.join(
    '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'
    % (cve_links(c.get('cve')), esc(c.get('slug')), esc(c.get('type')), severity(c.get('score')),
       esc(c.get('class')), crs_rule_links(c.get('crs_rules', [])), esc(c.get('tested')))
    for c in crs_covered)

awaiting_rows = '\n'.join(
    '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'
    % (cve_links(a.get('cve')), esc(a.get('slug')), esc(a.get('type')), severity(a.get('score')),
       esc(a.get('class')), esc(a.get('affected_max')), esc(a.get('first_seen')))
    for a in awaiting)

# score lookup for the published-rules table, keyed by CVE
score_by_cve = {}
for e in crs_covered + awaiting + status.get('rules', []):
    for c in ([e['cve']] if isinstance(e.get('cve'), str) else e.get('cve', [])):
        score_by_cve[c] = e.get('score')


def rule_score(cves):
    vals = [score_by_cve.get(c) for c in cves if score_by_cve.get(c) is not None]
    return max(vals) if vals else None


rows = '\n'.join('<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'
                 % (r['id'], cve_links(r['cves']), severity(rule_score(r['cves'])), html.escape(r['msg']), r['mode'])
                 for r in rules)
page = f'''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Virtual Patching for WordPress</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:980px;margin:0 auto;padding:2rem 1rem;color:#111;line-height:1.5;min-height:100vh;box-sizing:border-box;display:flex;flex-direction:column}}
table{{border-collapse:collapse;width:100%;font-size:14px}}th,td{{border-bottom:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}}
code{{background:#f4f4f4;padding:1px 4px;border-radius:3px}}input{{width:100%;padding:8px;margin:8px 0 12px;box-sizing:border-box}}
.tabs{{display:flex;gap:4px;border-bottom:2px solid #ddd;margin:16px 0 4px}}
.tabs button{{flex:1;font:inherit;background:none;border:none;padding:10px 14px;cursor:pointer;color:#555;border-bottom:2px solid transparent;margin-bottom:-2px;text-align:center;white-space:nowrap}}
.tabs button.active{{color:#111;font-weight:600;border-bottom-color:#111}}
.badge{{display:inline-block;min-width:18px;padding:0 6px;margin-left:6px;border-radius:10px;background:#e0a800;color:#fff;font-size:12px;font-weight:600;text-align:center}}
.panel{{display:none}}.panel.active{{display:block}}
footer{{margin-top:auto;padding-top:12px;border-top:1px solid #eee;color:#888;font-size:13px}}
.sev{{display:inline-block;padding:2px 8px;border-radius:4px;color:#fff;font-size:12px;font-weight:700;white-space:nowrap;letter-spacing:.3px}}
</style></head><body>
<h1>AI Virtual Patching for WordPress</h1>
<p>AI-generated WAF rules (Coraza / ModSecurity syntax) that block exploitation of known WordPress vulnerabilities until the site is updated, only for attacks the OWASP Core Rule Set does not already block.
Source and docs: <a href="https://github.com/stefanpejcic/virtual-patching">github.com/stefanpejcic/virtual-patching</a>.</p>
<p>Version <code>{version}</code> &middot; {len(rules)} rules &middot; <a href="wordpress.conf">wordpress.conf</a> &middot; <a href="manifest.json">manifest.json</a></p>

<div class="tabs">
  <button class="active" data-tab="published">Published rules</button>
  <button data-tab="awaiting">Awaiting a fix{('<span class="badge">%d</span>' % len(awaiting)) if awaiting else ''}</button>
  <button data-tab="crs">Already blocked by OWASP CRS</button>
</div>

<div id="published" class="panel active">
<p>Specific rules for attacks the OWASP Core Rule Set does not already block. {len(rules)} published.</p>
<input class="q" placeholder="Filter by CVE, plugin or rule ID">
<table><thead><tr><th>ID</th><th>CVE</th><th>Severity</th><th>Rule</th><th>Mode</th></tr></thead><tbody>
{rows or '<tr><td colspan="5">No rules published yet.</td></tr>'}
</tbody></table>
</div>

<div id="awaiting" class="panel">
<p>Vulnerabilities with no released fix yet. A rule can only be verified against a fixed version, so these are rechecked hourly and move to one of the other lists once a fix is published.</p>
<input class="q" placeholder="Filter by CVE or plugin">
<table><thead><tr><th>CVE</th><th>Plugin / theme</th><th>Type</th><th>Severity</th><th>Class</th><th>Affected up to</th><th>First seen</th></tr></thead><tbody>
{awaiting_rows or '<tr><td colspan="7">Nothing waiting.</td></tr>'}
</tbody></table>
</div>

<div id="crs" class="panel">
<p>These CVEs were reproduced in a test install and the generic OWASP Core Rule Set blocked the attack on its own, so no dedicated rule is shipped. The CRS rule that blocked it and the test date are shown.</p>
<input class="q" placeholder="Filter by CVE or plugin">
<table><thead><tr><th>CVE</th><th>Plugin / theme</th><th>Type</th><th>Severity</th><th>Class</th><th>CRS rule</th><th>Tested</th></tr></thead><tbody>
{crs_rows or '<tr><td colspan="7">Nothing recorded yet.</td></tr>'}
</tbody></table>
</div>

<script>
for (const b of document.querySelectorAll('.tabs button')) b.onclick = () => {{
  for (const x of document.querySelectorAll('.tabs button')) x.classList.toggle('active', x === b);
  for (const p of document.querySelectorAll('.panel')) p.classList.toggle('active', p.id === b.dataset.tab);
}};
for (const q of document.querySelectorAll('input.q')) q.oninput = () => {{
  for (const r of q.closest('.panel').querySelectorAll('tbody tr'))
    r.hidden = !r.textContent.toLowerCase().includes(q.value.toLowerCase());
}};
</script>
<footer>Updated hourly &middot; CVE lists last checked {last_checked}</footer>
</body></html>
'''
open(os.path.join(OUT, 'index.html'), 'w').write(page)
print(json.dumps({k: manifest[k] for k in ('version', 'sha256', 'size', 'rules')}))
