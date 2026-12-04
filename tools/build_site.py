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
    return ', '.join('<a href="https://www.cve.org/CVERecord?id=%s">%s</a>' % (c, c) for c in cves) or '-'


rows = '\n'.join('<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (r['id'], cve_links(r['cves']), html.escape(r['msg']), r['mode'])
                 for r in rules)
page = f'''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Virtual Patching for WordPress</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:980px;margin:2rem auto;padding:0 1rem;color:#111;line-height:1.5}}
table{{border-collapse:collapse;width:100%;font-size:14px}}th,td{{border-bottom:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}}
code{{background:#f4f4f4;padding:1px 4px;border-radius:3px}}input{{width:100%;padding:8px;margin:8px 0 12px;box-sizing:border-box}}
</style></head><body>
<h1>AI Virtual Patching for WordPress</h1>
<p>AI-generated WAF rules (Coraza / ModSecurity syntax) that block exploitation of known vulnerabilities in WordPress core, plugins and themes until the site is updated.
For each CVE, AI writes the rule and a separate AI step verifies before and after that it stops the exploit without breaking normal use; rules are only written for attacks the OWASP Core Rule Set does not already block.
Source and docs: <a href="https://github.com/stefanpejcic/virtual-patching">github.com/stefanpejcic/virtual-patching</a>.</p>
<p>Version <code>{version}</code> &middot; {len(rules)} rules &middot; <a href="wordpress.conf">wordpress.conf</a> &middot; <a href="manifest.json">manifest.json</a></p>
<input id="q" placeholder="Filter by CVE, plugin or rule ID" oninput="for(const r of document.querySelectorAll('tbody tr'))r.hidden=!r.textContent.toLowerCase().includes(this.value.toLowerCase())">
<table><thead><tr><th>ID</th><th>CVE</th><th>Rule</th><th>Mode</th></tr></thead><tbody>
{rows or '<tr><td colspan="4">No rules published yet.</td></tr>'}
</tbody></table>
</body></html>
'''
open(os.path.join(OUT, 'index.html'), 'w').write(page)
print(json.dumps({k: manifest[k] for k in ('version', 'sha256', 'size', 'rules')}))
