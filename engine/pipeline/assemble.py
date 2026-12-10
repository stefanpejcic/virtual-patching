#!/usr/bin/env python3
"""Copy verified rules and evidence from the pipeline into the repo checkout; print the commit message."""
import glob, json, os, re, shutil, sys

HOME = os.path.expanduser('~')
REPO = sys.argv[1]
OUT = os.path.join(HOME, 'vp', 'out')
verdicts = {v['cve']: v for v in json.load(open(os.path.join(OUT, 'verdicts.json')))}

# rules: one block per CVE, starting with the '# CVE-... - slug (class) - verified date' header line and
# running to the next such header. New verified rules are appended; a block whose rule was re-verified with
# different content (a fixed bypass) is replaced in place, keeping its position and rule ids.
rf = os.path.join(REPO, 'rules', 'wordpress.conf')
text = open(rf).read()
HEADER = re.compile(r'^# (CVE-\d{4}-\d+) - [^\n]* - verified [^\n]*$', re.M)
added, updated = [], []
for f in sorted(glob.glob(os.path.join(OUT, 'rules', '*.conf'))):
    cve = os.path.basename(f)[:-5]
    v = verdicts.get(cve, {})
    if v.get('verdict') != 'rule-verified':
        continue
    block = f"# {cve} - {v.get('slug', '')} ({v.get('class', '')}) - verified {v.get('tested', '')}\n" + open(f).read().strip() + '\n'
    heads = list(HEADER.finditer(text))
    mine = [i for i, m in enumerate(heads) if m.group(1) == cve]
    if mine:
        start = heads[mine[0]].start()
        end = heads[mine[0] + 1].start() if mine[0] + 1 < len(heads) else len(text)
        old = text[start:end].rstrip('\n') + '\n'
        if old.split('\n', 1)[1] != block.split('\n', 1)[1]:   # rule body changed (ignore the date line)
            text = text[:start] + block + ('\n' if end < len(text) else '') + text[end:]
            updated.append(cve)
    elif ("'" + cve + "'") not in text and ('tag:' + cve) not in text:
        text = text.rstrip('\n') + '\n\n' + block
        added.append(cve)
open(rf, 'w').write(text)

# evidence for everything that is published (rules + crs-covered)
os.makedirs(os.path.join(REPO, 'evidence'), exist_ok=True)
for f in glob.glob(os.path.join(OUT, 'evidence', '*.json')):
    cve = os.path.basename(f)[:-5]
    if verdicts.get(cve, {}).get('verdict') in ('rule-verified', 'crs-covered'):
        shutil.copy(f, os.path.join(REPO, 'evidence', cve + '.json'))

st = json.load(open(os.path.join(REPO, 'data', 'status.json')))
counts = {k: len(st[k]) for k in ('rules', 'crs_covered', 'awaiting_fix', 'testing')}
lines = [f"pipeline: {counts['rules']} rules, {counts['crs_covered']} crs-covered, "
         f"{counts['awaiting_fix']} awaiting fix, {counts['testing']} in testing", '']
for cve in added:
    lines.append(f'- {cve}: new rule ({verdicts[cve].get("slug")}, ids {verdicts[cve].get("rule_id")})')
for cve in updated:
    lines.append(f'- {cve}: rule updated and re-verified ({verdicts[cve].get("slug")})')
recent = sorted((v for v in verdicts.values() if v.get('tested')), key=lambda v: v['tested'], reverse=True)[:20]
for v in recent:
    if v['cve'] not in added and v['cve'] not in updated:
        lines.append(f"- {v['cve']}: {v['verdict']} ({v.get('tested')})" + (f" crs {','.join(v['crs_rules'])}" if v.get('crs_rules') else ''))
print('\n'.join(lines))
