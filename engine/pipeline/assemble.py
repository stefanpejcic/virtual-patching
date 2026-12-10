#!/usr/bin/env python3
"""Copy verified rules and evidence from the pipeline into the repo checkout; print the commit message."""
import glob, json, os, re, shutil, sys

HOME = os.path.expanduser('~')
REPO = sys.argv[1]
OUT = os.path.join(HOME, 'vp', 'out')
verdicts = {v['cve']: v for v in json.load(open(os.path.join(OUT, 'verdicts.json')))}

# rules: append any verified rule group whose CVE tag is not in the file yet
rf = os.path.join(REPO, 'rules', 'wordpress.conf')
text = open(rf).read()
added = []
for f in sorted(glob.glob(os.path.join(OUT, 'rules', '*.conf'))):
    cve = os.path.basename(f)[:-5]
    if verdicts.get(cve, {}).get('verdict') != 'rule-verified' or ("'" + cve + "'") in text or ('tag:' + cve) in text:
        continue
    v = verdicts[cve]
    text = text.rstrip('\n') + f"\n\n# {cve} - {v.get('slug', '')} ({v.get('class', '')}) - verified {v.get('tested', '')}\n" + open(f).read().strip() + '\n'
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
recent = sorted((v for v in verdicts.values() if v.get('tested')), key=lambda v: v['tested'], reverse=True)[:20]
for v in recent:
    if v['cve'] not in added:
        lines.append(f"- {v['cve']}: {v['verdict']} ({v.get('tested')})" + (f" crs {','.join(v['crs_rules'])}" if v.get('crs_rules') else ''))
print('\n'.join(lines))
