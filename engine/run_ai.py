#!/usr/bin/env python3
"""Run `claude -p` for one work dir with a step/token budget.

usage: run_ai.py <work dir> <usage log> <label> <max steps> <max million tokens> <max seconds> -- <claude args...>
The prompt is <work dir>/prompt.txt. Writes claude.log (final message + stderr; queue.py looks for usage-limit
messages there), appends one line to the usage log. The label is the run's CVEs joined with "+": when claude ends before
every extra CVE has a CONCLUSION.txt, the same session is continued for the missing one, within the same budget. A run
that a safety stop interrupted is not continued. In the same way it is asked once to test what it concluded from reading
only: cannot-reproduce, or not-waf for an injection class. Exit code: claude's, 124 on timeout, 125 when over budget.
"""
import json, os, re, shlex, signal, subprocess, sys, threading, time

work, usage_log, label = sys.argv[1:4]
max_steps, max_tokens, max_secs = int(sys.argv[4]), float(sys.argv[5]) * 1e6, int(sys.argv[6])
cmd = sys.argv[8:] + ['--output-format', 'stream-json', '--verbose']
KEYS = ('input_tokens', 'cache_creation_input_tokens', 'cache_read_input_tokens', 'output_tokens')
start, steps, finals, stopped, other, texts = time.time(), {}, [], [], [], []
cves = label.split('+')
extra = cves[1:]
SENDS = re.compile(r'bin/probe|runner\.py')       # commands that send requests to the test site
INJECTION = {'sqli', 'xss', 'rce', 'lfi', 'upload', 'deserialization', 'ssrf'}
sent, credited, tested = 0, 0, {}                 # tested: CVE -> such commands before its conclusion


def total(k):
    return sum(u.get(k) or 0 for u in steps.values())


REMOTE = shlex.split(os.environ.get('VP_REMOTE', ''))   # ssh command, when the AI works on another machine (engine/worker)


def conclusion(c):
    if REMOTE:
        r = subprocess.run(REMOTE + [f'cat vp/ai/{c}/CONCLUSION.txt 2>/dev/null'], capture_output=True, text=True,
                           errors='replace', stdin=subprocess.DEVNULL)
        return r.stdout.strip()
    try:
        return open(f'{work}/../{c}/CONCLUSION.txt', errors='replace').read().strip()
    except OSError:
        return ''


def credit():
    """Assign the requests sent since the previous conclusion to the CVEs concluded now."""
    global credited
    done = [c for c in cves if c not in tested and conclusion(c)]
    for c in done:
        tested[c] = sent - credited
    if done:
        credited = sent


def untested(c):
    verdict = conclusion(c).split(':', 1)[0].lower()
    if tested.get(c) or verdict not in ('cannot-reproduce', 'not-waf'):
        return False
    try:
        cls = json.load(open(f'{work}/../{c}/cve.json'))[0].get('class')
    except (OSError, ValueError, LookupError):
        cls = None
    return verdict == 'cannot-reproduce' or cls in INJECTION


def run(args, prompt, err):
    """One claude process; returns its exit code and its result event (None when it was stopped)."""
    p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, text=True, errors='replace',
                         cwd=work, start_new_session=True)

    def stop(why):
        if not stopped:
            stopped.append(why)
            os.killpg(p.pid, signal.SIGTERM)
            threading.Timer(10, lambda: p.poll() is None and os.killpg(p.pid, signal.SIGKILL)).start()

    global sent
    timer = threading.Timer(max(1, max_secs - (time.time() - start)), stop, ['timeout'])
    timer.start()
    final = None
    try:
        p.stdin.write(prompt)
        p.stdin.close()
    except BrokenPipeError:
        pass
    for line in p.stdout:
        try:
            e = json.loads(line)
        except ValueError:
            other.append(line)
            continue
        credit()
        if e.get('type') == 'assistant':
            m = e.get('message') or {}
            for b in m.get('content') or []:
                if b.get('type') == 'tool_use' and SENDS.search(str((b.get('input') or {}).get('command') or '')):
                    sent += 1
            steps[m.get('id')] = m.get('usage') or {}
            if len(steps) > max_steps or sum(total(k) for k in KEYS[:3]) > max_tokens:
                stop('budget')
        elif e.get('type') == 'result':
            final = e
    rc = p.wait()
    timer.cancel()
    credit()
    return rc, final


with open(work + '/claude.err', 'w') as err:
    asked = False
    rc, final = run(cmd, open(work + '/prompt.txt').read(), err)
    while True:
        finals.append(final)
        texts.append(str((final or {}).get('result') or ''))
        if rc or stopped or not final or final.get('is_error') or final.get('safety_stops') or not final.get('session_id'):
            break
        missing = [c for c in extra if not conclusion(c)]
        if missing:
            c = missing[0]
            extra = extra[extra.index(c) + 1:]   # asked once per CVE
            ask = (f'Now do {c}, the same way: its own verdict in ~/vp/ai/{c}/CONCLUSION.txt, with case and rule '
                   'files if it needs them. Judge it on its own record and class, not on the previous verdict.')
        else:
            weak = [] if asked else [c for c in cves if untested(c)]
            if not weak:
                break
            asked = True
            ask = (f'You concluded {", ".join(weak)} from reading the code, without sending a request. For each: build the '
                   'configuration the flaw needs (test content, forms, settings, a companion plugin), send the request that '
                   'reaches the changed code, and follow the procedure from step 2. Then rewrite its CONCLUSION.txt with '
                   'what the test showed. Keep the old verdict only if the tests support it, and say what you tried.')
        rc, final = run(cmd + ['--resume', final['session_id']], ask, err)

# the stream's per-step output counts are partial, so prefer the totals of the result events
if all(finals):
    u = {k: sum((f.get('usage') or {}).get(k) or 0 for f in finals) for k in KEYS}
else:
    u = {k: total(k) for k in KEYS}
text = '\n'.join(t for t in texts if t) or ''.join(other)
if stopped and final is None:
    rc = 124 if stopped[0] == 'timeout' else 125
    text += f'\n[stopped: {stopped[0]}]'
line = (f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {label} steps={len(steps)} secs={int(time.time() - start)} "
        f"out={u.get('output_tokens')} cache_write={u.get('cache_creation_input_tokens')} "
        f"cache_read={u.get('cache_read_input_tokens')} rc={rc}"
        + f" sent={sent}" + (' safety_stop' if any((f or {}).get('safety_stops') for f in finals) else '') + (f" rounds={len(finals)}" if len(finals) > 1 else ''))
open(usage_log, 'a').write(line + '\n')
text += '\n' + open(work + '/claude.err', errors='replace').read()
open(work + '/claude.log', 'w').write(text)
print(line)
print(text)
sys.exit(rc if rc >= 0 else 1)
