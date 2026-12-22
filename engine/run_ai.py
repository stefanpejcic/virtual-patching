#!/usr/bin/env python3
"""Run `claude -p` for one work dir with a step/token budget.

usage: run_ai.py <work dir> <usage log> <label> <max steps> <max million tokens> <max seconds> -- <claude args...>
The prompt is <work dir>/prompt.txt. Writes claude.log (final message + stderr; queue.py looks for usage-limit
messages there), appends one line to the usage log. The label is the run's CVEs joined with "+": when claude ends before
every extra CVE has a CONCLUSION.txt, the same session is continued for the missing one, within the same budget. A run
that a safety stop interrupted is not continued. Exit code: claude's, 124 on timeout, 125 when over budget.
"""
import json, os, signal, subprocess, sys, threading, time

work, usage_log, label = sys.argv[1:4]
max_steps, max_tokens, max_secs = int(sys.argv[4]), float(sys.argv[5]) * 1e6, int(sys.argv[6])
cmd = sys.argv[8:] + ['--output-format', 'stream-json', '--verbose']
KEYS = ('input_tokens', 'cache_creation_input_tokens', 'cache_read_input_tokens', 'output_tokens')
start, steps, finals, stopped, other, texts = time.time(), {}, [], [], [], []
extra = label.split('+')[1:]


def total(k):
    return sum(u.get(k) or 0 for u in steps.values())


def run(args, prompt, err):
    """One claude process; returns its exit code and its result event (None when it was stopped)."""
    p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, text=True, errors='replace',
                         cwd=work, start_new_session=True)

    def stop(why):
        if not stopped:
            stopped.append(why)
            os.killpg(p.pid, signal.SIGTERM)
            threading.Timer(10, lambda: p.poll() is None and os.killpg(p.pid, signal.SIGKILL)).start()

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
        if e.get('type') == 'assistant':
            m = e.get('message') or {}
            steps[m.get('id')] = m.get('usage') or {}
            if len(steps) > max_steps or sum(total(k) for k in KEYS[:3]) > max_tokens:
                stop('budget')
        elif e.get('type') == 'result':
            final = e
    rc = p.wait()
    timer.cancel()
    return rc, final


with open(work + '/claude.err', 'w') as err:
    rc, final = run(cmd, open(work + '/prompt.txt').read(), err)
    while True:
        finals.append(final)
        texts.append(str((final or {}).get('result') or ''))
        missing = [c for c in extra if not os.path.exists(f'{work}/../{c}/CONCLUSION.txt')]
        if rc or stopped or not missing or not final or final.get('is_error') or final.get('safety_stops') \
                or not final.get('session_id'):
            break
        c = missing[0]
        extra = extra[extra.index(c) + 1:]   # asked once per CVE
        rc, final = run(cmd + ['--resume', final['session_id']],
                        f'Now do {c}, the same way: its own verdict in ~/vp/ai/{c}/CONCLUSION.txt, with case and rule '
                        'files if it needs them. Judge it on its own record and class, not on the previous verdict.', err)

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
        + (f" rounds={len(finals)}" if len(finals) > 1 else ''))
open(usage_log, 'a').write(line + '\n')
text += '\n' + open(work + '/claude.err', errors='replace').read()
open(work + '/claude.log', 'w').write(text)
print(line)
print(text)
sys.exit(rc if rc >= 0 else 1)
