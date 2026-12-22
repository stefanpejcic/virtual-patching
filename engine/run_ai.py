#!/usr/bin/env python3
"""Run `claude -p` for one work dir with a step/token budget.

usage: run_ai.py <work dir> <usage log> <label> <max steps> <max million tokens> <max seconds> -- <claude args...>
The prompt is <work dir>/prompt.txt. Writes claude.log (final message + stderr; queue.py looks for usage-limit
messages there), appends one line to the usage log. Exit code: claude's, 124 on timeout, 125 when over budget.
"""
import json, os, signal, subprocess, sys, threading, time

work, usage_log, label = sys.argv[1:4]
max_steps, max_tokens, max_secs = int(sys.argv[4]), float(sys.argv[5]) * 1e6, int(sys.argv[6])
cmd = sys.argv[8:] + ['--output-format', 'stream-json', '--verbose']
KEYS = ('input_tokens', 'cache_creation_input_tokens', 'cache_read_input_tokens', 'output_tokens')
start, steps, final, stopped, other = time.time(), {}, None, [], []


def total(k):
    return sum(u.get(k) or 0 for u in steps.values())


with open(work + '/prompt.txt') as stdin, open(work + '/claude.err', 'w') as err:
    p = subprocess.Popen(cmd, stdin=stdin, stdout=subprocess.PIPE, stderr=err, text=True, errors='replace',
                         cwd=work, start_new_session=True)

    def stop(why):
        if not stopped:
            stopped.append(why)
            os.killpg(p.pid, signal.SIGTERM)
            threading.Timer(10, lambda: p.poll() is None and os.killpg(p.pid, signal.SIGKILL)).start()

    timer = threading.Timer(max_secs, stop, ['timeout'])
    timer.start()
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

u = (final or {}).get('usage') or {k: total(k) for k in KEYS}
text = str((final or {}).get('result') or '') or ''.join(other)
if stopped and final is None:
    rc = 124 if stopped[0] == 'timeout' else 125
    text += f'\n[stopped: {stopped[0]}]'
line = (f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {label} steps={len(steps)} secs={int(time.time() - start)} "
        f"out={u.get('output_tokens')} cache_write={u.get('cache_creation_input_tokens')} "
        f"cache_read={u.get('cache_read_input_tokens')} rc={rc}")
open(usage_log, 'a').write(line + '\n')
text += '\n' + open(work + '/claude.err', errors='replace').read()
open(work + '/claude.log', 'w').write(text)
print(line)
print(text)
sys.exit(rc if rc >= 0 else 1)
