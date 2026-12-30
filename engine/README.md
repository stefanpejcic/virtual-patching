# engine

The code that produces everything else in this repository: it runs on the pipeline server
(systemd user timer, every 15 minutes; as many CVEs per cycle as fit in its time limit), not in GitHub Actions.

One cycle (`pipeline/cycle.sh`):

1. **collect** (`pipeline/collect.py`): the plugin/theme slugs OpenPanel servers use, new and updated CVEs from
   the CVE list (daily delta first, then a backlog slice), versions from wordpress.org; classifies each CVE
   (`ready`, `not-waf`, `premium`, `unpatched`, ...) into `~/pipeline/state.db`.
2. **one CVE through the AI** (`pipeline/queue.py next`, `ai_rule.sh`, `vp/ai/PROMPT.md`): the highest-priority
   `ready` CVE gets the official fix diff and a disposable WordPress + Coraza/CRS environment
   (`vp/testenv/testenv.sh`). The AI reproduces the exploit (logged in as any role with `vp/bin/auth` and
   `vp/bin/probe` when needed), checks whether CRS already blocks it, and otherwise writes a rule.
3. **independent check** (`vp/runner.py`): replays the AI's case file: exploit works without the WAF, CRS gate,
   the rule blocks the attack and lets the legitimate request and everyday WordPress/WooCommerce requests
   (`NORMAL` in runner.py) through, the fixed version is no longer
   exploitable. Only runner-confirmed verdicts are published; `pipeline/queue.py finish` records the result.
4. **publish** (`pipeline/publish.sh`, `assemble.py`, `build_status.py`): rebuilds `data/status.json`,
   `rules/` and `evidence/` on top of `main` and pushes straight to `main` (the server's deploy key bypasses
   the pull-request rule); `pages.yml` then rebuilds the site.

`ai_rule.sh` prepares everything that needs no judgement before the AI starts: the site goes back to a clean
snapshot (`testenv.sh fresh`, about 2 s; rebuilt from the images every 7 days), the vulnerable version is installed,
both sources are unpacked in `src/`, and the record and diff are put in the prompt. The runner starts from the same
clean snapshot, so a case file must contain its whole setup. Tokens and time per run are logged in
`~/pipeline/ai_usage.log`. `run_ai.py` stops a run above its step/token budget (status `over-budget`). Up to 3 CVEs of
the same plugin with the same vulnerable and fixed version share one run. WooCommerce is part of the clean site.

CVEs without a released fix are checked again once a week. `pipeline/boost.env` replaces the AI caps of `config.env`
until a given date.

If the AI hits a usage limit, the CVE goes back to the queue and the AI step pauses until the reset time
claude reports.

## Second worker for a backlog

`worker/worker.py vpl1@host vpl2@host ...` works on the same queue from another machine: each argument is a plain user on a
test box with its own environment (`worker/lane-setup.sh`), and the AI runs next to `worker.py` with the lane's bash as its
only tool (`worker/lane_mcp.py`). Results are pushed to the `worker-results` branch; the pipeline server imports them
(`queue.py import`, at the start of a cycle and before publishing) and publishes them. While a worker runs, set
`VP_WORKER=1` in the server's `config.env`: the plugins are then split 1:3 between the server and the worker (`worker_share`),
each starts with its own part. Remove it when the worker stops. Worker rules use ids from 41050000.

## Install / update on the server

```
git clone <this repo> ~/vp-engine
~/vp-engine/engine/install.sh        # links the code into ~/pipeline, ~/vp, installs the units
$EDITOR ~/pipeline/config.env        # server-only settings, see config.env.example
```

The unit runs `git pull --ff-only` in `~/vp-engine` before every cycle, so a change merged to `main` is live
from the next cycle.

Not in git, by design: `~/pipeline/config.env` (feed access), `~/pipeline/state.db`,
`~/vp/testenv/.secrets` (random credentials of the throwaway test env), work dirs and logs.

Changes to `engine/systemd/*` need `engine/install.sh` to be run again on the server (units are copied).
