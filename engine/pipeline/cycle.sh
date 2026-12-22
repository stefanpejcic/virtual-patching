#!/bin/bash
# One pipeline cycle, run hourly by the vp-pipeline.timer (systemd --user):
#   1. collect      new CVEs (daily feed first) + a backlog slice  -> state.db
#   2. one CVE      next 'ready' CVE through the AI rule-writer (30 min cap) + runner.py adjudication
#   3. publish      regenerate status.json / rules / evidence on top of origin/main, push pipeline/updates
set -uo pipefail
export PATH="$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"
P=$HOME/pipeline
exec 9>"$P/.cycle.lock"
flock -n 9 || { echo "previous cycle still running, skipping"; exit 0; }
# Every child below runs with fd 9 closed (9>&-): the AI step starts a podman pod whose
# conmon processes outlive the cycle, and if they inherit fd 9 they hold the lock forever
# (that stalled every cycle from 2026-12-09 11:00 to 2026-12-10 09:00 UTC).
ts() { date -u +%FT%TZ; }
echo "$(ts) cycle start"

echo "$(ts) collect"
python3 -I "$P/collect.py" 9>&- || echo "$(ts) collect failed, continuing with the existing queue"

python3 -I "$P/queue.py" sync 9>&-

cool="$P/.ai_cooldown_until"
ai_ready=1
if [ -f "$cool" ] && [ "$(cat "$cool")" -gt "$(date +%s)" ]; then
    ai_ready=0
    echo "$(ts) AI in cooldown until $(date -u -d @"$(cat "$cool")" +%FT%TZ); skipping the AI step this cycle"
fi

# credit cap: at most VP_AI_PER_HOUR AI runs (one CVE, or a few of the same plugin version) in any rolling hour, default 2.
# Every AI start is logged in .ai_runs (epoch per line); manual starts count too.
runs="$P/.ai_runs"
max=${VP_AI_PER_HOUR:-2}
recent=$(awk -v t=$(( $(date +%s) - 3600 )) '$1 > t' "$runs" 2>/dev/null | wc -l)
if [ "$ai_ready" = 1 ] && [ "$recent" -ge "$max" ]; then
    ai_ready=0
    echo "$(ts) already $recent AI runs in the last hour (max $max); skipping the AI step this cycle"
fi
# daily cap: at most VP_AI_PER_DAY AI runs in any rolling 24 h, default 20, so the account keeps
# quota for interactive work (24/7 at 2/hour used up the 5h and weekly limits).
dmax=${VP_AI_PER_DAY:-20}
day=$(awk -v t=$(( $(date +%s) - 86400 )) '$1 > t' "$runs" 2>/dev/null | wc -l)
if [ "$ai_ready" = 1 ] && [ "$day" -ge "$dmax" ]; then
    ai_ready=0
    echo "$(ts) already $day AI runs in the last 24h (max $dmax); skipping the AI step this cycle"
fi

if [ "$ai_ready" = 1 ] && next=$(python3 -I "$P/queue.py" next 9>&-); then
    read -r CVE SLUG VULN FIXED IDBASE EXTRA <<<"$next"
    echo "$(ts) testing $CVE ($SLUG $VULN -> $FIXED, rule ids from $IDBASE)${EXTRA:+ together with $EXTRA}"
    for c in $CVE $EXTRA; do python3 -I "$P/queue.py" mark "$c" running 9>&-; done
    date +%s >> "$runs"; tail -n 200 "$runs" > "$runs.tmp" && mv "$runs.tmp" "$runs"
    "$HOME/ai_rule.sh" "$CVE" "$SLUG" "$VULN" "$FIXED" "$IDBASE" $EXTRA > "$HOME/vp/ai/$CVE.run.log" 2>&1 9>&-
    python3 -I "$P/queue.py" finish "$CVE" 9>&-
    for c in $EXTRA; do
        cp "$HOME/vp/ai/$CVE.run.log" "$HOME/vp/ai/$c.run.log"
        python3 -I "$P/queue.py" finish "$c" extra 9>&-
    done
else
    echo "$(ts) nothing to test"
fi

echo "$(ts) publish"
"$P/publish.sh" 9>&- || echo "$(ts) publish failed"
echo "$(ts) cycle end"
