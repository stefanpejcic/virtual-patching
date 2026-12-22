#!/bin/bash
# One pipeline cycle, run hourly by the vp-pipeline.timer (systemd --user):
#   1. collect      new CVEs (daily feed first) + a backlog slice  -> state.db
#   2. AI + runner  next 'ready' CVE through the AI rule-writer (30 min cap) + runner.py adjudication, then the
#                   next one, as long as it fits in the unit's time limit and under the AI caps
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
python3 -I "$P/queue.py" import 9>&-

cool="$P/.ai_cooldown_until"
# Every AI start is logged in .ai_runs (epoch per line); manual starts count too.
runs="$P/.ai_runs"
# AI caps: runs (one CVE, or a few of the same plugin version) in any rolling hour / 24 h, so the account keeps
# quota for interactive work. boost.env raises them for a limited time.
max=${VP_AI_PER_HOUR:-2}
dmax=${VP_AI_PER_DAY:-20}
boost="$(dirname "$(readlink -f "$0")")/boost.env"
if [ -f "$boost" ] && . "$boost" && [ "$(date +%s)" -lt "$(date -d "${BOOST_UNTIL:-1970-01-01}" +%s || echo 0)" ]; then
    max=${BOOST_AI_PER_HOUR:-$max}; dmax=${BOOST_AI_PER_DAY:-$dmax}
    echo "$(ts) AI caps raised to $max/hour, $dmax/day until $BOOST_UNTIL"
fi

started() { awk -v t=$(( $(date +%s) - $1 )) '$1 > t' "$runs" 2>/dev/null | wc -l; }   # AI runs in the last $1 seconds

ai_allowed() {
    local n
    if [ -f "$cool" ] && [ "$(cat "$cool")" -gt "$(date +%s)" ]; then
        echo "$(ts) AI in cooldown until $(date -u -d @"$(cat "$cool")" +%FT%TZ); no AI step"; return 1
    fi
    n=$(started 3600)
    [ "$n" -lt "$max" ] || { echo "$(ts) already $n AI runs in the last hour (max $max); no AI step"; return 1; }
    n=$(started 86400)
    [ "$n" -lt "$dmax" ] || { echo "$(ts) already $n AI runs in the last 24h (max $dmax); no AI step"; return 1; }
}

UNIT_LIMIT=3300   # TimeoutStartSec of vp-pipeline.service
first=1
while ai_allowed; do
    next=$(python3 -I "$P/queue.py" next 9>&-) || { echo "$(ts) nothing to test"; break; }
    read -r CVE SLUG VULN FIXED IDBASE EXTRA <<<"$next"
    # a further run only if its worst case (the AI cap of ai_rule.sh + 5 min for the runner and publish) still fits
    n=$(wc -w <<<"$EXTRA")
    if [ "$first" = 0 ] && [ $(( SECONDS + 1800 + 480 * n + 300 )) -gt "$UNIT_LIMIT" ]; then
        echo "$(ts) $CVE is left for the next cycle"; break
    fi
    first=0
    echo "$(ts) testing $CVE ($SLUG $VULN -> $FIXED, rule ids from $IDBASE)${EXTRA:+ together with $EXTRA}"
    for c in $CVE $EXTRA; do python3 -I "$P/queue.py" mark "$c" running 9>&-; done
    date +%s >> "$runs"; tail -n 1000 "$runs" > "$runs.tmp" && mv "$runs.tmp" "$runs"
    "$HOME/ai_rule.sh" "$CVE" "$SLUG" "$VULN" "$FIXED" "$IDBASE" $EXTRA > "$HOME/vp/ai/$CVE.run.log" 2>&1 9>&-
    python3 -I "$P/queue.py" finish "$CVE" 9>&-
    for c in $EXTRA; do
        cp "$HOME/vp/ai/$CVE.run.log" "$HOME/vp/ai/$c.run.log"
        python3 -I "$P/queue.py" finish "$c" extra 9>&-
    done
done

python3 -I "$P/queue.py" import 9>&-
echo "$(ts) publish"
"$P/publish.sh" 9>&- || echo "$(ts) publish failed"
echo "$(ts) cycle end"
