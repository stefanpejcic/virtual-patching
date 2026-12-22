#!/bin/bash
# Prepare the test environment of one worker lane; run as the lane's own user, with the engine/ directory in ~/vp-engine/engine.
# usage: lane-setup.sh <lane number> <coreruleset commit>
set -euo pipefail
N="${1:?lane}"; CRS="${2:?crs commit}"
E=$HOME/vp-engine/engine
mkdir -p ~/pipeline ~/vp/{bin,ai,cases,out,work} ~/vp/testenv/{rules,log}
for f in ai_rule.sh:ai_rule.sh pipeline/queue.py:pipeline/queue.py vp/runner.py:vp/runner.py vp/bin/auth:vp/bin/auth \
         vp/bin/probe:vp/bin/probe vp/testenv/testenv.sh:vp/testenv/testenv.sh vp/testenv/Caddyfile:vp/testenv/Caddyfile \
         vp/testenv/coraza-base.conf:vp/testenv/coraza-base.conf vp/ai/PROMPT.md:vp/ai/PROMPT.md; do
    ln -sfn "$E/${f%%:*}" "$HOME/${f#*:}"
done
printf 'VP_WAF_PORT=%s\nVP_DIRECT_PORT=%s\n' $((28080 + N)) $((28180 + N)) > ~/vp/testenv/ports.env
sqlite3 ~/pipeline/state.db 'CREATE TABLE IF NOT EXISTS cves (cve TEXT PRIMARY KEY, status TEXT, reason TEXT, checked TEXT);'
[ -d ~/vp/coreruleset ] || git clone -q https://github.com/coreruleset/coreruleset ~/vp/coreruleset
git -C ~/vp/coreruleset checkout -q "$CRS"
[ -f ~/vp/coreruleset/crs-setup.conf ] || cp ~/vp/coreruleset/crs-setup.conf.example ~/vp/coreruleset/crs-setup.conf
~/vp/testenv/testenv.sh up
