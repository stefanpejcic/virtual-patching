#!/bin/bash
# Link this checkout into the runtime layout the pipeline expects and (re)install the systemd units.
# Run on the pipeline server as the pipeline user, from a clone at ~/vp-engine:
#   git clone <repo> ~/vp-engine && ~/vp-engine/engine/install.sh
# State and secrets stay outside the repo: ~/pipeline/{state.db,config.env}, ~/vp/{cases,out,ai/<CVE>,testenv/.secrets}.
# Existing files that are replaced by a link are kept as <file>.pre-engine.
set -euo pipefail
E=$(cd "$(dirname "$0")" && pwd)
link() {   # link <repo path under engine/> <target>
    local src="$E/$1" dst="$2"
    mkdir -p "$(dirname "$dst")"
    if [ -e "$dst" ] && [ ! -L "$dst" ]; then mv "$dst" "$dst.pre-engine"; fi
    ln -sfn "$src" "$dst"
    echo "linked $dst"
}
for f in cycle.sh queue.py publish.sh assemble.py build_status.py collect.py; do link "pipeline/$f" "$HOME/pipeline/$f"; done
link ai_rule.sh             "$HOME/ai_rule.sh"
link vp/runner.py           "$HOME/vp/runner.py"
link vp/bin/auth            "$HOME/vp/bin/auth"
link vp/bin/probe           "$HOME/vp/bin/probe"
link vp/testenv/testenv.sh  "$HOME/vp/testenv/testenv.sh"
link vp/testenv/Caddyfile   "$HOME/vp/testenv/Caddyfile"
link vp/testenv/coraza-base.conf "$HOME/vp/testenv/coraza-base.conf"
link vp/ai/PROMPT.md        "$HOME/vp/ai/PROMPT.md"
link claude-settings.json   "$HOME/.claude/settings.json"
mkdir -p "$HOME/vp/cases" "$HOME/vp/out" "$HOME/vp/work" "$HOME/vp/testenv/rules" "$HOME/vp/testenv/log"
[ -f "$HOME/pipeline/config.env" ] || { cp "$E/config.env.example" "$HOME/pipeline/config.env"; chmod 600 "$HOME/pipeline/config.env";
                                       echo "created ~/pipeline/config.env from the example: fill it in"; }
# units are copied, not linked, so a half-pulled checkout never leaves systemd with a broken unit
install -D -m 644 "$E/systemd/vp-pipeline.service" "$HOME/.config/systemd/user/vp-pipeline.service"
install -D -m 644 "$E/systemd/vp-pipeline.timer"   "$HOME/.config/systemd/user/vp-pipeline.timer"
systemctl --user daemon-reload
systemctl --user enable --now vp-pipeline.timer
echo "done"
