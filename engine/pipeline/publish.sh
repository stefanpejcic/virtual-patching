#!/bin/bash
# Rebuild the public files from the pipeline state on top of origin/main and push them straight
# to main (the deploy key bypasses the "changes only via pull request" ruleset). The push to main
# triggers pages.yml, which rebuilds the site. No PR, no review step.
# Pushes only when something besides timestamps changed vs main. If main moved while we were
# building (someone merged), the push is rejected as non-fast-forward and we rebuild on the new main.
set -euo pipefail
R=$HOME/virtual-patching
P=$HOME/pipeline
cd "$R"
fingerprint() {  # status.json without timestamps + rules + evidence, read through "git show <rev>:<path>"
    local rev=$1
    { git show "$rev:data/status.json" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); [d.pop(k,None) for k in ("generated","last_checked","openpanel_version")]; print(json.dumps(d,sort_keys=True))'
      git show "$rev:rules/wordpress.conf"
      for f in $(git ls-tree --name-only "$rev" evidence/ 2>/dev/null); do git show "$rev:$f"; done
    } | sha256sum | cut -c1-16
}
for attempt in 1 2 3; do
    git fetch -q origin main
    git checkout -q -f -B publish origin/main
    git clean -qfd
    python3 -I "$P/build_status.py" "$R/data/status.json"
    python3 -I "$P/assemble.py" "$R" > "$P/.commit_msg"
    git add -A data rules evidence
    if git diff --cached --quiet; then echo "publish: nothing changed vs main"; exit 0; fi
    git commit -q -F "$P/.commit_msg"
    if [ "$(fingerprint HEAD)" = "$(fingerprint origin/main)" ]; then echo "publish: only timestamps changed vs main"; exit 0; fi
    if git push -q origin HEAD:main; then
        echo "publish: pushed to main ($(git rev-parse --short HEAD))"; exit 0
    fi
    echo "publish: push rejected (attempt $attempt), rebuilding on the new main"
    sleep 5
done
echo "publish: giving up after 3 attempts"; exit 1
