#!/bin/bash
# Run the AI rule-writer for one CVE: prepare context, run claude -p, adjudicate with runner.py.
# usage: ai_rule.sh <CVE> <slug> <vulnerable> <fixed> [rule-id-base]
set -uo pipefail   # not -e: the context build is best-effort (svn diff errors on added/removed files)
CVE="${1:?CVE}"; SLUG="${2:?slug}"; VULN="${3:?vuln}"; FIXED="${4:?fixed}"; IDBASE="${5:-41000000}"
HERE=$HOME/vp
WORK=$HERE/ai/$CVE
mkdir -p "$WORK"
rm -f "$WORK/CONCLUSION.txt" "$WORK/claude.log"

# 1. context: CVE record + official fix diff (modified php files only, size-capped)
sqlite3 -json "$HOME/pipeline/state.db" \
  "select cve,type,slug,class,score,cvss,pr,ui,affected_max,fixed_version,published,title,description,refs from cves where cve='$CVE';" \
  > "$WORK/cve.json"

B=https://plugins.svn.wordpress.org/$SLUG/tags
: > "$WORK/fix.diff"
svn diff --summarize "$B/$VULN" "$B/$FIXED" 2>/dev/null | awk '$1=="M"{print $2}' | grep -iE '\.php$' | sed "s#$B/$VULN/##" \
  > "$WORK/files.txt" || true
while read -r f; do
  [ -n "$f" ] || continue
  [ "$(stat -c %s "$WORK/fix.diff")" -gt 120000 ] && break   # capped below anyway
  svn diff "$B/$VULN/$f" "$B/$FIXED/$f" -x --ignore-eol-style >> "$WORK/fix.diff" 2>/dev/null || true
done < "$WORK/files.txt"
echo "--- added/removed php files (context):" >> "$WORK/fix.diff"
svn diff --summarize "$B/$VULN" "$B/$FIXED" 2>/dev/null | awk '$1!="M"' | grep -iE '\.php' >> "$WORK/fix.diff" || true
head -c 120000 "$WORK/fix.diff" > "$WORK/fix.diff.cap" && mv "$WORK/fix.diff.cap" "$WORK/fix.diff"

# 2. render the prompt
sed -e "s|{{CVE}}|$CVE|g" -e "s|{{SLUG}}|$SLUG|g" -e "s|{{VULN}}|$VULN|g" -e "s|{{FIXED}}|$FIXED|g" -e "s|{{IDBASE}}|$IDBASE|g" \
  "$HERE/ai/PROMPT.md" > "$WORK/prompt.txt"

# 3. fresh env per CVE (no plugins left over from the previous one), empty candidate rule
: > "$HERE/testenv/rules/candidate.conf"
"$HERE/testenv/testenv.sh" reset >/dev/null 2>&1 || "$HERE/testenv/testenv.sh" up >/dev/null 2>&1 || true

# 4. run the AI (restricted tools; deny-list in ~/.claude/settings.json blocks ssh/git/curl/wget/net).
# Model: VP_AI_MODEL from config.env, default sonnet (Opus used up the 5h/weekly quota running 24/7).
cd "$WORK"
timeout 30m ~/.local/bin/claude -p "$(cat "$WORK/prompt.txt")" \
  --model "${VP_AI_MODEL:-sonnet}" \
  --allowedTools "Read" "Write" "Edit" "Bash" \
  --permission-mode acceptEdits \
  --output-format text | tee "$WORK/claude.log"
echo "AI_EXIT=${PIPESTATUS[0]}"

# 5. adjudicate
echo "=== CONCLUSION ==="; cat "$WORK/CONCLUSION.txt" 2>/dev/null || echo "(no conclusion file written)"
echo "=== RUNNER VERDICT ==="
if [ -f "$HERE/cases/$CVE.json" ]; then
  python3 -I "$HERE/runner.py" "$HERE/cases/$CVE.json" || echo "(runner failed)"
else
  echo "(no case file written)"
fi
