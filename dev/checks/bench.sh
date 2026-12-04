#!/bin/bash
# Measures the cost of the walls and of watching file changes, on real work.
source "$(dirname "$0")/common.sh"
WORK=/tmp/gj-bench
rm -rf "$WORK" && mkdir -p "$WORK" && cd "$WORK" || exit 1

# Two policies: one protecting paths (file calls watched), one not.
"$G" policy init >/dev/null
python3 - <<'PY'
import json
p = json.load(open(".glassjail.json"))
p["filesystem"]["write"] += ["~/.npm"]
json.dump(p, open(".glassjail.json", "w"), indent=2)
PY
"$G" policy trust >/dev/null
cp .glassjail.json watched.json
python3 - <<'PY'
import json
p = json.load(open(".glassjail.json"))
p["filesystem"].pop("protect", None)
json.dump(p, open("unwatched.json", "w"), indent=2)
PY
"$G" policy trust watched.json >/dev/null
"$G" policy trust unwatched.json >/dev/null

time_it() {
  local label=$1; shift
  local best=999
  for i in 1 2 3; do
    rm -rf node_modules package-lock.json target 2>/dev/null
    local t0=$(date +%s.%N)
    "$@" >/dev/null 2>&1
    local t1=$(date +%s.%N)
    local d=$(echo "$t1 - $t0" | bc)
    best=$(echo "if ($d < $best) $d else $best" | bc)
  done
  printf "%-34s %6.2f s\n" "$label" "$best"
}

echo "### npm install (writes many files)"
time_it "no sandbox" npm install --no-audit --no-fund left-pad
time_it "walls, file calls not watched" "$G" run -q -policy unwatched.json -- npm install --no-audit --no-fund left-pad
time_it "walls, file calls watched" "$G" run -q -policy watched.json -- npm install --no-audit --no-fund left-pad

echo
echo "### a build that reads thousands of files"
cd /tmp && rm -rf gjsrc && cp -r $repo gjsrc && cd gjsrc && rm -rf bin
cp "$WORK"/watched.json "$WORK"/unwatched.json .
"$G" policy trust watched.json >/dev/null; "$G" policy trust unwatched.json >/dev/null
time_it "no sandbox" go build -a -o /dev/null ./cmd/glassjail
time_it "walls, file calls not watched" "$G" run -q -policy unwatched.json -- go build -a -o /dev/null ./cmd/glassjail
time_it "walls, file calls watched" "$G" run -q -policy watched.json -- go build -a -o /dev/null ./cmd/glassjail
