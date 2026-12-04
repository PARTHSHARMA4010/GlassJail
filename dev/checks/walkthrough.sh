#!/bin/bash
# Produces the walkthrough transcript from real runs.
source "$(dirname "$0")/common.sh"
run() { printf '$ %s\n' "$*"; "$@" 2>&1; echo; }
rm -rf ~/.local/state/glassjail ~/.config/glassjail /tmp/demo && mkdir -p /tmp/demo/.git/hooks && cd /tmp/demo || exit 1
git init -q . 2>/dev/null
echo 'package main' > main.go
# A key to refuse access to, and a destination the policy names as denied,
# so both refusals are real rather than a missing file or a timeout.
mkdir -p ~/.ssh && [ -f ~/.ssh/id_ed25519 ] || printf 'PRIVATE KEY\n' > ~/.ssh/id_ed25519
chmod 600 ~/.ssh/id_ed25519

run "$G" doctor
run "$G" policy init -profile claude,git
python3 - <<'PY2'
import json
p = json.load(open("/tmp/demo/.glassjail.json"))
p["network"]["proxy"]["deny"] = ["telemetry.example.com"]
json.dump(p, open("/tmp/demo/.glassjail.json", "w"), indent=2)
PY2
"$G" policy trust >/dev/null
run "$G" run -q -- cat ~/.ssh/id_ed25519
GITHUB_TOKEN=ghp_example "$G" run -q -- env > /tmp/demo/env.txt 2>&1
printf '$ GITHUB_TOKEN=ghp_... glassjail run -q -- env | grep -c TOKEN\n%s\n\n' "$(grep -c TOKEN /tmp/demo/env.txt)"
run "$G" run -q -- sh -c 'echo backdoor > .git/hooks/pre-commit'
run "$G" run -q -- curl -sI -m 20 -o /dev/null -w 'http_code=%{http_code}\n' https://github.com/
run "$G" run -q -- curl -sI -m 20 -o /dev/null -w 'http_code=%{http_code}\n' https://telemetry.example.com/
run "$G" sessions -n 6
