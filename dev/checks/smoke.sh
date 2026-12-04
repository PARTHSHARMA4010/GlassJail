#!/bin/bash
# Exercises every documented command from a clean state.
source "$(dirname "$0")/common.sh"
pass=0; fail=0
check() { # check <name> <expected-exit> <command...>
  local name=$1 want=$2; shift 2
  "$@" >/tmp/smoke.out 2>&1
  local got=$?
  if [ "$got" = "$want" ]; then pass=$((pass+1)); printf "  ok   %s\n" "$name"
  else fail=$((fail+1)); printf "  FAIL %s (exit %s, want %s)\n    %s\n" "$name" "$got" "$want" "$(tail -2 /tmp/smoke.out)"; fi
}
grep_out() { # grep_out <name> <pattern>
  if grep -q "$1" /tmp/smoke.out; then pass=$((pass+1)); printf "  ok   output has %s\n" "$1"
  else fail=$((fail+1)); printf "  FAIL output lacks %s\n    %s\n" "$1" "$(head -3 /tmp/smoke.out)"; fi
}

rm -rf ~/.local/state/glassjail ~/.config/glassjail /tmp/smoke && mkdir -p /tmp/smoke && cd /tmp/smoke || exit 1

echo "— help and version"
check "version"        0 "$G" version
check "help"           0 "$G" help
check "unknown command" 2 "$G" nonsense
check "doctor"         0 "$G" doctor
grep_out "Landlock"

echo "— policy"
check "policy init"            0 "$G" policy init
check "policy init again fails" 1 "$G" policy init
check "policy show"            0 "$G" policy show
grep_out "Everything else is denied"
check "policy profiles"  0 "$G" policy profiles
check "policy trust"     0 "$G" policy trust
check "policy upgrade"   0 "$G" policy upgrade
check "policy forget"    0 "$G" policy forget
rm -f .glassjail.json
check "policy init -strict"           0 "$G" policy init -strict
check "policy init -profile"          1 "$G" policy init -profile claude
rm -f .glassjail.json
check "policy init -profile claude"   0 "$G" policy init -profile claude,npm,git
check "policy init -profile unknown"  1 "$G" policy init -profile nope -project /tmp/smoke/x
check "policy show on profile"        0 "$G" policy show
grep_out "api.anthropic.com"

cp /tmp/smoke/.glassjail.json /tmp/smoke/plain.json
python3 - <<'PY2'
import json
p=json.load(open("/tmp/smoke/plain.json"))
p["network"].pop("proxy", None)
json.dump(p, open("/tmp/smoke/plain.json","w"), indent=2)
PY2
"$G" policy trust /tmp/smoke/plain.json >/dev/null

echo "— run"
check "run true"              0 "$G" run -q -- true
check "run exit code"         7 "$G" run -q -- sh -c "exit 7"
check "run not found"       127 "$G" run -q -- no-such-command-xyz
check "run no-walls"          0 "$G" run -q -no-walls -- true
check "run verbose"           0 "$G" run -q -v -- true
check "run events file"       0 "$G" run -q -o /tmp/smoke/ev.jsonl -- true
check "run no-record"         0 "$G" run -q -no-record -policy /tmp/smoke/plain.json -- true
check "run no-tool-calls"     0 "$G" run -q -no-tool-calls -- true
check "run with no command"   2 "$G" run

echo "— sessions and reports"
check "sessions"       0 "$G" sessions
grep_out "SESSION"
check "report"         0 "$G" report
check "report -all"    0 "$G" report -all
check "report -json"   0 "$G" report -json
check "report unknown" 1 "$G" report 20991231-235959-ffff
check "report -html"   0 "$G" report -html /tmp/smoke/r.html
check "report -html -" 0 "$G" report -html -
check "policy suggest" 0 "$G" policy suggest

echo "— tool calls"
check "tool-call outside a session" 1 "$G" tool-call start -tool Read
check "tool-call bad phase"         2 "$G" tool-call middle

echo "— watch and ui"
check "watch with no session" 1 "$G" watch
check "ui help"               0 "$G" ui -h

echo
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
