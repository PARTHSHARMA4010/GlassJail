#!/bin/bash
# End-to-end check of the approval path: a destination the policy does not
# cover pauses, a watcher in another terminal answers it, and the request
# then goes through. Everything is local, so it needs no outside network.
source "$(dirname "$0")/common.sh"
set -u

d=$(mktemp -d /tmp/approve-e2e.XXXX)
cd "$d" || exit 1
echo "hello from the local server" > index.html
python3 -m http.server 8111 --bind 127.0.0.1 >/dev/null 2>&1 &
server=$!
trap 'kill $server 2>/dev/null' EXIT
sleep 1

"$G" policy init -strict >/dev/null || exit 1
python3 - <<'PY'
import json
p = ".glassjail.json"
d = json.load(open(p))
d["network"]["proxy"]["allow"] = []
d["network"]["proxy"]["default"] = "ask"
d["network"]["proxy"]["allow_private"] = True   # the test server is on loopback
d["network"]["proxy"]["ask_timeout"] = "30s"
json.dump(d, open(p, "w"), indent=2)
PY
"$G" policy trust >/dev/null || exit 1

# The agent, in the background: one request to a destination nothing covers.
("$G" run -o /tmp/e2e-events.jsonl -- \
  curl -sS -m 25 --noproxy "" -o /tmp/e2e-body.txt -w 'http_code=%{http_code}\n' \
  http://127.0.0.1:8111/ > /tmp/e2e-run.log 2>&1) &
# --noproxy "" because the session sets NO_PROXY for loopback, and this test
# server is on loopback: without it curl would bypass the proxy (and be
# refused by the walls, which is the right answer but not what is tested).
agent=$!

# The watcher: answer the first prompt with "allow once". Its standard
# input is held open afterwards, because reaching the end of it means "stop
# watching" — a person would press Ctrl-D for the same thing.
sleep 2
(sleep 4; printf 'o\n'; sleep 20) | timeout 25 "$G" watch > /tmp/e2e-watch.log 2>&1
wait $agent

echo "--- watcher saw"
head -12 /tmp/e2e-watch.log
echo "--- the agent's result"
grep -E "http_code|connect" /tmp/e2e-run.log | head -4
echo "--- what the body says"
cat /tmp/e2e-body.txt 2>/dev/null | head -2
echo "--- recorded decision"
python3 - <<'PY'
import json
for line in open("/tmp/e2e-events.jsonl"):
    e = json.loads(line)
    if e.get("kind") == "net":
        print(e.get("decision"), e.get("host"), e.get("port"), "-", e.get("reason"))
PY
