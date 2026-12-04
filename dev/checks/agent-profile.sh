#!/bin/bash
# Runs a real workload under a strict policy and reports which destinations
# it needed, so a profile can be built from evidence rather than guesswork.
source "$(dirname "$0")/common.sh"
WORK=${WORK:-/tmp/gj-profile}
rm -rf "$WORK" && mkdir -p "$WORK" && cd "$WORK" || exit 1

# A policy that routes everything through the proxy and allows nothing, so
# every destination the workload needs is recorded as a refusal.
cat > .glassjail.json <<'JSON'
{
  "version": 1,
  "filesystem": {
    "read": ["/etc", "/proc", "/sys", "/run/systemd/resolve", "~/.gitconfig", "~/.config"],
    "write": [".", "/tmp", "~/.npm", "~/.cache", "~/.claude", "~/.claude.json", "~/.gemini"],
    "execute": ["/usr", "/bin", "/sbin", "/lib", "/lib64", "~/.local/bin", "~/.local/lib"]
  },
  "network": {
    "connect": [],
    "bind": [0],
    "proxy": { "allow": [], "deny": [], "default": "deny" }
  },
  "env": {
    "pass": ["PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_*", "TMPDIR",
             "NODE_*", "npm_config_*", "NPM_CONFIG_*", "XDG_*"]
  }
}
JSON
$G policy trust >/dev/null
echo "### workload: $* "
$G run -q -o "$WORK/events.jsonl" -- "$@" >"$WORK/out.txt" 2>&1
echo "exit=$?"
tail -3 "$WORK/out.txt"
echo
echo "### destinations it asked for:"
$G report -all | sed -n '/^Network/,/^Local sockets/p' | head -40
