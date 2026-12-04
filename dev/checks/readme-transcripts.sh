#!/bin/bash
# Produces the README's console transcripts from real runs. Unlike the
# walkthrough, these are not quiet: the banner and the closing record line
# are part of what a reader sees. The project here has no policy file, so
# they show the built-in default.
source "$(dirname "$0")/common.sh"
run() { printf '$ %s\n' "$*"; "$@" 2>&1; echo; }
rm -rf /tmp/readme && mkdir -p /tmp/readme/.git/hooks && cd /tmp/readme || exit 1
git init -q . 2>/dev/null

run "$G" run -- cat ~/.ssh/id_ed25519
run "$G" run -- sh -c 'echo bad > .git/hooks/pre-commit'
run "$G" run -v -- sh -c 'echo hi | wc -c; git --version'
