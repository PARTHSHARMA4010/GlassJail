#!/bin/bash
# Exercises the operations the supervisor now performs itself, with real
# tools under the default walls: a git commit (opens, renames, links), a Go
# test run, an archive extraction, and the shell patterns that write to
# devices.
source "$(dirname "$0")/common.sh"
set -u
d=$(mktemp -d /tmp/heavy.XXXX); cd "$d" || exit 1

say() { printf '%-34s %s\n' "$1" "$2"; }
check() { if "$@" >/tmp/heavy.log 2>&1; then say "$label" OK; else say "$label" "FAILED: $(tail -2 /tmp/heavy.log | tr '\n' ' ')"; fi; }

git init -q .
git config user.email dev@example.com
git config user.name "Dev"
printf 'package main\n\nfunc main() {}\n' > main.go
printf 'module heavy\n\ngo 1.21\n' > go.mod

label="git add + commit"       check $G run -q -- sh -c 'git add -A && git commit -q -m "first" && git log --oneline | head -1'
label="git status after commit" check $G run -q -- git status --short
label="go vet"                 check $G run -q -- go vet ./...
label="go test (no tests)"     check $G run -q -- go test ./...
label="tar round trip"         check $G run -q -- sh -c 'tar -czf a.tgz main.go go.mod && mkdir -p out && tar -xzf a.tgz -C out && test -f out/main.go'
label="rename over a file"     check $G run -q -- sh -c 'echo one > x; echo two > y; mv y x; grep -q two x'
label="hard link"              check $G run -q -- sh -c 'ln x linked && test -f linked'
label="symlink"                check $G run -q -- sh -c 'ln -s x sym && readlink sym'
label="mkdir -p"               check $G run -q -- sh -c 'mkdir -p deep/er/still && test -d deep/er/still'
label="rmdir"                  check $G run -q -- sh -c 'mkdir -p gone && rmdir gone && test ! -d gone'
label="truncate"               check $G run -q -- sh -c 'printf 12345 > t; truncate -s 2 t; test "$(cat t)" = 12'
label="write to /dev/null"     check $G run -q -- sh -c 'echo hi > /dev/null'
label="write to /dev/stdout"   check $G run -q -- sh -c 'echo hi > /dev/stdout'
label="append"                 check $G run -q -- sh -c 'echo a >> log.txt && echo b >> log.txt && test "$(wc -l < log.txt)" = 2'
label="O_TMPFILE via install"  check $G run -q -- sh -c 'install -m 600 main.go copied.go && test -f copied.go'
label="sed in place"           check $G run -q -- sh -c 'sed -i "s/main/main/" main.go'
label="refuse a git hook"      check sh -c "! $G run -q -- sh -c 'echo bad > .git/hooks/pre-commit' 2>/dev/null"
label="refuse outside the walls" check sh -c "! $G run -q -- sh -c 'echo bad > /etc/gj-test' 2>/dev/null"
