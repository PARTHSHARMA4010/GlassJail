#!/bin/bash
# Shared setup for the checks in this directory. Source it first:
#
#     source "$(dirname "$0")/common.sh"
#
# It finds the repository, builds the binary under test into a temporary
# directory, and puts that directory first on PATH — so a script calls
# "glassjail" by name and a transcript it produces shows that name rather
# than a path belonging to one machine.
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
checkbin=$(mktemp -d /tmp/glassjail-check.XXXX)
if ! (cd "$repo" && go build -o "$checkbin/glassjail" ./cmd/glassjail); then
    echo "could not build glassjail from $repo" >&2
    exit 1
fi
PATH="$checkbin:$PATH"
export PATH
G=glassjail
