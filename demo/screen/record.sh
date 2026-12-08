#!/bin/bash
# Records the demo: a real desktop, captured the way any screen recorder
# captures one, while director.mjs types, clicks and switches windows.
#
#   bash demo/screen/record.sh long|short       (inside the Linux VM)
#
# Needs demo/screen/plan.json (demo/voice/speak-screen.mjs writes it, with
# how long every beat's words take) and setup.sh to have been run once.
# Writes demo/video/screen-<version>.mkv and the moments each beat began,
# which 'speak-screen.mjs mix' uses to lay the narration on.
set -euo pipefail
version=${1:-long}
repo=$(cd "$(dirname "$0")/../.." && pwd)
out=$repo/demo/video
mkdir -p "$out"

sudo pkill -u dev || true
sleep 1
sudo -u dev -H bash -lc "bash '$repo/demo/screen/desktop.sh'" >/dev/null

# Everything else runs as dev, on dev's desktop.
sudo -u dev -H env VERSION="$version" REPO="$repo" bash -lc '
set -euo pipefail
. /tmp/demo/env
cd ~

# A clean slate: no recorded sessions, no trusted policies, the project as
# it was, and GlassJail on its main branch.
rm -rf ~/.local/state/glassjail ~/.config/glassjail ~/.config/demo-chromium ~/.config/demo-slides
(cd ~/project && git checkout -q -- . && git clean -qfdx && rm -f .git/hooks/pre-commit)
(cd ~/GlassJail && git switch -q main)

# The terminal first, then the slides in front of it, as a presenter would
# have them when they start.
setsid xfce4-terminal --working-directory="$HOME/project" --maximize >/dev/null 2>&1 &
for _ in $(seq 100); do [ -s /tmp/demo/prompts ] && break; sleep 0.1; done
sleep 0.8
deck=$([ "$VERSION" = short ] && echo short || echo long)
GOOGLE_API_KEY=no GOOGLE_DEFAULT_CLIENT_ID=no GOOGLE_DEFAULT_CLIENT_SECRET=no \
setsid /opt/demo-chromium/chrome --user-data-dir="$HOME/.config/demo-slides" --no-first-run \
  --no-default-browser-check --password-store=basic --disable-infobars --kiosk \
  "file://$HOME/slides/index.html?deck=$deck" >/dev/null 2>&1 &
sleep 4
xdotool mousemove 1780 980

# Recording. 30 frames a second, the pointer included, at near-lossless
# quality: the finished file is encoded from this once, later.
ffmpeg -nostdin -y -f x11grab -framerate 30 -video_size 1920x1080 -draw_mouse 1 -i :42 \
  -c:v libx264 -preset ultrafast -crf 12 -pix_fmt yuv420p "/tmp/demo/screen.mkv" 2>/tmp/demo/ffmpeg.log &
rec=$!
for _ in $(seq 100); do grep -q "start: " /tmp/demo/ffmpeg.log 2>/dev/null && break; sleep 0.05; done
start=$(sed -n "s/.*start: \([0-9.]*\).*/\1/p" /tmp/demo/ffmpeg.log | head -1)
echo "$start" > /tmp/demo/recording-start

node "$REPO/demo/screen/director.mjs" "$REPO/demo/screen/plan.json" "$VERSION" /tmp/demo/beats.json
kill -INT $rec; wait $rec || true
'
cp /tmp/demo/screen.mkv "$out/screen-$version.mkv"
python3 - "$version" "$out" <<'PY'
import json, sys
version, out = sys.argv[1], sys.argv[2]
beats = json.load(open("/tmp/demo/beats.json"))
beats["recording_start"] = float(open("/tmp/demo/recording-start").read())
json.dump(beats, open(f"{out}/screen-{version}.beats.json", "w"), indent=2)
print(f"recorded {version}: {len(beats['beats'])} beats, values {beats['values']}")
PY
