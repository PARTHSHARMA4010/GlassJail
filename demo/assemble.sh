#!/bin/bash
# Turns a filmed recording and its narration into the finished video.
#
#   bash demo/assemble.sh long|short       (on the Mac, after film.mjs)
#
# The recording starts with a moment of black and one white frame, placed
# by film.mjs at the instant the timeline begins. This finds that frame,
# cuts there, so picture and narration both start at zero, and encodes
# H.264 with AAC at 25 frames a second: the format every player and
# LinkedIn accept. The narration is levelled to -16 LUFS, the usual target
# for speech online. The picture is flat colour and text, so a high CRF
# costs nothing visible and keeps the file small enough to keep in git.
set -euo pipefail
version=${1:-long}
here=$(cd "$(dirname "$0")" && pwd)
ffmpeg=$here/voice/node_modules/ffmpeg-static/ffmpeg
raw=$here/video/raw-$version.webm
voice=$here/voice/out/$version.wav
out=$here/video/glassjail-$version.mp4

[ -x "$ffmpeg" ] || { echo "run: cd demo/voice && npm install" >&2; exit 1; }
[ -f "$raw" ] || { echo "missing $raw — run: cd web && node scripts/film.mjs $version" >&2; exit 1; }
[ -f "$voice" ] || { echo "missing $voice — run: cd demo/voice && node speak.mjs" >&2; exit 1; }

# The white frame is the only one that is pure white; inverted, it is the
# only stretch of black.
cut=$("$ffmpeg" -nostdin -v info -i "$raw" -vf "negate,blackdetect=d=0.02:pix_th=0.12" -an -f null - 2>&1 |
      sed -n 's/.*black_end:\([0-9.]*\).*/\1/p' | head -1)
[ -n "$cut" ] || { echo "no sync frame found in $raw" >&2; exit 1; }
total=$(python3 -c "import json; print(json.load(open('$here/timeline.json'))['versions']['$version']['total'])")
echo "cutting at ${cut}s, ${total}s long"

# The recorder loses a little time when it falls behind; sync.py measures it
# at every caption and gives the mapping that puts each one back on its line.
retime=$(python3 "$here/sync.py" "$ffmpeg" "$raw" "$cut" "$version")

"$ffmpeg" -nostdin -v error -y -ss "$cut" -i "$raw" -i "$voice" -t "$total" \
  -filter_complex "[0:v]setpts='$retime',fps=25[v]" -map "[v]" -map 1:a:0 \
  -c:v libx264 -preset slow -crf 27 -tune stillimage -pix_fmt yuv420p -g 50 \
  -af "loudnorm=I=-16:TP=-1.5:LRA=11,aresample=48000" -c:a aac -b:a 128k -ac 1 \
  -movflags +faststart "$out"
echo "wrote $out ($(du -h "$out" | cut -f1))"
# The same measurement on the finished file: every caption should now sit
# on its line.
python3 "$here/sync.py" "$ffmpeg" "$out" 0 "$version" --report | sed 's/^/  check: /' | head -6
