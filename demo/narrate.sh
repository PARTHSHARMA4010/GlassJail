#!/bin/bash
# Speaks the narration into one audio file per version, aligned to the
# video: every line starts at the moment its caption appears, so the two can
# be laid on top of each other with both starting at zero.
#
#   bash demo/narrate.sh [voice]        (macOS only: it uses `say`)
#
# Default voice is Samantha. `say -v '?'` lists the rest; Daniel (British)
# and Aman or Tara (Indian English) are the other usable ones, and
# demo/audio/samples has the same two sentences in each.
#
# It speaks every line once to measure how long it really takes, then builds
# the track with exactly the silences that need to go between them. Guessing
# a speaking rate instead put the end of the long version 44 seconds adrift.
#
# The timings come from demo/narration.json, which the player exports itself
# (web/scripts/narration.mjs), so they are the video's own.
set -u
voice=${1:-Samantha}
here=$(cd "$(dirname "$0")" && pwd)

if ! command -v say >/dev/null; then
    echo "say is a macOS command; run this on the Mac" >&2
    exit 1
fi
if [ ! -f "$here/narration.json" ]; then
    echo "missing $here/narration.json — run: cd web && node scripts/narration.mjs" >&2
    exit 1
fi

python3 - "$here" "$voice" <<'PY'
import json, os, struct, subprocess, sys, tempfile

here, voice = sys.argv[1], sys.argv[2]
RATE = "165"                      # words per minute, a steady reading pace
audio = os.path.join(here, "audio")
os.makedirs(audio, exist_ok=True)
schedule = json.load(open(os.path.join(here, "narration.json")))


def speak(text, path):
    subprocess.run(["say", "-v", voice, "-r", RATE, "-o", path, text], check=True)


def seconds(path):
    """The length of an AIFF, from its COMM chunk."""
    raw = open(path, "rb").read(512)
    at = raw.index(b"COMM")
    frames = struct.unpack(">I", raw[at + 10 : at + 14])[0]
    # The sample rate is an 80-bit float; everything `say` writes is 22.05 kHz.
    return frames / 22050.0


for which, data in schedule.items():
    lines = [line for scene in data["scenes"] for line in scene["lines"]]
    print(f"{which}: {len(lines)} lines, video is {data['total'] / 60000:.1f} min")

    # Measure first: the same voice, rate and words give the same length
    # every time, so the second pass lands where this one says it will.
    measured = []
    with tempfile.TemporaryDirectory() as tmp:
        for i, line in enumerate(lines):
            path = os.path.join(tmp, f"{i}.aiff")
            speak(line["text"], path)
            measured.append(seconds(path))

    # Every line is anchored to its own cue rather than to the line before
    # it, so a line that runs long steals from the pause that follows it
    # instead of pushing everything after it late. Nothing accumulates.
    parts, at, worst = [], 0.0, 0.0
    for line, length in zip(lines, measured):
        cue = line["at"] / 1000.0
        gap = cue - at
        if gap < 0.15:            # the previous line ran into this one
            worst = max(worst, 0.15 - gap)
            gap = 0.15
        parts.append("[[slnc %d]]" % round(gap * 1000))
        parts.append(line["text"])
        at += gap + length

    out = os.path.join(audio, f"glassjail-{which}.aiff")
    speak(" ".join(parts), out)
    print(f"  wrote {out}")
    print(f"  {seconds(out):.1f}s of audio for {data['total'] / 1000:.1f}s of video")
    if worst > 0.3:
        print(f"  the tightest line starts {worst:.1f}s after its caption; the rest are on cue")
PY

echo
echo "Lay each file under its video in iMovie or QuickTime, both starting at 0:00."
