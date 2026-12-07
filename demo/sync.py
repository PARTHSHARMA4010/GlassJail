#!/usr/bin/env python3
"""Re-times a filmed recording so it keeps pace with its narration.

    python3 demo/sync.py <ffmpeg> <raw.webm> <cut-seconds> <version> [--report]

The browser's recorder drops frames when it falls behind and does not
account for them, so the recording comes out slightly shorter than the real
time it took — about a second and a half over seven minutes, and not
evenly. The narration is exact to the sample, so the picture is what has to
give.

Every line of narration changes the caption, at a moment the timeline
knows exactly. This finds each of those changes in the recording, pairs it
with its line, and prints an ffmpeg `setpts` expression that maps recording
time to timeline time piecewise between them: every caption then lands on
its line, and everything between them — typing, rings, clicks — is carried
along with it.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ffmpeg, raw, cut, version = sys.argv[1], sys.argv[2], float(sys.argv[3]), sys.argv[4]
report = "--report" in sys.argv
here = Path(__file__).resolve().parent
timeline = json.loads((here / "timeline.json").read_text())["versions"][version]

# Where the last line of caption text sits in a 1440x900 frame.
CROP = "crop=1060:56:190:806"

out = subprocess.run(
    [ffmpeg, "-nostdin", "-v", "info", "-ss", f"{cut}", "-i", raw,
     "-vf", f"{CROP},select='gt(scene,0.02)',showinfo", "-an", "-f", "null", "-"],
    capture_output=True, text=True).stderr
changes = [float(m) for m in re.findall(r"pts_time:([0-9.]+)", out)]

lines = [l["start"] for s in timeline["scenes"] for l in s["lines"]]

# Pair each line with the first caption change near where it should be,
# following the drift as it builds up rather than assuming it is constant.
anchors, offset = [], 0.0
for t in lines:
    near = [c for c in changes if t + offset - 0.5 <= c <= t + offset + 0.8]
    if not near:
        continue
    v = near[0]
    anchors.append((v, t))
    offset = v - t

if len(anchors) < len(lines) * 0.8:
    sys.exit(f"only {len(anchors)} of {len(lines)} captions found in the recording; not re-timing")

# The fade a caption starts with takes a frame or two to register; the first
# line, before any drift has built up, says how long.
bias = anchors[0][0] - anchors[0][1]
points = [(0.0, 0.0)] + [(v, t + bias) for v, t in anchors]

if report:
    print(f"{len(anchors)} of {len(lines)} lines anchored; detection lag {bias:+.3f}s")
    for v, t in anchors[:: max(1, len(anchors) // 12)]:
        print(f"  at {t:7.2f}s the picture is {v - t - bias:+.2f}s off")
    sys.exit(0)

# Recording time T -> timeline time, as nested ifs: linear between anchors,
# and carrying on at the last rate after the final one.
def segment(i):
    (v0, t0), (v1, t1) = points[i], points[i + 1]
    rate = (t1 - t0) / (v1 - v0)
    return f"({t0:.4f}+(T-{v0:.4f})*{rate:.6f})"

expr = segment(len(points) - 2)
for i in range(len(points) - 2, 0, -1):
    expr = f"if(lt(T,{points[i][0]:.4f}),{segment(i - 1)},{expr})"
print(f"({expr})/TB")
