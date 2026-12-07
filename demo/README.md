# The demo

A narrated walkthrough of GlassJail: the problem, the idea, how it works,
and the real thing working.

| | |
|---|---|
| **Watch it** | `video/glassjail-long.mp4` (the full walkthrough) · `video/glassjail-short.mp4` (the short cut) |
| **Read it** | [SCRIPT.md](SCRIPT.md), every line with the moment it is spoken |
| **Captions** | `video/glassjail-long.srt`, `video/glassjail-short.srt`, for any site that takes subtitles |

Nothing in it is mocked up. The terminal frames are output captured from
real runs, and the dashboard scenes are the real dashboard: a live session
waits for an answer, the video answers it, and then walks through a finished
agent session with a ring around whatever is being talked about.

## How it is made

The voice comes first and the picture follows it.

1. **[story.mjs](story.mjs)** is the whole thing in one place: every scene,
   every line of narration, and what happens on screen as each line starts.
2. **[voice/speak.mjs](voice/speak.mjs)** speaks every line with
   [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M), a neural voice model
   that runs on this machine, measures each one, and from those lengths
   writes the timeline (`timeline.json`), one narration track per version,
   the script and the subtitles. Nothing is sent anywhere; the model is
   downloaded once.
3. **[capture.sh](capture.sh)** runs the commands the terminal scenes show
   and keeps their real output in `captured.js` — including the race test
   with its fix temporarily removed, so the "before" figure is a real
   failure. It restores the file afterwards.
4. **[../web/scripts/film.mjs](../web/scripts/film.mjs)** stages two real
   sessions, opens the real `glassjail ui` dashboard in a browser, and plays
   [show/](show/) over it to the timeline while recording.
5. **[assemble.sh](assemble.sh)** finds the white sync frame the film starts
   on, cuts there so picture and voice both begin at zero, levels the voice,
   and encodes the MP4.

Because every visual change is scheduled from the measured audio, the
captions land on the words: measured on the finished file, each caption
changes within a frame or two of its line.

## Rebuilding it

Steps 3 and 4 need Linux, because the sandbox does (`make vm-shell`);
the rest runs on the Mac.

```bash
cd demo/voice && npm install && node speak.mjs     # voice, timeline, script, subtitles
bash demo/capture.sh                               # in Linux: the terminal output
cd web && node scripts/film.mjs long               # in Linux: the recording
cd web && node scripts/film.mjs short
bash demo/assemble.sh long                         # the finished videos
bash demo/assemble.sh short
```

To change what is said, edit `story.mjs` and run the steps again; only the
lines that changed are spoken again. To change the voice, pass a Kokoro
voice name to `speak.mjs` — `af_heart` is the default; `af_bella`,
`am_michael`, `bf_emma` and `bm_george` are the others worth hearing.

Two details in the captured output are normalised for the screen: the home
directory reads `/home/dev`, and the project `/home/dev/project`, rather
than whichever user and directory produced the recording.
