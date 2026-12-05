# The demo

A video that explains the problem, the design, and then shows the thing
working — assembled from material the project produces itself. Nothing in it
is mocked up: every terminal frame is output captured from a real run, and
every dashboard frame is a screenshot of a live session.

| | |
|---|---|
| **Watch it** | [`video/glassjail-long.webm`](video/glassjail-long.webm) (7:21) · [`video/glassjail-short.webm`](video/glassjail-short.webm) (2¾ min, for a feed) |
| **Play it live** | open [`player.html`](player.html) and press space · `player.html#short` for the cut |
| **The words** | [SCRIPT.md](SCRIPT.md) — the narration, scene by scene |
| **The voice** | `demo/audio/glassjail-long.aiff`, built by [narrate.sh](narrate.sh) and aligned to the video |

The videos are **silent, with the narration burned in as captions**, which is
how most people watch in a feed. To add the voice, see below.

They are recorded at 1920×1080 and encoded as VP9, which is what a browser
and LinkedIn both accept. If you need MP4 instead, any converter will do it —
the frames are static text, so nothing is lost.

## Adding the narration

```bash
bash demo/narrate.sh            # or: bash demo/narrate.sh Daniel
```

That writes one audio file per version into `demo/audio/`, with silences
placed so each line is spoken exactly when its caption appears. The timings
come from `demo/narration.json`, which the player exports itself, so the
track and the picture cannot drift.

Each line is anchored to its own caption rather than to the line before it,
so a sentence that runs long borrows from the pause after it instead of
pushing everything later off cue. The script speaks every line once to
measure it before building the track, because assuming a speaking rate put
the end of the long version 44 seconds adrift.

Then put the two together — there is no ffmpeg here that can mux audio, so
this part is three clicks:

1. Open iMovie, drag in `glassjail-long.webm`, then drag
   `glassjail-long.aiff` onto the timeline underneath it.
2. Both start at 0:00; leave them there.
3. Share → File, 1080p.

QuickTime Player can do the same thing (Edit → Add Clip to End, then
mute the video track), and so can any editor.

The voice is macOS's own speech synthesiser, which sounds like one.
`demo/audio/samples/` has the same two sentences in the four usable voices —
Samantha (US), Daniel (British), Aman and Tara (Indian English) — so you can
pick, or record the script yourself, which is better if the video is about
your own work.

## Rebuilding any of it

Each piece regenerates from the project, in this order. All of it needs
Linux, because the sandbox does; `make vm-shell` gets you there.

```bash
bash demo/capture.sh                    # terminal output  -> demo/captured.js
cd web && node scripts/shots.mjs        # dashboard shots  -> demo/images/
cd web && node scripts/narration.mjs    # timings          -> demo/narration.json
cd web && node scripts/record.mjs long  # the video        -> demo/video/
cd web && node scripts/record.mjs short
cd web && node scripts/frames.mjs       # one still per scene -> demo/frames/
```

`capture.sh` runs the real commands, including the race test with its fix
temporarily removed, so the "before" numbers in the video are a real failure
and not a story about one. It restores the file afterwards.

Two details in the captured output are normalised for the screen: the home
directory is written as `/home/dev`, and the project as `/home/dev/project`,
rather than whichever directory and user produced the recording.

## What is in the long version

| | Scene | What it shows |
|---|---|---|
| 0:00 | The problem | An ordinary shell: what the agent inherits |
| 0:13 | The problem | It reads an SSH key, and writes a git hook |
| 0:41 | GlassJail | One binary: walls, doorman, flight recorder |
| 1:03 | Your kernel | `glassjail doctor` — what the kernel enforces, and what GlassJail enforces itself |
| 1:26 | The walls | A secret out of reach, a token scrubbed, the build still working |
| 2:09 | What the kernel cannot say | The git hook refused, with a reason |
| 2:50 | The hard part | Why a decision read from another process's memory is not a boundary |
| 3:24 | The hard part | The race test failing with the old behaviour |
| 3:45 | The hard part | The fix: the supervisor performs the call itself |
| 4:12 | The hard part | All four races, passing |
| 4:28 | The doorman | Allowed, denied, and a program trying to skip the proxy |
| 4:57 | The doorman | The live dashboard, with a question waiting |
| 5:18 | The flight recorder | `sessions` and `report`: what ran, where it went, what was refused |
| 5:40 | The flight recorder | The same page as one shareable file |
| 5:54 | Said against did | Three calls announced, six actions during none of them |
| 6:35 | How it is built | No dependencies, the tests, the recorded decisions |
| 7:11 | GlassJail | Where to find it |

The short cut keeps the problem, the hook refusal, the race, the approval,
the intent comparison and the numbers.
