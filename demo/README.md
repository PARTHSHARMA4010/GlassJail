# The demo

A narrated screen recording of GlassJail: the problem, how it works, and the
real thing working, on a real desktop.

| | |
|---|---|
| **Watch it** | `video/glassjail-long.mp4` (4 minutes, the full walkthrough) · `video/glassjail-short.mp4` (under 2) |
| **Read it** | [long](video/glassjail-long-script.md) · [short](video/glassjail-short-script.md): every line, with the moment it is spoken |
| **Captions** | `video/glassjail-long.srt`, `video/glassjail-short.srt`, for any site that takes subtitles |

Nothing is drawn on afterwards: no overlays, no cuts, no captions burned in.
Each video is one continuous recording of an Ubuntu desktop at 1920×1080.
Commands are typed into a real terminal, the dashboard is the real
`glassjail ui` in a real browser, the pointer clicks real buttons, and the
slides are a web page shown full screen. The numbers that are spoken (how
many opens the race test won with the fix taken out, how many actions the
scripted agent never announced) are read off the screen during the take,
so the words always match what is shown.

Both files are H.264 and AAC at 30 frames a second, with the voice levelled
to −16 LUFS, which every site takes as it is. The short one is under the
2 minutes 20 seconds that X allows.

## Your own voice

The voice is Kokoro (`af_heart`), a neural voice model that runs locally.
To use yours instead, take the sound out, read the script over the picture,
and put your recording in:

```bash
ffmpeg -i video/glassjail-long.mp4 -an -c copy glassjail-long-silent.mp4
ffmpeg -i glassjail-long-silent.mp4 -i my-voice.m4a -map 0:v -map 1:a -c:v copy -c:a aac -shortest glassjail-long-mine.mp4
```

The script gives each line's start time to the second. Any video editor
does the same job.

## How it is made

The voice comes first, then the picture, then the two are laid together.

1. **[screen/plan.mjs](screen/plan.mjs)** is the whole video, beat by beat:
   what is said, and what is done on the desktop while it is said. A beat's
   words describe what is being done; what came of it is said in the next
   beat, which starts only once the output is on screen.
2. **[voice/speak-screen.mjs](voice/speak-screen.mjs)** speaks every line
   and measures it, into `screen/plan.json`.
3. **[screen/record.sh](screen/record.sh)**, in the VM, starts the desktop,
   puts the demo user's state back as it was, starts recording the screen
   with ffmpeg, and runs **[screen/director.mjs](screen/director.mjs)**. The
   director types, clicks and switches windows through xdotool, a little
   unevenly, the way a person does. It never moves on before a beat's words
   would have finished, and it notes the moment each beat really began.
4. **`speak-screen.mjs mix`** lays each line on the recording at the moment
   its beat began, with the numbers that were on screen filled in, and
   makes the finished video, the subtitles and the script.

[screen/setup.sh](screen/setup.sh) prepares the desktop once: XFCE on Xvfb
with the Yaru theme, and a user named `dev` with a small project and an SSH
key that is plainly not a real one. It also builds GlassJail from this
repository, with a branch that takes the M9 fix out for the race test to
fail on. Nothing from the machine that made the video appears in it.

```bash
make vm                                      # the development VM, if it is not running
make vm-shell                                # then, inside it:
sudo bash demo/screen/setup.sh               #   once

cd demo/voice && npm install
node speak-screen.mjs                        # the voice, and how long each line takes

bash demo/screen/record.sh long              # inside the VM: a take, about four minutes
bash demo/screen/record.sh short

node speak-screen.mjs mix long               # the finished video, subtitles and script
node speak-screen.mjs mix short
```

The mix step lists the longest stretches without words, so a line can be
lengthened where the typing outruns it, and it refuses a recording whose
beats no longer match the plan. Any change to the words needs a new take,
because the pacing follows them.
