# The screen recording's narration — short

Each line with the moment it starts in the video. Read it over the silent copy,
or use it to check the voice-over that comes with it.

- `0:00` This is GlassJail, a sandbox I built for AI coding agents. It walls them in, asks me before anything new reaches the network, and records everything.
- `0:11` Coding agents run as you. They can read your keys, change any file, including a git hook that runs on your next commit, and reach any server.
- `0:20` Let me try to read my SSH key, from inside GlassJail.
- `0:26` Permission denied. The key isn't inside the walls.
- `0:30` Now a sneaky one: writing a git hook, in my own project.
- `0:37` Refused, and it tells me exactly why.
- `0:40` The hard part: the file name lives in the agent's memory, so it could change after GlassJail has checked it.
- `0:47` I wrote a test for exactly that. This branch has my fix taken out.
- `0:54` One thread opens a file it's allowed to, while another keeps swapping the name. Four hundred times.
- `1:02` 35 of those opens got through.
- `1:05` With the fix, GlassJail does the work itself, on exactly what it checked.
- `1:10` All four races pass.
- `1:12` Now the network. This strict policy sends every connection through one door.
- `1:18` example.com isn't in my policy, so instead of failing, the request waits for me.
- `1:26` I'll answer it from the dashboard.
- `1:32` Allow once, for this session, or always. I'll go with always.
- `1:38` And it's all on the record: where it connected, with my answer, and every program it ran.
- `1:43` That's GlassJail. It's open source on GitHub.
