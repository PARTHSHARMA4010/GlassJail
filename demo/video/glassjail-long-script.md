# The screen recording's narration — long

Each line with the moment it starts in the video. Read it over the silent copy,
or use it to check the voice-over that comes with it.

- `0:00` Hi! This is GlassJail, a tool I built that lets you see and control everything an AI coding agent does on your machine.
- `0:09` Here's the problem. Coding agents run commands on your machine, as you. So they can read your SSH keys and your credentials.
- `0:17` They can change any file, including a git hook that quietly runs the next time you commit. And they can talk to any server, without leaving a record.
- `0:27` Today you either put the agent in a container, which takes your tools away, or you write rules that nothing actually enforces.
- `0:34` GlassJail sits in between. The Linux kernel walls the agent in, anything new on the network waits for my answer, and everything it does gets recorded. It's one Go binary. No root, no container.
- `0:48` Let me show you.
- `0:50` First, a quick check of what my kernel supports.
- `0:53` Everything in this first list is enforced by the kernel itself. The rest, GlassJail decides, and then carries out itself. I'll come back to why that matters.
- `1:03` Here's my SSH key in a normal terminal. Any program I run, an agent included, can read it.
- `1:10` Now the same command, inside GlassJail.
- `1:15` Permission denied. The key just isn't inside the walls.
- `1:19` What about a secret in my environment, like a GitHub token? Let me count how many make it inside.
- `1:27` Zero matches. It doesn't get through either.
- `1:30` And here's a sneaky one: writing a git hook, inside my own project.
- `1:39` GlassJail refuses it, and tells me exactly why. The agent just sees an ordinary permission error.
- `1:46` Now, the part that took me longest to get right. When the kernel pauses a call, the file name is still sitting in the agent's memory.
- `1:54` If GlassJail checked that name and then let the kernel run the call, the kernel would read it a second time. And another thread could swap it in between.
- `2:03` I wrote a test for exactly that. This branch has my fix taken out.
- `2:10` One thread opens a file it's allowed to, while another keeps swapping the name to a protected one. Four hundred times.
- `2:17` And 35 of those opens landed on the protected file.
- `2:21` With the fix, GlassJail doesn't hand the call back. It performs it itself, on exactly what it checked.
- `2:28` All four races pass now: files, renames, connections and network messages.
- `2:34` Next, the network. This policy sends every connection through one door, a small proxy on my own machine.
- `2:41` GitHub is in the policy, because the git profile I picked allows it.
- `2:49` So it goes straight through.
- `2:51` But example.com isn't in my policy at all. So instead of failing, the request waits for my answer.
- `2:59` I'll open the dashboard from a second tab.
- `3:04` There's the request: which program is asking, and where it wants to go.
- `3:09` I can allow it once, for this session, or always, which writes the rule into my policy for me. Let's allow it always.
- `3:16` Done.
- `3:17` And back in the terminal, the request has gone through.
- `3:21` One more thing. Agents can tell GlassJail what they're doing, one tool call at a time. This little script stands in for a coding agent.
- `3:30` It also tried that git hook again, without ever mentioning it, and was refused.
- `3:35` Back in the dashboard, I'll refresh and pick that session.
- `3:40` Every action is labelled with the tool call it happened during.
- `3:44` And 7 of them happened during none at all. That's the number worth looking at.
- `3:49` Here's the git hook it tried to write, refused. And every address it reached.
- `3:53` Under the hood, it's about eleven thousand lines of Go with no third-party dependencies, and over seven thousand lines of tests that run against the real kernel.
- `4:03` It's open source on GitHub. Thanks for watching!
