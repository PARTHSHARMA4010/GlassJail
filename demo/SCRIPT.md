# Demo narration

Generated from [story.mjs](story.mjs) by `demo/voice/speak.mjs`; edit the story, not this file.
Times are where each line starts in the finished video.

## The full walkthrough — 6:47

### 0:00 Welcome

- `0:01` Welcome. This video walks you through GlassJail from start to finish: the problem, how it works, and a live demo.

### 0:09 1 · The problem

- `0:10` AI coding agents now run commands on your machine all day. They install packages, run tests, and edit your files.
- `0:18` To do that, they run as you. Whatever you can read, they can read.
- `0:22` Whatever you can change, they can change, including files that run later, like a git hook that runs on your next commit.
- `0:30` And they can reach any address on the internet, with no record of where they went.

### 0:35 2 · What happens today

- `0:36` Here is an ordinary terminal, which is exactly what an agent gets.
- `0:41` It can read your private SSH key.
- `0:44` And it can write a git hook.
- `0:46` Nothing stops it, and nothing records that it happened.
- `0:49` Today the choice is a container, which takes your tools away, or a list of rules that nothing enforces.

### 0:56 3 · The idea

- `0:57` GlassJail is one small program that runs your agent for you. No root access, no container, nothing running in the background.
- `1:06` One: walls. The Linux kernel itself limits where the agent can read, write, and run programs.
- `1:13` Two: it asks. A network address the agent has never used waits until you say yes.
- `1:19` Three: it records every program, connection and file change, with the reason for each decision.
- `1:25` And four: it compares what the agent said it was doing with what actually happened.

### 1:31 4 · Your kernel

- `1:32` It starts by checking what your kernel can do.
- `1:35` These protections are enforced by the kernel itself, so they hold even if GlassJail has a bug.
- `1:41` These are decisions no kernel rule can express. GlassJail makes them, and then carries them out itself.

### 1:48 5 · The walls

- `1:49` Now the same agent, inside GlassJail. First, the private key.
- `1:54` Permission denied. The key is not inside the walls, so it cannot be read.
- `1:59` Secrets in your environment don't reach it either.
- `2:02` Zero matches for the token.
- `2:04` And the build still works, because this is your own machine with most of it taken away, not a container.

### 2:11 6 · Files that run later

- `2:12` There is one gap. The kernel's rules only ever grant access. They cannot say: this folder, except that one file.
- `2:20` And a git hook lives inside the project, which the agent has to be able to edit.
- `2:25` So for those paths, GlassJail uses a second kernel feature: the kernel pauses the call and asks GlassJail first.

### 2:34 6 · Files that run later

- `2:35` Watch the agent try to write the hook.
- `2:37` GlassJail refuses it, and says exactly why: the policy protects the hooks folder.
- `2:43` The agent sees an ordinary permission error. You see the reason, and so does the record.

### 2:50 7 · The hard part

- `2:51` This next part took the longest to get right.
- `2:53` When the kernel pauses a call, the file name is still sitting in the agent's memory.
- `2:58` GlassJail reads it, and decides.
- `3:01` But if GlassJail then handed the call back, the kernel would read that memory a second time.
- `3:07` A program could change the name in between, and the decision and the action would be about two different files.

### 3:14 7 · The hard part

- `3:15` Here is a test of exactly that. One thread opens a file the policy allows, while another keeps changing the name to a protected one, four hundred times.
- `3:25` With the old approach, 32 of those four hundred opens landed on the protected file.

### 3:31 7 · The hard part

- `3:32` So GlassJail stopped handing the call back. It opens the file it checked, itself, and hands the agent the result.
- `3:40` For a network connection, it connects the agent's own socket to the address it checked.
- `3:45` The kernel never runs the call, so there is nothing left to change.

### 3:50 7 · The hard part

- `3:51` Now the same tests pass every time, for files, renames, connections and network messages.
- `3:57` A refusal was always exact. Now an approval is exact too.

### 4:02 8 · The doorman

- `4:03` Next, the network. With a strict policy, every connection goes through one door: a small proxy on your own machine.
- `4:11` An allowed address goes straight through.
- `4:13` A denied one is refused in milliseconds, and the reason is written down.
- `4:18` And a program that tries to go around the proxy can't. The kernel only lets it reach the proxy's port.

### 4:25 9 · Live approval

- `4:26` An address the policy has never seen waits for you. Here it is, live, in the dashboard.
- `4:32` Which program is asking, and where it wants to go.
- `4:35` You can allow it once, for this session, or always, which writes the rule into the policy for you.
- `4:41` Let's allow it once.
- `4:44` The connection goes through, and the decision is recorded with everything else.

### 4:50 10 · The flight recorder

- `4:51` Every session is recorded. Here is a complete agent session from earlier.
- `4:55` At the top: how it ended, how long it ran, and how many connections were blocked.
- `5:01` The files panel shows the git hook it was refused, and why.
- `5:05` The network panel lists every address, with the bytes sent and received.
- `5:09` And the timeline shows every program it ran, in order.

### 5:13 11 · Said versus did

- `5:14` Agents can also tell GlassJail what they're doing, one tool call at a time.
- `5:19` Every action is then labelled with the call it happened during.
- `5:23` Which gives you the number that matters: six actions happened during no announced call at all.
- `5:29` And an announcement never grants anything. A call that says it's reading a file is still refused if it writes to a git hook.

### 5:37 12 · How it's built

- `5:38` GlassJail is written in Go, with no third-party dependencies at all.
- `5:43` The kernel interfaces, the filter, the proxy and the dashboard server are built directly on the standard library.
- `5:50` Over seven thousand lines of tests run against the real kernel, on two processor architectures, plus browser tests for the dashboard.
- `5:59` And every design decision, including the ones that turned out to be wrong, is written down in the repository.

### 6:06 13 · Questions you'll get

- `6:07` A few questions you're likely to get.
- `6:10` Isn't this just a container? No. It uses your own tools and files, with most of the machine taken away.
- `6:17` What if GlassJail has a bug? The walls are kernel rules, set before the agent starts, so they hold anyway.
- `6:24` Can a program change a file name after the check? No. GlassJail acts on exactly what it checked.
- `6:31` And does it read your traffic? No. It sees where connections go and how much data moves, never what's inside.

### 6:38 Thank you

- `6:39` That's GlassJail. See and control everything your AI coding agent does. It's all on GitHub.

## The short cut — 2:10

### 0:00 Welcome

- `0:01` This is GlassJail: kernel walls, live approvals, and a complete record, for AI coding agents.

### 0:08 1 · The problem

- `0:09` Coding agents run commands as you. Whatever you can read, they can read.
- `0:14` Whatever you can change, they can change, including a git hook that runs on your next commit.
- `0:20` And they can reach anything on the internet, with no record of where they went.
- `0:25` Today the choice is a container, which takes your tools away, or rules that nothing enforces.

### 0:31 2 · The idea

- `0:32` GlassJail is one small program that runs your agent for you. No root, no container.
- `0:38` The kernel walls it in, a new address waits for your answer, everything is recorded, and what it said is compared with what it did.

### 0:47 3 · The walls

- `0:48` Inside GlassJail, the private key is out of reach.
- `0:52` And the git hook is refused, with the reason recorded.

### 0:56 4 · The hard part

- `0:57` The hard part: the file name lives in the agent's memory.
- `1:00` If GlassJail handed the call back, the kernel would read it a second time, and a program could change it in between.

### 1:08 4 · The hard part

- `1:09` In this test, 32 of four hundred opens landed on the protected file.

### 1:15 5 · The fix

- `1:16` So GlassJail does the work itself, on exactly what it checked. Now the tests pass every time.

### 1:23 6 · The doorman

- `1:24` With a strict policy, the network has one door. An allowed address goes straight through.
- `1:30` A denied one is refused, with the reason written down.

### 1:34 7 · Live approval

- `1:35` An address the policy has never seen waits for you in the dashboard.
- `1:39` Allow it once, for the session, or always.
- `1:44` It goes through, and the answer is recorded.

### 1:47 8 · Said versus did

- `1:48` And every action is labelled with the tool call the agent announced.
- `1:52` Here, six happened during none of them.

### 1:55 9 · How it's built

- `1:56` It's written in Go with no third-party dependencies, and tested against the real kernel on two processor architectures.

### 2:05 Thank you

- `2:06` That's GlassJail. It's all on GitHub.
