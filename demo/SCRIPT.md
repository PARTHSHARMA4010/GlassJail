# Demo narration

Two versions, both driven by [player.html](player.html): the long one is the
walkthrough to send to an engineer or talk through in an interview, the
short one is for a feed. Every terminal frame in the player is output
captured from a real run by [capture.sh](capture.sh); the dashboard frames
are screenshots taken by [../web/scripts/shots.mjs](../web/scripts/shots.mjs)
against a live session.

Timings are what the player uses. Read the lines at an unhurried pace and
they land; the player waits for you rather than the other way round, because
each scene's length is set here.

---

## The long version — about eight minutes

### 1 · The problem (0:00)

> An AI coding agent runs shell commands on your machine, and it has exactly
> what you have.
>
> It can read your SSH private key.
>
> It can write a git hook — a file that runs the next time you commit, long
> after the agent has finished.
>
> And it can reach any host on the internet.
>
> The usual answers are a container, which takes your toolchain away, or a
> list of rules in a configuration file that nothing enforces at the moment
> it matters.

### 2 · What GlassJail is (0:42)

> GlassJail is one static Go binary. No root, no container, no daemon.
>
> It gives you three things: walls the kernel enforces, a doorman that asks
> you before anything new reaches the network, and a flight recorder of
> everything that happened.
>
> It starts by telling you what your own kernel can do.

### 3 · The walls (1:20)

> The walls are Landlock, a Linux feature any unprivileged process can use.
> Allowlist only. Inherited by every child process. And once installed it
> cannot be removed, not even by the process that installed it.
>
> So the agent can work in its project, and your SSH key simply is not there
> to be read. Your tokens are not in its environment either.
>
> And the build still works — because this is not a container. It is your own
> filesystem, with most of it taken away.

### 4 · What the kernel cannot say (2:15)

> There is one thing Landlock cannot express. Its rules only ever grant
> access, so there is no way to say: this directory, except that file.
>
> And a git hook lives inside the project the agent has to be able to write.
>
> So for those paths GlassJail uses the kernel's other interface: seccomp
> user-notification. The kernel pauses the system call and asks a supervisor
> process what to do about it.
>
> The agent gets a refusal with a reason, instead of a mysterious error.

### 5 · The hard part (3:05)

> This is the part that took longest to get right.
>
> When the kernel pauses a call, the path is a pointer into the agent's own
> memory. The supervisor reads it, and decides. And then, if the answer is
> yes, the kernel reads that memory again to carry the call out.
>
> Another thread can change it in between. The decision and the effect are
> two different events.
>
> So here is a test. One thread opens a file the policy allows, while another
> rewrites the path to one the policy refuses, four hundred times.
>
> With the old behaviour, *N* of those four hundred opens landed on the
> protected file.
>
> (The player reads *N* out of the captured test output, because a race is a
> race and the number moves from run to run. It was 32 in the recording.)
>
> The fix is to stop handing the call back to the kernel. GlassJail performs
> the operation itself: it opens the path it checked, with symbolic links
> refused, and installs the descriptor into the agent in one kernel
> operation. For a connection it borrows the agent's own socket and connects
> that socket itself.
>
> Now the same test passes every time. A refusal was always exact. An
> approval is exact too.

### 6 · The doorman (4:40)

> The network goes through one door: a proxy on loopback that serves only
> the process being sandboxed.
>
> A destination the policy allows passes through. One it denies is refused in
> milliseconds, and the reason is recorded.
>
> A program that ignores the proxy settings cannot get out anyway — the
> kernel allows that one port and no other.
>
> And anything the policy says nothing about waits for you. In a second
> terminal, or in a browser.

### 7 · The flight recorder (5:45)

> Every run is recorded: what ran, where it connected, how many bytes moved,
> what was refused and why.
>
> One file you can send to somebody, or the same page live on loopback.

### 8 · What it said against what it did (6:30)

> And the part I like most.
>
> If the agent announces its tool calls, every recorded action is labelled
> with the call it happened during. Which gives you the number that actually
> matters: how much happened that the agent never mentioned.
>
> Three calls announced. Six actions during none of them.
>
> An announcement is a claim, never a permission. A call that says it is
> reading a file is refused from writing to a git hook exactly as it would be
> in silence.

### 9 · How it is built (7:20)

> Eleven thousand lines of Go, and no third-party dependencies at all: the
> Landlock rules, the BPF filter, the egress proxy and the dashboard server
> are written against the kernel and the standard library directly.
>
> Seven thousand lines of tests that drive the real kernel interfaces on two
> architectures, and browser tests for the dashboard.
>
> Every decision, including the ones that turned out to be wrong, is written
> down in the repository.

---

## The short version — about three minutes

Scenes 1, 4, 5, 6, 8 and 9, cut down. The player serves it at
`player.html#short`.

### 1 · The problem (0:00)

> An AI coding agent runs shell commands with everything you have. It can
> read your SSH key, write a git hook that runs after it is gone, and reach
> any host on the internet.

### 2 · The walls (0:25)

> GlassJail is one static Go binary that puts kernel-enforced walls around
> it. The agent works in its project; your key is not there to be read.
>
> A git hook lives inside that project, though — and Landlock cannot say
> "this directory, except that file". So GlassJail watches the calls that
> change a file, and refuses that one with a reason.

### 3 · Why that is hard (1:00)

> The path it checks is a pointer into the agent's memory, and the kernel
> reads that memory again to carry the call out. Another thread can change it
> in between.
>
> In this test, *N* of four hundred opens used to land on the protected
> file. So GlassJail stopped handing the call back: it performs the
> operation itself, on the path it checked. Now none of them do.

### 4 · The doorman (1:45)

> The network goes through one door. Known destinations pass, denied ones are
> refused with a reason, and anything new waits for you — in a terminal or a
> browser.

### 5 · The record (2:15)

> Every run is recorded. And if the agent announces its tool calls, you get
> the number that matters: three calls announced, six actions during none of
> them.

### 6 · Close (2:40)

> Eleven thousand lines of Go, no dependencies, kernel tests on two
> architectures. Everything is on GitHub.
