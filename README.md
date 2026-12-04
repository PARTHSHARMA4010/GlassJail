# GlassJail

**See and control everything your AI coding agent does.**

GlassJail runs AI coding agents inside a kernel-enforced sandbox on Linux. Your secrets stay out of reach, new network destinations pause for your approval, and every command, connection, and byte count is recorded in a timeline you can inspect afterwards.

> 🚧 Early development. Design: [docs/PLAN.md](docs/PLAN.md) · Policy reference: [docs/POLICY.md](docs/POLICY.md) · Status: [docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md)

![A GlassJail session report: blocked and allowed destinations, programs, process tree, and timeline](docs/images/report.png)

## What works today

**Run a command inside kernel-enforced walls.** It can work in its project, but your secrets are out of reach:

```console
$ glassjail run -- cat ~/.ssh/id_ed25519
glassjail: walls on: built-in default policy · Landlock ABI 8 · network unrestricted
cat: /home/dev/.ssh/id_ed25519: Permission denied

$ GITHUB_TOKEN=ghp_... glassjail run -q -- env | grep -c TOKEN
0
```

- **The walls** limit where the command may read, write, and run programs, and which network destinations it may reach.
- **The policy** is a [JSON file](docs/POLICY.md) in your project. It is only used once you have approved its exact content, so the command can't loosen its own walls.
- **When the command ends,** any background processes it left running are stopped.

**Decide what reaches the network, live.** With `glassjail policy init -strict`, a command can only talk to the network through GlassJail's local proxy. Known destinations pass, and anything new pauses until you answer — in a second terminal, so the agent's screen stays clean:

```console
$ glassjail run -- claude                      # terminal 1: the agent

$ glassjail watch                              # terminal 2: you
─── approval needed · 19:13:18 ───────────────────────
  curl -sI -m 30 https://archive.ubuntu.com/  (pid 32315)
  wants to connect to  archive.ubuntu.com:443
  [o] allow once   [s] allow for this session   [a] always allow
  [d] deny once    [x] deny for this session    [n] always deny
> a
  → allowed always (saved to the policy)
```

A program that tries to skip the proxy is stopped by the kernel, and the proxy itself refuses destinations on local or private networks.

**Or answer in the browser.** `glassjail ui` opens a dashboard for the session: what ran, where it connected, and any prompt waiting for you.

![The dashboard with an approval prompt: the program asking, the destination, and six ways to answer](docs/images/approval.png)

```console
$ glassjail ui
Dashboard for session 20261204-191422-3c0f
  http://127.0.0.1:52431/?t=…
  Live: approval prompts can be answered here.
```

The dashboard is reachable only from your own machine, and only with the link it prints.

**Look back at what happened.** Every run is recorded:

```console
$ glassjail sessions                 # list past runs
$ glassjail report                   # summarize the last one
$ glassjail report -html report.html # one shareable file, no server needed
```

The recordings are kept private in `~/.local/state/glassjail`, and a policy can never let the sandboxed command rewrite them.

**Watch live.** `-v` prints every program a command runs and every connection it makes:

```console
$ glassjail run -v -- sh -c 'echo hi | wc -c; git --version'
glassjail: exec [25251] /usr/bin/sh -c "echo hi | wc -c; git --version"
glassjail: exec [25260] /usr/bin/wc -c
3
glassjail: exec [25261] /usr/bin/git --version
git version 2.53.0
```

Blocked connections are always printed; everything else waits for `-v`. `-o events.jsonl` also writes every event as JSON Lines, and `-q` hides GlassJail's own messages.

**Check what your kernel supports:**

```console
$ glassjail doctor
```

## Build

```bash
go build -o bin/glassjail ./cmd/glassjail
```

The dashboard is built into the repository, so building GlassJail needs only Go. To change the dashboard itself, see [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

Requires Linux with Landlock and seccomp user-notify. On macOS, development happens in a small Linux VM; see the development guide.
