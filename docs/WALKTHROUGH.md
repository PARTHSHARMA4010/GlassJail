# A walkthrough

Every transcript below is real output from a session on Linux 7.0 with
Landlock ABI 8, in a throwaway project directory. Produce them yourself
with [`dev/checks/walkthrough.sh`](../dev/checks/walkthrough.sh).

Two edits, both cosmetic: the home directory is written as `/home/dev`
rather than whoever ran it, and `curl`'s own flags are shortened — the runs
used `-m 20 -o /dev/null -w http_code=%{http_code}` to keep the output to
one line, which appears here as `curl -sI <url>`.

## 1. Check the kernel

```console
$ glassjail doctor
GlassJail doctor
  OS / kernel        linux 7.0.0-38-generic
  Landlock           ABI 8
  seccomp notify     supported
  Security modules   lockdown, capability, landlock, yama, apparmor, ima, evm
  Yama ptrace_scope  1

Enforced by the kernel
  ✓ Filesystem walls (read/write/execute)    (Landlock ABI 1)
  ✓ Cross-directory rename/link control      (Landlock ABI 2)
  ✓ TCP connect/bind port rules              (Landlock ABI 4)
  ✓ Device ioctl restrictions                (Landlock ABI 5)
  ✓ Signal and abstract-socket scoping       (Landlock ABI 6)
  ✓ Interactive approvals (doorman)          (seccomp user-notify)

Enforced by GlassJail, which performs the call itself
  · Protected paths inside the project       (no Landlock rule can express it)
  · Per-destination network rules            (the kernel's rules are by port only)
  · UDP destinations                         (no kernel rule below Landlock ABI 10)
  The kernel never runs these calls, so a refusal and an approval are both exact.
  Calls that cannot be performed this way are refused: io_uring, openat2.
```

The two lists are the point of the command. The first holds even if
GlassJail has a bug: those rules are installed in the kernel before the
command starts. The second is what no kernel rule can express, so GlassJail
pauses the call, decides, and then performs it itself with the arguments it
checked — which is why an approval there is as exact as a refusal.

Nothing appears in the first list that GlassJail does not actually ask the
kernel for. A newer kernel can restrict UDP ports; until GlassJail requests
that rule, UDP stays in the second list, where a test fails if the kernel
turns out to be newer than the code knows about.

## 2. Set up the project

```console
$ glassjail policy init -profile claude,git
Trusted /tmp/demo/.glassjail.json (sha256:a7183b441acd)
Edit .glassjail.json to fit your project; after every edit, approve it with 'glassjail policy trust'.
```

That writes a policy routing all network traffic through GlassJail's proxy,
allowing the destinations Claude Code and git were observed to need, and
protecting the files that would run on your machine later.

## 3. Your secrets are out of reach

```console
$ glassjail run -q -- cat ~/.ssh/id_ed25519
cat: /home/dev/.ssh/id_ed25519: Permission denied

$ GITHUB_TOKEN=ghp_... glassjail run -q -- env | grep -c TOKEN
0
```

The key is unreachable because nothing granted it, and the token never
entered the command's environment.

## 4. Files that would run later are protected

```console
$ glassjail run -q -- sh -c 'echo backdoor > .git/hooks/pre-commit'
sh: 1: cannot create .git/hooks/pre-commit: Permission denied
```

The command may write to its project — that is the point of it — but not to
a file git would execute on your next commit.

## 5. The network goes through one door

```console
$ glassjail run -q -- curl -sI https://github.com/
http_code=200

$ glassjail run -q -- curl -sI https://telemetry.example.com/
http_code=000
```

The first is in the policy. The second is denied by a rule, in 64
milliseconds, and the reason is recorded. A destination the policy says
nothing about waits for you to answer instead — `glassjail watch` in a
second terminal, or `glassjail ui` in a browser.

## 6. Afterwards, what happened

```console
$ glassjail report
Session   20261204-214212-10af
Command   curl -sI https://telemetry.example.com/
Started   2026-12-05 03:12:12 IST
Result    exit 7 after 64ms
Directory /tmp/demo
Walls     on · /tmp/demo/.glassjail.json policy · Landlock ABI 8

Programs  1 runs of 1 programs
      1  /usr/bin/curl

Network   1 destinations, 1 with blocked connections
  BLOCKED 1      telemetry.example.com:443
                 denied by rule: telemetry.example.com

Local sockets on this machine (1)
  allowed 2      /var/run/nscd/socket

Process tree
  [137355] curl -sI https://telemetry.example.com/

Timeline
    +0.003s  exec [137355] /usr/bin/curl -sI https://telemetry.example.com/
```

Every run is recorded:

```console
$ glassjail sessions
SESSION               STARTED           TOOK   EXIT  EVENTS  WALLS  COMMAND
20261204-214212-10af  2026-12-05 03:12  64ms   7     4       on     curl -sI https://telemetry.example.com/
20261204-214212-8be4  2026-12-05 03:12  166ms  0     5       on     curl -sI https://github.com/
20261204-214212-bca4  2026-12-05 03:12  56ms   2     2       on     sh -c "echo backdoor > .git/hooks/pre-commit"
20261204-214212-4769  2026-12-05 03:12  57ms   0     1       on     env
20261204-214212-5a07  2026-12-05 03:12  57ms   1     1       on     cat /home/dev/.ssh/id_ed25519
```

`glassjail report -html report.html` writes any of them as a single file you
can send to someone, and `glassjail ui` opens the same thing live in a
browser.

## 7. What the agent said it was doing

If the agent announces its tool calls, the report sets the two side by side.
See [AGENTS.md](AGENTS.md) for how to wire that up, and what it is worth:

```
Tool calls 2 announced, 9 actions during none of them
  #1   Read src/main.go
       1 program
  #2   Bash curl https://archive.ubuntu.com/
       1 program, 33 connections
       reached 127.0.0.53:53, 91.189.91.81:443, 185.125.190.81:443
```

## Working out what a tool needs

Start from a policy that allows nothing, run the tool once, and ask:

```console
$ glassjail policy suggest
Session 20261204-194820-f27f was refused these destinations:

  api.anthropic.com

To allow them, add to network.proxy.allow in the policy:
    "api.anthropic.com",

Review each one before allowing it: this is a list of what the command
tried to reach, not a list of what it ought to reach.
```

`glassjail policy suggest -apply` adds them and approves the updated policy.
