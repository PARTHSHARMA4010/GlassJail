# Command reference

Every command and flag, with what it is for. `glassjail <command> -h` prints
the same thing from the binary.

A command that takes a session accepts a session ID, a unique prefix of one,
or `last` — which is the default, so `glassjail report` means the last run.

## run

```
glassjail run [flags] -- command [args...]
```

| Flag | What it does |
|---|---|
| `-policy file` | Use this policy. Default: the project's `.glassjail.json`, else the built-in one |
| `-project directory` | Where relative policy paths are resolved (default `.`) |
| `-v` | Print every program the command runs and every connection it makes |
| `-q` | Print none of GlassJail's own messages |
| `-o file` | Also write every event as JSON Lines to `file` (mode 0600: events carry command lines) |
| `-no-walls` | Observe without confining. No policy is loaded, so this records the programs that run and nothing else — no connections, no file changes — and the channels that bypass watching are left alone |
| `-no-record` | Do not record the session. A policy whose proxy default is "ask" refuses to start this way, because an approval has nowhere to be recorded |
| `-no-tool-calls` | Accept no tool-call announcements from the command |

Every run ends with the line `session <id> recorded (<n> events)` unless
`-q` or `-no-record` is given.

## watch

```
glassjail watch [flags] [session]
```

Answers approval prompts for a running session, in a second terminal. With
no argument it connects to the newest running session that uses the egress
proxy. `-v` also shows programs and connections as they happen.

It stops when its input ends, so Ctrl-D leaves the session running. Feeding
it answers from a script therefore means keeping its input open:
`(sleep 2; echo o; sleep 60) | glassjail watch`.

## ui

```
glassjail ui [flags] [session]
```

Prints a link to a dashboard for the session and serves it until Ctrl-C.
With no argument it picks the running session, else the most recent one.

| Flag | What it does |
|---|---|
| `-open` | Also ask the desktop to open the link. Without it, the link is only printed |
| `-port port` | Listen on this port of 127.0.0.1 (0: pick a free one) |

The server listens on loopback only, and the link carries a key for that
run. See [POLICY.md](POLICY.md#approvals).

## sessions

```
glassjail sessions [-n n]
```

Lists recorded sessions, newest first; `-n 0` lists all of them (default
20).

## report

```
glassjail report [flags] [session]
```

| Flag | What it does |
|---|---|
| `-all` | Do not shorten the program list, process tree, or timeline |
| `-json` | Print the summary as JSON |
| `-html file` | Write a self-contained HTML report (`-` for standard output), mode 0600 |

## tool-call

```
glassjail tool-call start -tool NAME [-detail TEXT] [-id ID]
glassjail tool-call end [-id ID]
```

Run from inside a session, so the recorded activity can be set beside what
the agent said it was doing. See [AGENTS.md](AGENTS.md).

| Flag | What it does |
|---|---|
| `-tool name` | The tool's name, such as `Bash` or `Read` |
| `-detail text` | What it was asked to do, in short |
| `-id identifier` | Pairs a start with its end, for calls that nest |
| `-stdin` | Read the announcement as JSON from standard input, for an agent's hook |
| `-socket path` | The session's announcement socket. Default: `$GLASSJAIL_TOOL_SOCKET`, which the session sets |

## policy

```
glassjail policy init  [-strict] [-profile names] [-project dir]
glassjail policy profiles
glassjail policy suggest [-apply] [session]
glassjail policy upgrade [-apply] [file]
glassjail policy trust [file]
glassjail policy forget [file]
glassjail policy show  [-policy file] [-project dir]
```

| Command | What it does |
|---|---|
| `init` | Write a policy to `<dir>/.glassjail.json` and approve it. `-strict` routes all network traffic through the egress proxy and asks about unknown destinations; `-profile claude,git` adds what those tools need (and implies `-strict`) |
| `profiles` | List the known tool profiles, what each grants, and how it was checked |
| `suggest` | List the destinations a session was refused, as rules you could add. `-apply` adds them and approves the result |
| `upgrade` | List the entries later versions put in the built-in policy, which an older file lacks. `-apply` adds them and approves the result |
| `trust` | Approve a policy file's current content, after editing it |
| `forget` | Withdraw approval, for example after deleting a policy on purpose |
| `show` | Show what a policy allows on this machine, whether it is trusted, and what this kernel enforces |

## doctor

```
glassjail doctor
```

Reports the kernel, the Landlock ABI, which protections this machine
enforces itself, and which decisions GlassJail makes and carries out on its
own because no kernel rule can express them. Exits non-zero when the core
protections are missing.

## version

```
glassjail version
```

Prints the release, or `dev (<commit>)` for a build from source.

## Environment

| Variable | Meaning |
|---|---|
| `GLASSJAIL=1` | Set for the confined command, so a program can tell it is sandboxed |
| `GLASSJAIL_TOOL_SOCKET` | Set for the confined command: where to announce tool calls |
| `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` (and lower-case forms) | Set for the confined command when the policy has a `network.proxy` section. `NO_PROXY` is `localhost,127.0.0.1,::1` |
| `GLASSJAIL_REQUIRE_KERNEL=1` | For the test suite: fail kernel-dependent tests instead of skipping them |
