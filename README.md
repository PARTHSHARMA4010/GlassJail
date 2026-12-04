# GlassJail

**See and control everything your AI coding agent does.**

GlassJail runs AI coding agents inside a kernel-enforced sandbox on Linux. Risky actions pause for your approval, and every command, file write, and network connection is recorded in a timeline you can inspect.

> 🚧 Early development. Design: [docs/PLAN.md](docs/PLAN.md) · Status: [docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md)

## What works today

**Watch every program a command runs**, including everything its children start:

```console
$ glassjail run -- sh -c 'echo hi | wc -c; git --version'
glassjail: exec [25251] /usr/bin/sh -c "echo hi | wc -c; git --version"
glassjail: exec [25260] /usr/bin/wc -c
3
glassjail: exec [25261] /usr/bin/git --version
git version 2.53.0
```

- `-o events.jsonl` also writes every event (path, argv, working directory, parent PID) as JSON Lines.
- `-q` hides the live output.
- The command's exit status is preserved.

**Check what your kernel supports:**

```console
$ glassjail doctor
```

## Build

```bash
go build -o bin/glassjail ./cmd/glassjail
```

Requires Linux with Landlock and seccomp user-notify. On macOS, see [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).
