# GlassJail

**See and control everything your AI coding agent does.**

GlassJail runs AI coding agents inside a kernel-enforced sandbox on Linux. Risky actions pause for your approval, and every command, file write, and network connection is recorded in a timeline you can inspect.

> 🚧 Early development. Design: [docs/PLAN.md](docs/PLAN.md) · Status: [docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md)

## What works today

**Run a command inside kernel-enforced walls.** It can work in its project, but your secrets are out of reach:

```console
$ glassjail run -- cat ~/.ssh/id_ed25519
glassjail: walls on: built-in default policy · Landlock ABI 8 · network unrestricted
glassjail: exec [28279] /usr/bin/cat /home/dev/.ssh/id_ed25519
cat: /home/dev/.ssh/id_ed25519: Permission denied

$ GITHUB_TOKEN=ghp_... glassjail run -q -- env | grep -c TOKEN
0
```

- **The walls** limit where the command may read, write, and run programs, and optionally which TCP ports it may use.
- **The policy** is a [JSON file](docs/POLICY.md) in your project. It is only used once you have approved its exact content, so the command can't loosen its own walls.
- **When the command ends,** any background processes it left running are stopped.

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
