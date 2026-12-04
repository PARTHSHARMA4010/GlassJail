# GlassJail: Design & Roadmap

> Status: design phase · Last updated 2026-12-04

## 1. What it is

GlassJail is a single Go binary that runs any AI coding agent inside a kernel-enforced sandbox. It asks before risky actions and records everything the agent does.

```bash
glassjail run -- claude
```

| Pillar | What it does | Built with |
|---|---|---|
| Walls | The agent can only touch the folders, programs, and network ports the policy grants | Linux Landlock (unprivileged, kernel-enforced) |
| Doorman | New network destinations, risky commands, and sensitive writes pause and ask: allow once / session / always / deny | seccomp user-notify + a local egress proxy |
| Flight recorder | Every command, file write, and connection is logged, viewable live, and exportable as a session report | SQLite + terminal control room + web dashboard |
| Intent vs reality | Links each OS-level event to the agent tool call that caused it | Agent hook adapters |

No root, no containers. Linux-only in v1.

## 2. Why another sandbox

Existing agent sandboxes are static cages: you write rules, and violations get blocked without a word. GlassJail adds three things they lack:

1. **Live human approval** for individual actions at the OS level
2. **A complete timeline** of what the agent actually did
3. **Correlation** between kernel-level events and the agent's stated intent

## 3. Design principles

- **Kernel walls first.** Anything that must hold even if GlassJail has a bug is enforced by Landlock.
- **Supervisor for judgment.** Context-aware and human-in-the-loop decisions run in the supervisor, which fails closed.
- **Least privilege by default.** Scrubbed environment, no inherited secrets, network only through the proxy.
- **Local and private.** The dashboard and proxy listen on 127.0.0.1 only, and sandboxed processes cannot reach the approval channel.
- **Honest limits.** Documentation separates kernel-guaranteed, supervisor-enforced, and out-of-scope behavior.
- **Graceful degradation.** `glassjail doctor` reports which protections the running kernel supports.

## 4. Architecture

```
glassjail run ──► Supervisor
                   ├─ policy engine (YAML)
                   ├─ doorman: seccomp notify loop
                   ├─ egress proxy (127.0.0.1)
                   ├─ approvals broker ──► `glassjail watch` (TUI) / `glassjail ui` (web)
                   ├─ recorder (SQLite)
                   └─ PTY passthrough
                        │
                   Sandbox: agent + all child processes
                   (Landlock + seccomp filter, inherited, irremovable)
```

Launch flow: the supervisor re-executes its own binary as a small launcher. The launcher applies Landlock and the seccomp filter, hands the notify handle back to the supervisor, then executes the agent.

## 5. Tech stack

- **Core:** Go, pure Go with no cgo, shipped as one static binary (`golang.org/x/sys/unix`, `golang.org/x/net/bpf`)
- **Storage:** SQLite via `modernc.org/sqlite`
- **CLI/TUI:** `cobra`, `bubbletea`
- **Dashboard:** React + TypeScript + Vite, embedded via `go:embed`
- **Dev on macOS:** Lima VM from the template in `dev/`
- **CI/Releases:** GitHub Actions + GoReleaser

## 6. Roadmap

Detailed tasks, current status, and decisions: [IMPLEMENTATION.md](IMPLEMENTATION.md).

| # | Milestone | Outcome |
|---|---|---|
| M0 | Foundation | Dev VM template, CI skeleton, proof-of-concept for Landlock + seccomp notify in pure Go |
| M1 | Visibility | `run` launches the agent and logs every command it executes |
| M2 | Walls | YAML policy, Landlock filesystem/exec rules, env scrubbing, `doctor` |
| M3 | Doorman + network | Egress proxy with domain rules, approval prompts in `glassjail watch` |
| M4 | Flight recorder | SQLite event store, `sessions`, `report` |
| M5 | Control room | Web dashboard: live feed, timeline, process tree, approvals, HTML report |
| M6 | Hardening | Robustness work, policy-parser fuzzing, benchmarks, security review |
| M7 | Intent vs reality | Agent hook adapters, event-to-tool-call attribution, `policy suggest` |
| M8 | v1.0 | Docs, demo, signed releases |

## 7. Testing

- Table-driven unit tests for the policy engine and filter generation
- Integration tests in a Linux VM confirming each policy rule is enforced
- Overhead benchmarks on real workloads (`npm ci`, `go build`)
- CI: `go vet`, `golangci-lint`, `go test -race`, `govulncheck`, frontend typecheck/build, plus a check that no listener binds beyond loopback
