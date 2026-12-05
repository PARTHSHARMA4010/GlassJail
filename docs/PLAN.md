# GlassJail: Design & Roadmap

> This is the design the project was built to. What was actually built,
> every decision and its reasoning, and the limitations that remain are in
> [IMPLEMENTATION.md](IMPLEMENTATION.md). Last updated 2026-12-05.

## 1. What it is

GlassJail is a single Go binary that runs any AI coding agent inside a kernel-enforced sandbox. It asks before risky actions and records everything the agent does.

```bash
glassjail run -- claude
```

| Pillar | What it does | Built with |
|---|---|---|
| Walls | The agent can only touch the folders, programs, and network ports the policy grants | Linux Landlock (unprivileged, kernel-enforced) |
| Doorman | A network destination the policy does not cover pauses and asks: allow once / session / always / deny. A write to a protected path is refused outright rather than asked about, and a program that runs is recorded, not gated. Whatever is allowed, the supervisor carries out itself (M9) | seccomp user-notify + a local egress proxy |
| Flight recorder | Every command, file change, and connection is logged, viewable live, and exportable as a session report | Append-only event log + terminal control room + web dashboard |
| Intent vs reality | Links each OS-level event to the agent tool call that caused it | Agent hook adapters |

No root, no containers. Linux-only in v1.

## 2. Why another sandbox

Existing agent sandboxes are static cages: you write rules, and violations get blocked without a word. GlassJail adds three things they lack:

1. **Live human approval** for individual actions at the OS level
2. **A complete timeline** of what the agent actually did
3. **Correlation** between kernel-level events and the agent's stated intent

## 3. Design principles

- **Kernel walls first.** Anything that must hold even if GlassJail has a bug is enforced by Landlock.
- **Supervisor for judgment, and for the work.** Context-aware and human-in-the-loop decisions run in the supervisor, which fails closed — and then performs the call itself, so that a decision read from a process's memory cannot be undone by rewriting that memory.
- **Least privilege by default.** Scrubbed environment, no inherited secrets. The default policy leaves the network alone; `policy init -strict` routes it all through the proxy.
- **Local and private.** The dashboard and proxy listen on 127.0.0.1 only, and sandboxed processes cannot reach the approval channel.
- **Honest limits.** Documentation separates kernel-guaranteed, supervisor-enforced, and out-of-scope behaviour, and `glassjail doctor` prints the same division for the kernel in front of it.
- **Graceful degradation.** `glassjail doctor` reports which protections the running kernel supports.

## 4. Architecture

```
glassjail run ──► Supervisor
                   ├─ policy engine (JSON)
                   ├─ doorman: seccomp notify loop
                   ├─ egress proxy (127.0.0.1)
                   ├─ approvals broker ──► `glassjail watch` (TUI) / `glassjail ui` (web)
                   └─ recorder (event log)
                        │
                   Sandbox: agent + all child processes
                   (Landlock + seccomp filter, inherited, irremovable)
```

Launch flow: the supervisor re-executes its own binary as a small launcher. The launcher applies Landlock and the seccomp filter, hands the notify handle back to the supervisor, then executes the agent.

## 5. Tech stack

As built, the Go side has **no third-party dependencies at all**: the
kernel interfaces, the BPF filter, the proxy, the sockets and the command
line are standard library and hand-written syscall wrappers. `go.mod` lists
nothing. That was not the original plan — the libraries below were — but the
development network blocked Go's module proxy, and writing the kernel
plumbing directly turned out to be clearer than wrapping it anyway.

- **Core:** Go, no cgo, one static binary. Syscall wrappers in `internal/sys`,
  `internal/seccomp`, `internal/landlock`
- **Storage:** an append-only event log per session
- **Command line:** the standard `flag` package
- **Dashboard:** React + TypeScript + Vite, built into the binary with `go:embed`
- **Dev on macOS:** Lima VM from the template in `dev/`
- **CI and releases:** GitHub Actions; releases build static binaries directly

## 6. Roadmap

Detailed tasks, current status, and decisions: [IMPLEMENTATION.md](IMPLEMENTATION.md).

| # | Milestone | Outcome |
|---|---|---|
| M0 | Foundation | Dev VM template, CI skeleton, proof-of-concept for Landlock + seccomp notify in pure Go |
| M1 | Visibility | `run` launches the agent and logs every command it executes |
| M2 | Walls | Policy file, Landlock filesystem/exec rules, env scrubbing, `doctor` |
| M3 | Doorman + network | Egress proxy with domain rules, approval prompts in `glassjail watch` |
| M4 | Flight recorder | Session event store, `sessions`, `report` |
| M5 | Control room | Web dashboard: live feed, timeline, process tree, approvals, HTML report |
| M6 | Hardening | Robustness work, policy-parser fuzzing, benchmarks, security review |
| M7 | Intent vs reality | Agent hook adapters, event-to-tool-call attribution, `policy suggest` |
| M8 | v1.0 | Docs, walkthrough, licence, releases |
| M9 | Enforcement | The supervisor performs the calls it allows, so an approval is as exact as a refusal; browser tests for the dashboard |

All nine are built. M9 was not in the original plan: the design had always
said that a decision made by watching a system call could not be a
boundary, because the kernel reads the arguments again out of memory the
process can rewrite — and the honest thing turned out to be to stop handing
those calls back to the kernel at all.

Two other things were decided differently along the way, for reasons
recorded in the runbook: the policy format is JSON rather than YAML (no
dependency, and strict decoding so a typo cannot weaken a policy), and the
recorder is an append-only event log rather than a database (it survives a
crash, and the reports group events anyway).

## 7. Testing

- Table-driven unit tests for the policy engine and filter generation
- Integration tests in a Linux VM confirming each policy rule is enforced
- Overhead benchmarks on real workloads (`npm ci`, `go build`)
- CI on `ubuntu-24.04`, amd64 and arm64: `gofmt`, `go vet`, `go test -race` with `GLASSJAIL_REQUIRE_KERNEL=1`, and a rebuild of the dashboard that fails if the committed output no longer matches its source. The frontend's own build typechecks it (`tsc --noEmit`), and a unit test pins that nothing binds beyond loopback
