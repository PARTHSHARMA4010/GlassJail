# GlassJail: Implementation Plan & Status

Living document: the detailed plan, current status, decisions, and open
issues. [PLAN.md](PLAN.md) holds the high-level design.

**Last updated:** 2026-12-04 · **Current milestone:** M2 (Walls), next up

## Status at a glance

| Milestone | Status | Summary |
|---|---|---|
| M0 Foundation | ✅ Done (2026-12-04) | Dev VM, CI, `doctor`, proofs of Landlock + seccomp notify |
| M1 Visibility | ✅ Done (2026-12-04) | `glassjail run` logs every program the command executes |
| M2 Walls | ⏭️ Next | Policy file, Landlock confinement, env scrubbing |
| M3 Doorman + network | ⏳ Planned | Egress proxy, approvals, `glassjail watch` |
| M4 Flight recorder | ⏳ Planned | SQLite event store, `sessions`, `report` |
| M5 Control room | ⏳ Planned | Web dashboard, HTML report |
| M6 Hardening | ⏳ Planned | Race-free emulation, fuzzing, benchmarks |
| M7 Intent vs reality | ⏳ Planned | Agent hook adapters, tool-call attribution |
| M8 v1.0 | ⏳ Planned | Docs, demo, signed releases |

## Verified environment

| Where | Kernel | Landlock | seccomp notify | Go |
|---|---|---|---|---|
| Dev VM (Ubuntu 26.04, arm64, Lima) | 7.0.0-38-generic | ABI 8 | ✅ | 1.26.8 |
| CI `ubuntu-24.04` (amd64) | 7.0.0-1020-azure | ABI 8 | ✅ | from `go.mod` |
| CI `ubuntu-24.04-arm` (arm64) | 7.0.0-1020-azure | ABI 8 | ✅ | from `go.mod` |

Kernel tests run in CI on both architectures (`GLASSJAIL_REQUIRE_KERNEL=1`
turns any skip into a failure).

## Decisions

| # | Decision | Why |
|---|---|---|
| D1 | Pure Go, no cgo; syscall wrappers live in-repo (`internal/sys`, `internal/seccomp`, `internal/landlock`) | One static binary; every kernel interaction is visible and reviewable |
| D2 | Launcher pattern: the supervisor re-executes its own binary, which applies restrictions on a locked OS thread and execs the target from that same thread | Go can't run code between fork and exec; seccomp and Landlock apply per thread, so no all-thread sync is needed |
| D3 | Listener handoff via `pidfd_getfd` | Passing the fd never depends on system calls the filter might intercept |
| D4 | Landlock is the security boundary; seccomp notify provides visibility and decisions. `Continue` is used only where Landlock still bounds the outcome; race-sensitive decisions get supervisor-side emulation (M6) | seccomp_unotify(2): notification alone is not a security mechanism, because arguments in memory can change after inspection |
| D5 | Seccomp programs are unit-tested with an in-repo classic-BPF interpreter | Filter logic is testable on any OS, without a kernel |
| D6 | Standard library only until a dependency is clearly needed | Small attack surface; see open issue I1 |
| D7 | `go 1.24` in `go.mod` | Builds with older toolchains, with no toolchain download |
| D8 | macOS development through a Lima VM template, with the checkout mounted at the same path | Disposable, reproducible Linux environment |
| D9 | Exit codes follow container conventions: 125 GlassJail failure, 126 not executable, 127 not found, 128+N killed by signal N | Familiar to scripts and CI |

## Milestones

### M0 Foundation ✅

- [x] Repository, README, design doc
- [x] Lima VM template, Makefile, development guide
- [x] `glassjail doctor`: Landlock ABI, seccomp notify, LSMs, Yama
- [x] seccomp: BPF filter builder, interpreter, unit tests (incl. x32 rejection, max-size jump offsets)
- [x] seccomp: install, listener, receive/continue/deny, target-memory reads, serve loop
- [x] End-to-end test: intercept `execve`, read path and argv, allow and deny
- [x] Landlock: ruleset, path rules, restrict-self; end-to-end read-confinement test
- [x] CI on amd64 + arm64
- [x] Post-milestone review: memory-read order per seccomp_unotify(2); `Serve` stop; CI fails instead of skipping

### M1 Visibility ✅

Goal: `glassjail run [-o events.jsonl] [-q] -- <command>` runs a command
under the doorman and logs every program it and its children execute.

- [x] Launcher (`internal/sandbox`): re-exec, fd protocol (fd 3 reports the listener, fd 4 releases the exec), exit codes per D9
- [x] Supervisor: start child, obtain listener, serve, stop when the main process exits, propagate exit status
- [x] Parent-death signal held on a locked thread (Go ties it to the starting thread)
- [x] Signals: forward SIGTERM/SIGHUP; SIGINT/SIGQUIT reach the child from the terminal
- [x] Exec events: path (`execve`/`execveat`), argv, cwd, parent PID, resolved path, missing-file attempts flagged
- [x] Output: readable lines on stderr (terminal-safe quoting); JSON Lines with `-o` (file mode 0600); `-q` silences stderr
- [x] CLI `run`
- [x] Unit tests: formatting/quoting, `/proc/<pid>/stat` parsing
- [x] Integration tests: events from a shell pipeline, relative-path resolution, exit-code and signal propagation, not found / not executable
- [x] Docs: README usage; this file updated

Acceptance (verified in the dev VM): the README example shows `sh`, `wc`, `git`
with the real exit status; SIGTERM to `glassjail` ends the command (exit 143,
no leftovers); `go build -a` of this repo records 137 executions (go, compile,
asm, link, git); CI green on both architectures.

Follow-ups: `execveat` is handled but has no dedicated test yet (it's rare in
practice; to be added with M2's launcher tests).

### M2 Walls

- [ ] Mask requested Landlock rights by the detected ABI (best effort, reported by `doctor`)
- [ ] Policy file (format: see I2): filesystem read / write / execute allowlists, network ports
- [ ] Filesystem: project read-write, toolchains read+execute, temp read-write, agent config dir
- [ ] Executable allowlist via `LANDLOCK_ACCESS_FS_EXECUTE`
- [ ] TCP connect/bind allowlist (ABI 4)
- [ ] Signal and abstract-socket scoping (ABI 6)
- [ ] Environment scrubbing (allowlist)
- [ ] Descriptor hygiene before exec
- [ ] Process-tree cleanup when the session ends (child subreaper)
- [ ] Tests: every rule type enforced end to end

### M3 Doorman + network

- [ ] Egress proxy (HTTP CONNECT and plain HTTP) on 127.0.0.1, random port; domain rules allow / ask / deny
- [ ] Proxy environment injected into the sandbox; direct connections outside the proxy denied
- [ ] Approval broker; control socket (UNIX, peer-credential check, unreachable from the sandbox)
- [ ] `glassjail watch` terminal control room; allow once / session / always; timeout means deny
- [ ] PTY passthrough for interactive agents

### M4 Flight recorder

- [ ] SQLite schema: sessions, processes, events, approvals; single writer, WAL
- [ ] `glassjail sessions`, `glassjail report`
- [ ] File-write events; protected paths inside the project

### M5 Control room (web)

- [ ] `glassjail ui`: loopback only, per-launch token, Host/Origin checks
- [ ] React + TypeScript dashboard: live feed, timeline, process tree, network view, approvals
- [ ] Self-contained HTML session report

### M6 Hardening

- [ ] Supervisor-side emulation for race-sensitive decisions
- [ ] Additional hard-blocked system calls
- [ ] Fuzz the policy parser; benchmarks on real workloads; security review

### M7 Intent vs reality

- [ ] Agent hook adapter (Claude Code first); tool-call spans
- [ ] Attribute kernel events to tool calls; flag unattributed activity
- [ ] `glassjail policy suggest` from recorded sessions

### M8 v1.0

- [ ] README, docs, demo recording
- [ ] Signed releases (GoReleaser), install instructions
- [ ] License

## Open issues

| # | Issue | Impact | Plan |
|---|---|---|---|
| I1 | Go module proxy unreachable from the current development network | Blocks third-party libraries | Standard library through M2; resolve before M3 (TUI) / M4 (SQLite) |
| I2 | Policy file format: YAML needs a library; JSON is stdlib-only | M2 | Decide at M2 start |
| I3 | Current kernels expose Landlock ABI 8: no pathname-UNIX-socket (ABI 9) or UDP (ABI 10) rules | Those protections are supervisor-enforced | Detect at runtime; enable automatically on newer kernels |
| I4 | Processes left running after the main command exits stay confined, but are not yet cleaned up | Stray background processes | M2 subreaper |
| I5 | License not chosen | Release | Decide before v1.0 |

## Log

- **2026-12-04:** Design doc and repository. M0 completed: dev VM, CI on
  both architectures, `doctor`, seccomp and Landlock proofs. Post-M0 review
  fixes (memory-read order, Serve stop, CI must not skip). Runbook created.
  M1 completed: `glassjail run` with exec events, JSON Lines output, exit
  status and signal propagation.
