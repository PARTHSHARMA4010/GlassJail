# GlassJail: Implementation Plan & Status

Living document: the detailed plan, current status, decisions, and open
issues. [PLAN.md](PLAN.md) holds the high-level design.

**Last updated:** 2026-12-04 · **Current milestone:** M5 (Control room), next up

## Status at a glance

| Milestone | Status | Summary |
|---|---|---|
| M0 Foundation | ✅ Done (2026-12-04) | Dev VM, CI, `doctor`, proofs of Landlock + seccomp notify |
| M1 Visibility | ✅ Done (2026-12-04) | `glassjail run` logs every program the command executes |
| M2 Walls | ✅ Done (2026-12-04) | Trusted JSON policy, Landlock confinement, env scrubbing, cleanup |
| M3 Doorman + network | ✅ Done (2026-12-04) | Egress proxy, per-destination rules, live approvals via `glassjail watch` |
| M4 Flight recorder | ✅ Done (2026-12-04, ahead of M3) | Session store, `sessions`, `report` |
| M5 Control room | ⏭️ Next | Web dashboard, HTML report |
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
| D10 | Policy format is JSON, decoded strictly (unknown fields are errors) | Standard library only; a typo can't silently weaken a policy |
| D11 | Policy files are trusted by content hash (direnv model). A changed policy, or a deleted trusted one, stops `run`. A policy may not grant write access to the trust store | The sandboxed command can write its project, including its policy |
| D12 | Network is unrestricted unless the policy has a `network` section | Landlock TCP rules are port-only (they can't single out loopback), so a default port list would break local test servers. Per-destination control is M3's proxy |
| D13 | When the main process exits, leftover processes get SIGTERM, then SIGKILL after 2 s. The supervisor is a child subreaper and detects the main process's exit with `waitid(WNOWAIT)` | A session must not outlive its command; `cmd.Wait` alone blocks while leftovers hold output pipes |
| D14 | The flight recorder is a directory per session: `session.json` (replaced atomically) plus an append-only `events.jsonl`, under `$XDG_STATE_HOME/glassjail/sessions`, mode 0700/0600 | Standard library only (I1); append-only logs survive crashes and are easy to inspect. A database can be added later if querying needs it |
| D15 | GlassJail's own state (trust list, recordings) is guarded: write access through a policy is refused, and read access to recordings triggers a warning | A confined command must not approve its own policy or rewrite its own record |
| D16 | Network control is a local HTTP proxy (CONNECT tunnels and plain HTTP) on 127.0.0.1. Landlock then allows TCP connections to the proxy's port only, plus any `connect` ports in the policy. Environment: `HTTP(S)_PROXY`, `NO_PROXY` | Landlock ABI 4 can only filter by port, so per-host rules need a proxy. A program that ignores the proxy fails closed in the kernel. No TLS interception: GlassJail sees hosts and byte counts, never content |
| D17 | Destination patterns are `host[:port]`; no port means 80 and 443. Deny beats allow beats the default (`ask` unless set). Wildcards never match IP addresses. The proxy resolves each name once, refuses loopback/private/link-local addresses unless `allow_private`, and dials the address it checked | Tight by default; a name that resolves to an internal address can't be used to reach internal services |
| D18 | Approvals travel over a private UNIX socket to `glassjail watch` in a second terminal. Peers need the per-session token (stored in the guarded session directory), must be the same user, and must not descend from the supervisor. Requests for one destination share a prompt; unanswered prompts are denied after `ask_timeout` | The agent owns the first terminal's screen. Landlock ABI 8 can't restrict UNIX socket connects, so the token and peer check do that job |
| D19 | "Always" answers add `host:port` to the policy file and re-trust it, but only if the file's digest still equals the one the session started with | Otherwise approving an answer would also approve edits the confined command made to its policy |
| D20 | The proxy requires its own per-session credential, carried in the proxy URL. It is separate from the watcher token | Other local users and processes can't borrow the proxy |
| D21 | `run` prints exec and connection lines only with `-v`; blocked connections always print | Interactive agents own the terminal; routine lines would corrupt their screen. Everything is recorded anyway |
| D22 | Control sockets with long paths are reached through `/proc/self/fd/N/` | The kernel limits socket paths to 107 bytes; deep home directories exceed that |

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

### M2 Walls ✅

- [x] Landlock rights sized to the detected ABI. A policy that restricts TCP on a kernel below ABI 4 fails closed
- [x] Policy file (`internal/policy`, D10): read / write / execute lists, optional TCP ports, env pass/set. [docs/POLICY.md](POLICY.md)
- [x] Built-in default: project + temp + tool caches writable, system dirs read+execute, rest of home invisible
- [x] Executable allowlist via `LANDLOCK_ACCESS_FS_EXECUTE`
- [x] TCP connect/bind allowlist (ABI 4)
- [x] Signal and abstract-socket scoping (ABI 6), always on when available
- [x] Environment scrubbing (allowlist), `GLASSJAIL=1` marker
- [x] Descriptor hygiene: `close_range(CLOSE_RANGE_CLOEXEC)` before exec
- [x] Leftover processes ended at session end (D13)
- [x] Trust model (D11): `policy init | trust | forget | show`
- [x] Launch plan sent over fd 5 (argv, env, walls)
- [x] Tests: read / write / execute / TCP / signal-scope enforcement, exact env, only fds 0-2, leftovers ended, `execveat` (M1 follow-up), policy parsing/resolution/trust/load, CLI glue

Acceptance (verified in the dev VM with the built-in policy):
- `cat ~/.ssh/...` → Permission denied
- writing to `~` → denied, and no file is created
- project work → fine
- `GITHUB_TOKEN` / `AWS_SECRET_ACCESS_KEY` → stripped
- `go build` and `git log` → work
- A sandboxed edit of `.glassjail.json` (adding `~`) → next run refuses; `policy show` reveals the change
- A sandboxed deletion of `.glassjail.json` → refused
- Running from `~` → refused, with an explanation

Review findings fixed before commit:
- `cmd.Wait` blocking on pipes held by leftovers (D13)
- Policy downgrade by deleting a trusted policy (`MissingError`)
- Unclear error when run from the home directory

### M3 Doorman + network ✅

- [x] Destination rules (`internal/hostrule`, D17) and the policy's `network.proxy` section; `policy init -strict` profile
- [x] Egress proxy (`internal/egress`, D16, D20): CONNECT and plain HTTP, credential, byte counts, private-address refusal, program attribution from `/proc` for prompts
- [x] Proxy environment injected; Landlock connect limited to the proxy port, so bypassing it fails in the kernel
- [x] Approval broker (`internal/approve`, D18): shared prompts, session decisions, timeout means deny
- [x] Control channel (`internal/control`, D18, D22): token, peer check, several watchers, live events
- [x] `glassjail watch`: once / session / always, deny variants; queued prompts announced
- [x] "Always" saved to the policy with the digest guard (D19)
- [x] Network events recorded; `report` shows destinations (blocked first), reasons, programs, bytes
- [x] `-v` flag (D21)
- [x] Terminal passthrough: no PTY layer needed. A real terminal inside the walls reports its size and `/dev/tty` works (checked with `script` in the VM)
- [x] Tests: rules, broker, proxy (tunnel, early bytes, plain HTTP, auth, ask flow, timeout, private addresses, malformed requests), control (auth, peers, several watchers, persistence, long paths), watch UI, policy saving, report; plus an end-to-end test that runs `glassjail run` with a proxy-only policy and checks allow, deny rule, default deny, missing credential, kernel-blocked bypass, scrubbed environment, and the recording

Acceptance (dev VM, real `curl`):
- `curl --noproxy '*' https://…` under the strict policy: exit 7, refused by the kernel
- `curl https://archive.ubuntu.com/` with no answer: denied after `ask_timeout`; report shows BLOCKED / "no answer in time"
- the same request with `glassjail watch` answering `a`: prompt names the program (`curl -sI -m 30 …`, pid), the request succeeds, and the rule is saved to the policy file

Review findings fixed before commit:
- **M2 bug:** the default policy couldn't read the system's DNS settings (`/etc/resolv.conf` points into `/run`), so no hostname resolved inside the walls. The default policy now reads `/run/systemd/resolve`, `/run/resolvconf`, and NetworkManager's resolver files (test added)
- UNIX socket paths over 107 bytes failed (D22)
- Client treated a connection reset as an error instead of "closed"
- A queued prompt wasn't announced while another was showing

Not done, moved: logging of connections that the kernel refuses (needs a connect interceptor, M6).

### M4 Flight recorder ✅

Built ahead of M3; it records whatever event kinds exist, so M3's network
events will flow into it unchanged.

- [x] Session store (`internal/record`, D14): start / record / finish, list newest first, find by "last", ID, or unique prefix; crash-incomplete sessions shown as such
- [x] Every `glassjail run` is recorded by default (`-no-record` to opt out); metadata includes policy source and digest, kernel, and Landlock ABI
- [x] `glassjail sessions`: table of past runs
- [x] `glassjail report [-json] [-all] [session]` (`internal/report`): program counts, process tree, timeline; missing-path lookups counted but hidden
- [x] Guarded state (D15)
- [x] Default policy narrowed from `~/.local` to `~/.local/bin` and `~/.local/lib`. `~/.local/share` holds desktop keyrings, and `~/.local/state` holds the recordings. A test pins 17 private locations as unreachable by default
- [x] Tests: store round trip, permissions, ordering, prefix lookup, path-like IDs rejected, report building and rendering, truncation, guarded-state refusals and warnings

Acceptance (dev VM): recorded `sh` pipeline and `go build` sessions; `sessions`
lists them newest first; `report` shows programs, tree, and timeline.

Review findings fixed before commit:
- Sessions started in the same second were ordered by their random ID suffix, so "last" could pick the wrong one. They are now sorted by exact start time
- Sub-second durations displayed as "0s"

Moved to after M3: file-write events and protected paths inside the project.
They depend on the doorman intercepting file operations.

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
| I1 | Go module proxy unreachable from the current development network | Blocks third-party libraries | Everything through M4 is standard library only. Resolve before M5 if the dashboard needs a Go dependency (the web UI itself is npm, built separately) |
| I2 | ~~Policy file format~~ | | Resolved: JSON (D10) |
| I3 | Current kernels expose Landlock ABI 8: no pathname-UNIX-socket (ABI 9) or UDP (ABI 10) rules | UDP, including DNS, is unrestricted, so the proxy is not a complete barrier against a determined program on these kernels. UNIX sockets (for example the Docker socket) are reachable if the path is | Documented in POLICY.md "Limits". Landlock rules switch on automatically on newer kernels. M6: intercept `connect`/`sendto` with seccomp notify |
| I4 | ~~Leftover processes~~ | | Resolved: D13 |
| I5 | License not chosen | Release | Decide before v1.0 |
| I6 | Landlock TCP rules are per port, for every host | Any port added to `connect` is open to every host, outside the proxy's rules | Strict policy opens none. Documented. Per-host direct connections would need a connect interceptor (M6) |
| I7 | GlassJail can't run inside another GlassJail session: the kernel allows one seccomp listener per process tree (verified: `EBUSY`) | Running GlassJail's own test suite under GlassJail | The launcher now explains the error. Documented limitation |
| I8 | Programs that ignore `HTTPS_PROXY` (SSH, database clients, some Node tools) can't reach the network under a proxy policy, and the kernel refuses silently | Confusing failures | By design; documented. M6: log refused connects so `report` can say what was blocked |
| I9 | Upstream corporate proxies aren't supported: the egress proxy dials destinations directly | Networks that require a proxy | Add an `upstream` option if needed |
| I10 | Real agent TUIs (Claude Code and others) haven't been run under a strict policy yet | Unknown startup destinations and proxy support in each agent | Test with real agents before the demo (M7/M8); document their required allow rules |
| I11 | Policy files written by an earlier version keep their old path lists (for example the DNS fix doesn't reach them) | Pre-release only | Documented in POLICY.md; consider a `policy upgrade` before v1.0 |

## Log

- **2026-12-04:** Design doc and repository. M0 completed: dev VM, CI on
  both architectures, `doctor`, seccomp and Landlock proofs. Post-M0 review
  fixes (memory-read order, Serve stop, CI must not skip). Runbook created.
  M1 completed: `glassjail run` with exec events, JSON Lines output, exit
  status and signal propagation. M2 completed: trusted JSON policies,
  Landlock walls (filesystem, exec, TCP, scoping), env scrubbing, descriptor
  hygiene, leftover cleanup, `policy` commands. M4 completed ahead of M3:
  session recording, `sessions`, `report`, guarded GlassJail state, narrower
  default policy. M3 completed: egress proxy with per-destination rules,
  live approvals through `glassjail watch`, network events in recordings and
  reports, strict policy profile, and a fix for DNS inside the default walls.
