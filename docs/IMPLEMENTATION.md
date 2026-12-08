# GlassJail: Implementation Plan & Status

Living document: the detailed plan, current status, decisions, and open
issues. [PLAN.md](PLAN.md) holds the high-level design.

**Last updated:** 2026-12-05 · **Current milestone:** none; v0.2.0 released

## Status at a glance

| Milestone | Status | Summary |
|---|---|---|
| M0 Foundation | ✅ Done (2026-12-04) | Dev VM, CI, `doctor`, proofs of Landlock + seccomp notify |
| M1 Visibility | ✅ Done (2026-12-04) | `glassjail run` logs every program the command executes |
| M2 Walls | ✅ Done (2026-12-04) | Trusted JSON policy, Landlock confinement, env scrubbing, cleanup |
| M3 Doorman + network | ✅ Done (2026-12-04) | Egress proxy, per-destination rules, live approvals via `glassjail watch` |
| M4 Flight recorder | ✅ Done (2026-12-04, ahead of M3) | Session store, `sessions`, `report` |
| M5 Control room | ✅ Done (2026-12-05) | Web dashboard, live approvals in the browser, shareable HTML report |
| M6 Hardening | ✅ Done (2026-12-05) | Connection and file interception, profiles, `policy suggest`, io_uring closed, fuzzing, benchmarks, security review |
| M7 Intent vs reality | ✅ Done (2026-12-05) | Tool-call announcements, attribution, unannounced-activity reporting |
| M8 v1.0 | ✅ Done (2026-12-05) | Licence, version stamping, release workflow, walkthrough, command reference, audit and its eleven fixes, v0.1.0 published |
| M9 Enforcement | ✅ Done (2026-12-05) | The supervisor performs the calls it allows, so an approval is as exact as a refusal (I6, I16); browser tests for the dashboard (I12, I13) |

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
| D4 | Landlock is the security boundary; seccomp notify provides visibility and decisions. `Continue` is used only where Landlock still bounds the outcome, and the supervisor performs the call wherever its own decision is what stands between the command and the thing (M9, D57) | seccomp_unotify(2): notification alone is not a security mechanism, because arguments in memory can change after inspection |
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
| D23 | One dashboard codebase (React + TypeScript, Vite) serves two modes: `glassjail ui` over loopback, and a single-file report with the script, styles, and data inlined. The page keeps a `/*GLASSJAIL_DATA*/null` placeholder the report replaces | A shareable report and a live dashboard would otherwise drift apart. A saved report needs no server, so it can be attached to a review or an incident note |
| D24 | The built dashboard (`internal/ui/dist`) is committed, and CI fails if it does not match `web/` | Building GlassJail needs only Go, so `go install` yields a working binary |
| D25 | The dashboard binds 127.0.0.1 only and requires a per-run key: the link carries it once, then a strict same-site HttpOnly cookie authenticates the page's own script, stylesheet, and event stream. Requests must also carry a loopback `Host`, and POSTs a same-origin `Origin` | A browser cannot add a header to subresource or EventSource requests, so a header-only scheme left the page blank. The Host check stops a public page that resolves a name to 127.0.0.1 from reaching the session |
| D26 | The page's content-security policy allows nothing by default and lists the digest of the page's own inline script instead of permitting inline scripts | The one inline script is the data placeholder; a digest keeps the policy strict |
| D27 | Live updates drive the prompts immediately, and the grouped panels refresh from the server shortly after any activity | The server already groups destinations and builds the process tree; repeating that in the browser would be a second implementation to keep in step |
| D28 | The dashboard's own files are served with content types from a table in the binary | The machine's MIME database varies; a stylesheet served as `text/plain` is refused by browsers |
| D29 | Intercepted calls are decided on their own goroutines, capped at 64 at once | A decision can wait on a person; handling them one at a time would freeze the rest of the sandbox |
| D30 | `connect(2)` is intercepted when a connection watcher is set, so connections a process opens itself are recorded and decided. Refusals are exact; an approval lets the call continue under the kernel's own rules, and is a statement about what was asked for rather than a guarantee of where the connection ends up (the address lives in the calling process's memory). The walls remain the boundary | Without this, a connection the kernel refused failed inside the command with no explanation — the single worst piece of behaviour the tool had |
| D31 | The protocol of an intercepted socket is not reported | Borrowing the target's descriptor to ask the kernel worked only some of the time, so the same destination appeared with and without it. The destination and port already say what matters |
| D32 | The egress proxy has no password. It identifies the process behind each connection and serves only processes inside the sandbox; a caller it cannot identify is served and that is recorded | **npm does not send proxy credentials** — found by running it — and a password protected little, since a process outside the sandbox already has the network. Identity needs no client support and is tighter |
| D33 | Connections through the proxy and connections opened directly are counted separately in reports, even to the same destination | They say different things about what the command did, and merging them made the record ambiguous |
| D34 | Tool profiles (`policy init -profile`) contain only what the tool was observed to ask for, each with a note saying what was run to check it. Nothing is included on the strength of documentation | A profile that is wrong is worse than no profile: it either breaks the tool or grants more than needed |
| D35 | `policy suggest` reads a session's refusals and offers them as rules, with `-apply` to add them | The general answer to "what does this tool need?" for anything without a profile, and it is evidence rather than guesswork |
| D36 | The kernel filter can test a system call's arguments, not just its number. File opens are intercepted only when their flags mean a change | Without it, every file a build reads would round-trip to the supervisor. With it, watching file changes costs about 5% on a full rebuild instead of being unusable |
| D37 | `filesystem.protect` names paths that may not change even inside a writable directory, enforced by intercepting the calls that change a file: open-for-write, create, delete, rename, link, truncate, and mkdir, on both the legacy and the directory-descriptor forms | Landlock rules only grant access, so the walls cannot express "this directory, except that file" — and files such as git hooks or `.envrc` run on the user's machine later, outside the sandbox |
| D38 | Paths are resolved through symbolic links before being matched against the protected list | Otherwise a link planted next to a protected file would be a way around it |
| D39 | The syscall-number table is checked against the running kernel by a test that calls each one and requires something other than ENOSYS | The numbers differ per architecture and are easy to get wrong; CI then verifies both |
| D40 | Refused file operations are always recorded; allowed changes are recorded up to 20,000 per session, then counted. Reports list refusals in full and summarise allowed changes by directory | A build changes tens of thousands of files, and that list is not worth its size, while every refusal is |
| D41 | While anything is watched, the three `io_uring` calls are refused with ENOSYS | io_uring carries out file and network work without it passing through a seccomp filter, so everything that works by watching calls could be walked around by asking io_uring instead. ENOSYS is what libraries check for before falling back to ordinary calls, so refusing with it breaks nothing |
| D42 | `policy upgrade` lists the entries later versions added to the built-in policy and adds them on request, leaving everything else in the file alone | A policy file keeps whatever it was created with, so one written before the name-lookup fix or protected paths quietly lacks them |
| D43 | Datagram sends (`sendto`, `sendmsg`, `sendmmsg`) are watched alongside `connect`, and their destinations go through the same decision. `sendto` is narrowed in the kernel to calls that carry a destination | Watching `connect` alone left name lookups as a way out, since a datagram carries its own destination. Measured first: a session makes a handful of these against hundreds of file opens, so the cost is nil |
| D44 | `Build` refuses a trap that names bits to test without the test that reads them | That exact mistake shipped: the file traps kept their mask but lost the test when the test field was added, so every file open was intercepted and loading a shared library failed. The check turns that class of error into a build failure |
| D45 | A trap's own decision function re-checks what the kernel filter was supposed to narrow (a read-only open is allowed outright) | A filter mistake then costs speed rather than breaking every program that loads a library |
| D46 | The proxy refuses to connect to itself | A request aimed at the proxy would loop, each round consuming another pair of connections |
| D47 | An agent announces its tool calls over a datagram socket of their own, whose address the session puts in `GLASSJAIL_TOOL_SOCKET` and whose directory the walls grant | The approval channel deliberately refuses callers inside the sandbox, so announcements need a separate channel with a separate purpose: it accepts claims rather than granting anything. Datagrams arrive whole, never block the agent, and cannot be rewritten afterwards |
| D48 | Announcements grant nothing. Every action is decided exactly as it would be in silence; a call's label only marks the record | A confined command can say anything. The feature's worth comes from comparing claims against the record, which requires the record to be independent of the claims |
| D49 | Events carry the tool call that was open when they happened; the rest are counted as unannounced | The number worth looking at is how much happened the agent never mentioned, which only exists if attribution is per-event |
| D57 | A decision GlassJail makes about a path or an address is carried out by the supervisor, which performs the call itself and answers with the result | The kernel reads those arguments a second time, out of memory the process can rewrite in between, so an approval it ran was a statement about what was asked for rather than about what happened. Measured in one run with the fix removed: 8 of 400 opens and 23 of 800 renames landed on a refused path, and 27 of 400 connections and 22 of 400 datagrams reached a refused address. The figures move from run to run, as a race does; they are now zero |
| D58 | An allowed open is performed with openat2 and RESOLVE_NO_SYMLINKS on the already-resolved path, and the descriptor is handed over with SECCOMP_IOCTL_NOTIF_ADDFD | Resolving the path again would let a component be replaced by a symbolic link after the check. Installing the descriptor and answering the call is one kernel operation, so there is no moment where one has happened without the other |
| D59 | Other file operations are performed against a descriptor for the directory the policy saw, by the name within it | unlink, rename, link, symlink, mkdir and truncate have no descriptor to return, so the directory is what gets pinned. `rmdir` joined the watched calls at the same time: on amd64 it was missing, so a protected directory could be removed unseen |
| D60 | Enforcement happens only where the policy actually chooses — `ConnectVerdict.Pin` | With no network section there is nothing to enforce, and performing every connection would change signal behaviour and cost a slot for no benefit. The proxy's own port is pinned even though it is GlassJail's own channel, because the kernel's port rule is by port only and would otherwise allow that port on another host |
| D61 | A datagram the policy restricts is sent by the supervisor; one carrying ancillary data, or a multi-message send, is refused instead | A descriptor in ancillary data cannot be copied between processes, and `sendmmsg` writes a result per message back into the caller's memory. Refusing is honest; an approval that cannot be enforced is not |
| D62 | A borrowed descriptor is looked up through the thread's process when the thread itself has no pidfd | A notification names the thread that made the call, and `pidfd_open` takes a thread-group leader. curl resolves names on a thread of its own, so every lookup it made was refused until this existed. The descriptor's identity is compared between thread and process first, in case a thread was given a table of its own |
| D63 | The dashboard is tested in a real browser, against both the live server and a saved report | Every fault it has had was a browser fault invisible to Go: a page that threw on `sessionStorage` from a file, a script that ran before its mount point existed, a stylesheet served as plain text, a policy that refused the page's own inline script. The test reproduces the last of those when the fix is removed |
| D65 | `tool-call start` waits for the session to say the call is open before it returns | Attribution is the whole point of the feature, and the announcement travelled on a datagram socket with nobody waiting for it: a program the agent started immediately afterwards could be recorded before the call was open, and counted as activity during no call at all. The release build caught it as a flaky test on a slower machine. A session that does not answer within two seconds is not worth holding an agent up for, so the announcement is then treated as sent |
| D64 | Landlock rights newer than this package knows about are not guessed at; a test fails when the kernel has them | The numbers and semantics of a right that cannot be tested here would be a guess, and a wrong bit in a ruleset is worse than a documented gap. `KnownABI` plus a failing test turns an invisible gap into a loud one |
| D66 | Watchers are told a session has ended only after its record is final: the proxy stops, the record closes, then the farewell goes out | A watcher looks the session up the moment it hears, as the dashboard does. With the farewell first, a session that had exited showed as incomplete until the page was reloaded. Found while recording the demo |
| D67 | Connections through the proxy carry the tool call they were asked for during, and every recording says which format it is in | D49 attributed programs, direct connections and file changes, but not the proxy's decisions — and under a strict policy that is where the traffic is, so a call that fetched a page listed only a local name-service socket. A recording made before this has proxy decisions without a call; counting them all as unannounced would be a false alarm, so a report leaves them out of the comparison for any recording below format 2 |
| D51 | Policy paths are resolved through symbolic links once, at setup, before anything compares them | The kernel resolves the path an operation names before GlassJail sees it. Comparing it against an unresolved policy path refused every change in a project reached through a link (a home directory on another disk, a dotfiles layout), and let a `protect` entry quietly not apply |
| D52 | `openat2` is refused with ENOSYS while files are watched, as io_uring already was | It is the one call whose open flags live in memory rather than a register, and the kernel reads that memory again when the call continues: a decision made from flags that said "read only" was not sound. Its callers fall back to `openat`, whose flags the kernel tests itself |
| D53 | The egress proxy refuses a caller it cannot identify, instead of serving it | The proxy has no password because npm and others do not send one; identification is what replaces it. A check that treats "cannot tell" as yes is not a check — any other process on the machine could use the sandbox's egress and raise prompts |
| D54 | A prompt is withdrawn when every program waiting for it has given up | It otherwise stayed on screen until it timed out, and the next request for the same destination joined it and inherited the remains of its timer — so a fresh connection could be refused "no answer in time" seconds after the question appeared |
| D55 | The record is closed only after the proxy and the announcement socket have stopped, and a late event is counted rather than written to a closed file | A tunnel reports its byte counts when it ends, and a refused approval is recorded as the session stops. Both run on their own goroutines, so closing the log first dropped exactly the events worth keeping |
| D56 | `doctor` separates what the kernel enforces from what GlassJail decides for itself, and lists nothing it does not actually request. (Written when those decisions were only watched; M9 and D57 made GlassJail carry them out, and the second list now says so) | It reported a ✓ for UDP and UNIX-socket rules on kernels that have them, although no code asks for either. A tick that does not mean "the kernel enforces this" is worse than no tick |
| D50 | GlassJail's own machinery is left out of the record: the announcement socket, the proxy's own port, writes to the standard devices, and runs of GlassJail's own binary | Otherwise every announcement appeared as a connection the agent made, every shell redirect as a file it changed, and every hook invocation as a program it ran |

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

### M5 Control room ✅

- [x] `glassjail ui [session]` (`internal/ui`): loopback only, per-run key, picks the running session by default (D25)
- [x] API: session list, session page, live event stream (server-sent events), answer endpoint
- [x] Live relay from a running session's control channel, with the pending prompts and fan-out to several pages
- [x] Dashboard (`web/`, D23): header with status and policy facts, approval card with six choices and a queue, network panel (blocked first, reasons, programs, byte counts), programs with run counts, process tree, filterable timeline, session picker
- [x] `glassjail report -html file` writes one self-contained file (`-` for standard output), mode 0600
- [x] Content-security policy with the inline script's digest (D26); explicit content types (D28)
- [x] Error boundary and a visible message instead of a blank page
- [x] CI job: typecheck, build, and fail if the committed dashboard is stale (D24)
- [x] Tests: anonymous denial on every route, the cookie flow, non-loopback `Host` refused, cross-origin POST refused, scope validation, answers refused for finished sessions, the stream (request → answer → resolution → event → ended), the real built dashboard inlined into a self-contained report, and the escaping of session data placed in a script block

Acceptance (dev VM, real browser): a finished session's report renders from
`file://` with no network access; the same dashboard served by `glassjail ui`
renders over loopback; a session with two destinations awaiting approval shows
the prompt with the asking program and its queue.

Review findings fixed before commit:
- **A blank page in both modes, three separate causes:** reading browser storage threw for a `file://` page; the inlined script ran before the mount point existed (the module version was deferred); and the policy header refused the page's own inline script
- The stylesheet was served as `text/plain`, so browsers refused it
- The page's script and stylesheet could not carry the key, so they were refused (D25)
- A running session's event count read zero, because the stored count is only written when a session ends
- Program paths rendered as `usr/bin/curl/`: a left-truncation trick moved the leading slash
- The network panel said "No connections yet" while connections were waiting for approval

### M6 Hardening ✅

The milestone that closes out the tracked limitations.

Done:

- [x] **I10 (was the biggest risk):** real agents run under a strict policy. Claude Code 2.1, npm 9, and git were each run with nothing allowed, and the destinations they asked for were read from the report. Verified profiles ship as `policy init -profile claude|npm|git`, each recording what was run to check it (D34). Findings are in [AGENTS.md](AGENTS.md)
- [x] **I8:** `connect(2)` interception (D30), so a connection the kernel refuses is recorded with the reason instead of failing silently inside the command. Connections to sockets on this machine are recorded with their paths
- [x] Decisions handled concurrently (D29), which interception makes necessary: a connection waiting on a person must not stop the rest of the sandbox
- [x] `policy suggest [-apply]` (D35): the general way to learn what any tool needs
- [x] Proxy password removed in favour of caller identity (D32), after finding that npm cannot use one
- [x] Reports and the dashboard show direct connections and local sockets, counted separately from proxied ones (D33)

- [x] **Protected paths and file visibility** (D36-D40): `filesystem.protect` refuses changes to paths that run later on the user's machine, which the kernel's allowlist cannot express. Argument tests in the kernel filter keep it affordable
- [x] Fuzzing for the policy parser and the destination-pattern parser; both survived roughly 28 million inputs with no failure
- [x] Benchmarks, published in POLICY.md: full Go rebuild, best of five — 4.8 s unsandboxed, 4.8 s inside the walls, 5.1 s with file watching. Re-measured after M9 made the supervisor perform the calls: 6.08, 6.21 and 6.24 s on a busier machine, so the enforcement itself is within the run-to-run variation. `git status` unchanged

- [x] **A bypass found and closed** (D41): io_uring would have let a process do file and network work without any of it passing through the filter, which would have made the two features above beside the point. Verified against the running kernel by a test
- [x] **I11:** `policy upgrade` (D42)

- [x] **I3:** datagram sends watched (D43), so name lookups are no longer a way round the proxy. Measured before building: these calls are rare, unlike file opens
- [x] **Security review pass.** Checked: file modes on everything written (0600 for events, reports, tokens, the trust store; 0700 for session directories), that the watcher token and recordings are unreachable under the default policy, that the dashboard refuses paths climbing out of its built files (test added), that the proxy cannot be aimed at itself (D46, fixed), and that a nested seccomp filter cannot weaken ours (it can only narrow, since lower action values win). Documented: `allow_private` also lets the command reach loopback services through the proxy

Remaining:

- [x] **I6/I16:** decisions about paths and hosts inside the walls are now a hard boundary — the supervisor performs the call it allows (M9, D57-D62)

### M7 Intent vs reality ✅

- [x] Announcement channel (`internal/intent`, D47): datagram socket, bounded announcements, nonsense dropped
- [x] `glassjail tool-call start|end`, with `-stdin` to read an agent hook's own payload
- [x] Span tracking with nesting and pairing by name, bounded so a command that only announces starts cannot grow the list
- [x] Per-event attribution (D49) on programs, connections and file changes, including connections through the proxy (D67)
- [x] Report and dashboard sections: what each call did, where it reached, and how much happened during no call
- [x] GlassJail's own machinery excluded from the record (D50)
- [x] ~~`glassjail policy suggest`~~ — delivered in M6 (D35)
- [x] Tests: span logic, the socket, malformed input, hook payloads in several shapes, and two end-to-end runs — a scripted agent whose announced work is attributed correctly while its unannounced work is counted apart, and one that claims to be reading a file while writing to a protected path, which is refused and recorded under the call that lied

Acceptance (dev VM, real binary): a scripted agent announcing two calls
produces `2 announced, 9 actions during none of them`, with each call's
programs, connections and destinations listed.

Not verified: wiring a real agent's hooks. That needs a logged-in agent,
which this machine does not have; the payload handling is tested but the
configuration is marked unverified in AGENTS.md. The wrapper-script form is
verified end to end.

Review findings fixed before commit:
- GlassJail's own announcement socket was recorded as a connection the agent
  made, so `tool-call end` appeared as network activity inside the call it
  was closing (D50)
- Shell redirects to `/dev/null` were recorded as file changes
- Runs of GlassJail's own helper were counted as programs the agent ran
- A test used the test binary as the glassjail command, which re-ran the
  whole suite inside the sandbox; the entry point now dispatches `tool-call`

### M8 v1.0 ✅

- [x] **End-to-end audit** before release. What it found is below
- [x] MIT license (I5 closed)
- [x] Version stamped at build time; a source build reports its commit instead of claiming a release
- [x] Release workflow: tagging `v*` builds static amd64 and arm64 binaries with checksums, after re-running the tests and checking the committed dashboard is current
- [x] [WALKTHROUGH.md](WALKTHROUGH.md), generated from real runs rather than written by hand
- [x] README: install instructions, how it is built, and a plain "what it does not do" section
- [x] [CLI.md](CLI.md): every command, flag and environment variable, including the dozen that existed only in the binary's help
- [x] Release build verified by running the workflow's own build steps and the packaged binary (`glassjail version`, `doctor`, a confined run) before any tag exists
- [x] Tagged v0.1.0: the workflow published amd64 and arm64 binaries with checksums, verified by downloading the release, checking the sums, and running the published binary (version, a confined run, a refused read of an SSH key)

#### What the audit found

Checked: every documented command and flag against the code (41 smoke
checks, all passing), a clean clone building and testing with only Go,
unfinished markers and stubs (none), dead code, and every open issue in the
list below.

- **A real bug, found by the smoke test:** with `-no-walls`, the command
  received *only* `GLASSJAIL_TOOL_SOCKET` and no environment at all — not
  even a `PATH`, so nothing could be found. M7 added the variable by
  appending to a nil environment, which replaced it rather than adding to
  it. `withEnv` now treats nil as "inherit this process's", with a test
  that would have caught it
- Removed a superseded function (`egress.ProcessFor`) whose only remaining
  caller was its own test; the test now exercises `IdentifyCaller`'s
  in-sandbox distinction instead, which is worth more
- The design doc still described the stack as planned rather than as built:
  it named YAML, SQLite, cobra, bubbletea and GoReleaser, none of which are
  used. Corrected, with a note that the Go side ended up with no
  dependencies at all

Two reviews then went through the Go and the documentation line by line.
Everything below was found that way and is fixed. Every fix but one carries
a test that fails without it; the exception is the shutdown path in item 10,
which needs 64 decisions blocked at once to reach.

1. **Symbolic links broke the file watcher (D51).** `/proc` gives the
   resolved path of every operation; policy paths were only expanded. In a
   project reached through a link — `~/dev -> /mnt/ssd/dev`, an NFS home,
   a dotfiles layout — every write in the project was refused with "the
   policy does not allow changing anything here". The mirror image lost
   protection instead: a `protect` entry spelled through a link did not
   match, and the write was allowed and recorded as such
2. **The same cause, in the guard that keeps GlassJail's own state out of
   reach.** With `~/.config -> ~/dotfiles/config`, a policy granting
   `~/dotfiles` passed the check and then had write access to the trust
   store, which is how a command could approve its own policy. Both sides
   of that comparison are now resolved
3. **openat2's flags could not be trusted (D52)**
4. **The proxy served callers it could not identify (D53)**
5. **Abandoned prompts stayed pending and poisoned the next request (D54)**
6. **Events could arrive after the record was closed (D55):** the message
   was `record event: file already closed`, printed even under `-q`, and
   the event — often a refusal — was lost
7. **The tracker kept every announcement.** A command inside the sandbox
   could grow the supervisor's memory by announcing in a loop (about 440 MB
   per 100,000). It keeps only the calls that are open, bounded at 64; the
   record on disk is where reports read them from anyway
8. **`doctor` claimed kernel enforcement it never asked for (D56)**
9. **No pattern could name an IPv6 destination.** `Parse` split on the last
   colon, so an address was rejected; "always allow" on one produced
   `[2001:db8::1]:443`, which the policy writer then refused as invalid.
   Addresses are now parsed and compared as addresses, bracketed form
   included, so every spelling of one address matches one pattern
10. **Stopping the supervisor could hang** when all 64 decision slots were
    taken and nothing was draining them
11. **Smaller ones:** a control socket bound through `/proc/self/fd` was
    unlinked by descriptor number at close, which could remove an unrelated
    file; `Close` before `Serve` leaked the listener; an answer that raced
    the timeout saved a policy rule while telling nobody it had decided
    nothing
12. **Documentation:** the opening of POLICY.md blurred the kernel/watched
    line the rest of the project is careful about; several flags and
    commands (`version`, `-no-record`, `report -json`, `sessions -n`,
    `ui -port`/`-open`, `watch -v`, `tool-call -id`/`-socket`, session
    prefixes, `NO_PROXY`) were in the binary and in no document, which
    [CLI.md](CLI.md) now covers in full; the built-in policy summary was
    missing three paths; the benchmark figures disagreed between two
    documents and are re-measured below; and two transcripts had been
    edited by hand into something the code does not print, so the README's
    console blocks are now generated by `bin/readme-transcripts.sh`

Deliberately not changed: `~/go/bin` was added to the default policy's
executable paths, because `go install` puts GlassJail there and an agent
needs to run `glassjail tool-call` from inside the sandbox.

### M9 Enforcement ✅

The gap v1.0 shipped with: a refusal was exact, an approval was not. Closed
by having the supervisor perform what it allows (D57-D62).

- [x] `connect` — the supervisor borrows the process's own socket and connects it to the address it checked
- [x] Opens — performed with `RESOLVE_NO_SYMLINKS` on the resolved path, descriptor handed over with ADDFD+SEND
- [x] `unlink`, `rename`, `link`, `symlink`, `mkdir`, `truncate` — performed against a pinned directory descriptor
- [x] Datagram sends — performed where the policy restricts the destination, refused where they cannot be
- [x] `rmdir` added to the watched calls (it was missing on amd64, so a protected directory could be removed unseen)
- [x] Four race tests, each failing without its fix: an open, a rename, a connection, a datagram, with a second thread rewriting the target in a loop. Each counts the landings rather than merely noticing one, so the failure says how often the race was won
- [x] A regression test for calls made from a thread rather than a process (D62), which is how curl resolves names
- [x] Browser tests for the dashboard (D63), live and saved, in CI (I12, I13 closed)
- [x] A failing test when the kernel's Landlock is newer than this code knows about (D64)
- [x] An announcement is a synchronisation point (D65): `tool-call start` returns once the call is open, which is what makes attribution deterministic
- [x] `doctor`, README and POLICY.md rewritten around the new division: what the kernel enforces, what GlassJail enforces by performing it, and what is refused because it cannot be performed
- [x] Tagged v0.2.0, verified by downloading the release, checking the sums, and running the published binary: a write, a refused git hook, and a request through the proxy

#### What it cost

- A signal arriving during a slow connection no longer interrupts it; a
  retry sees `EISCONN`, which is what a restarted `connect` reports.
- A blocking connection holds one of the 64 decision slots until it ends.
- `openat2` stays refused, now for a second reason: its resolution rules
  live in memory too, so a faithful re-run is not possible either.
- A datagram with ancillary data, or a `sendmmsg`, is refused where the
  policy restricts its destination.

Verified afterwards with real tools inside the walls: `go build`, `git`
(`add` and `commit`, which is renames and hard links), `curl` (threaded
resolver), `node`, `npm` through the proxy, `tar`, `install`, `sed -i`,
`truncate`, `rmdir`, and writes to `/dev/null` and `/dev/stdout` — plus the
two refusals, a git hook and a path outside the walls. Those checks now live
in [dev/checks/](../dev/checks) rather than on one machine, each building
the binary itself, so the claims in the documentation can be reproduced
anywhere.

#### What stays open, and why

- **I9, an upstream proxy.** The egress proxy dials destinations directly,
  so a network that requires its own proxy is not supported. Deliberate:
  nothing in the tested environment needs it, and an untested network path
  in the one component every request goes through would be a liability.
  It is a feature to add when something needs it, not a defect.
- **I14, the Gemini CLI profile.** It asks for credentials before making
  any request, so a run without them records nothing. The method to work it
  out with your own credentials is in AGENTS.md.
- **I7, I17, I18** are properties of the design: one seccomp supervisor per
  process tree, calls that cannot be performed faithfully are refused, and
  identifying a proxy's caller needs `/proc`.
- **I3's remaining half:** Landlock rights newer than ABI 8 are not
  requested, because their numbers cannot be verified here. A test fails if
  the kernel has them (D64).


### A correction ✅

The figures first published for the file races were wrong, and the mistake
is worth recording. `TestOpenCannotBeRacedPastTheDecision` and the rename
test only checked whether the refused path *existed* afterwards; their
failure message reported how many operations had been **refused**, which is
a different number entirely. "26 of 400 opens landed on the protected file"
was that refusal count, misread — it appeared in the README, the policy
reference, this runbook and the v0.2.0 tag message.

Both tests now count the landings: the open race appends a byte through
every descriptor it is given, so the refused file's size is exactly how many
opens landed on it, and the rename race numbers its destinations so each
landing leaves its own file. Measured again with the fix removed: 8 of 400
opens, 23 of 800 renames, 27 of 400 connections, 22 of 400 datagrams. The
connection and datagram figures were always counted and were right.

Found while building the demo, by reading the captured output of the failing
test instead of the sentence that had been written about it.

### Portability ✅

Checked by doing it, not by reading: a clone of the public repository at a
different path, a VM created from `dev/lima.yaml` alone, and then the whole
suite, every script in `dev/checks`, and the browser tests. Two things were
only true of the machine this was built on, and both are fixed:

- `dev/lima.yaml` installed Go, git, curl and strace, but the project's own
  commands also need node, npm, python3 and `bc`. They were on the
  development VM because they had been installed by hand months of work
  ago; a fresh one would have failed the browser tests and produced
  nonsense from the benchmark.
- The Makefile passed the directory as typed to `limactl shell --workdir`,
  while Lima mounts it with symbolic links resolved. A checkout under
  `/tmp` on macOS (which is `/private/tmp`) was therefore mounted somewhere
  `make test-vm` could not find. It now uses the physical path.

[DEVELOPMENT.md](DEVELOPMENT.md) has the from-nothing sequence, including
the two commands that are only needed to work on the dashboard and the
three that restore the repository's own GitHub login.

## Open issues

| # | Issue | Impact | Plan |
|---|---|---|---|
| I1 | Go module proxy unreachable from the current development network | Blocks third-party Go libraries | Resolved in practice: the Go side is standard library only (D14), and the dashboard's npm registry is reachable. Revisit only if a Go dependency becomes necessary |
| I2 | ~~Policy file format~~ | | Resolved: JSON (D10) |
| I3 | Landlock ABI 8 has no UDP or pathname-socket rules, and this code knows no rights beyond ABI 8 | UDP destinations are GlassJail's decision rather than the kernel's; UNIX socket paths are governed by the filesystem walls | Both routes of UDP are watched (D30, D43) and now enforced by the supervisor (D61). `doctor` says which is which (D56). Newer rights are deliberately not guessed at, and a test fails if the kernel has them (D64) |
| I4 | ~~Leftover processes~~ | | Resolved: D13 |
| I5 | ~~License not chosen~~ | | Resolved: MIT |
| I6 | ~~The kernel's port rules are per port, for every host~~ | | Resolved: the supervisor makes the connection itself (D57, D60), so the per-destination rule holds and not only the port. The strict policy still opens no direct ports |
| I7 | GlassJail can't run inside another GlassJail session: the kernel allows one seccomp listener per process tree (verified: `EBUSY`) | Running GlassJail's own test suite under GlassJail | The launcher now explains the error. Documented limitation |
| I8 | ~~Programs that ignore the proxy settings fail silently~~ | | Resolved: D30 records every refused connection with its reason, live and in the report |
| I9 | Upstream corporate proxies aren't supported: the egress proxy dials destinations directly | Networks that require a proxy | Add an `upstream` option if needed |
| I10 | ~~Real agents never run under a strict policy~~ | | Resolved: Claude Code, npm, and git verified; profiles ship (D34) and `policy suggest` (D35) covers the rest. Gemini CLI could not be profiled without credentials, which is noted in AGENTS.md |
| I11 | ~~Policy files written by an earlier version keep their old path lists~~ | | Resolved: `policy upgrade` (D42) |
| I12 | ~~A browser screenshot of a live dashboard cannot be taken with a plain headless run~~ | | Resolved: the browser tests (D63) drive a real browser against the live server, and screenshots still come from a saved report |
| I13 | ~~The dashboard has no automated browser test~~ | | Resolved: Playwright drives headless Chromium against both the live dashboard and a saved report, in CI on every push (D63) |
| I14 | The Gemini CLI requires credentials before it makes any request, so its destinations could not be recorded | No verified profile for it | Noted in AGENTS.md with the method to work it out using your own credentials |
| I15 | Recording every connection attempt is noisy: one request can try every address a name resolves to (one `curl` produced 28 events) | Large recordings on busy sessions; reports list raw addresses when no proxy is used | Live output shows each destination once; reports group with counts. Allowed file changes are capped at 20,000 per session (D40) |
| I17 | A program that insists on `io_uring` or `openat2` cannot work inside the walls, and a datagram carrying a descriptor or a `sendmmsg` is refused where the policy restricts its destination | A tool with no fallback would fail; none of the tools checked (go, git, curl, node, npm) is one | Verified by running them. Documented in README and POLICY. These are the calls that cannot be performed faithfully by the supervisor, so refusing is the honest answer rather than an approval that cannot be enforced |
| I18 | Identifying the process behind a proxy connection reads `/proc`, and a caller it cannot name is refused (D53) | On a system where `/proc` does not show the sandbox's own processes, the command would lose network access rather than silently lose the check | Verified working for curl, git, npm and node. An escape hatch would be a policy field, if a real system ever needs one |
| I16 | ~~Protection for paths inside the walls is not proof against a program built to defeat it~~ | | Resolved: the supervisor performs the operation on the path it checked (D57-D59), with four race tests that fail without it |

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
- **2026-12-05:** M5 completed: `glassjail ui` dashboard (live approvals,
  destinations, process tree, timeline) and `glassjail report -html` as one
  shareable file, from a single dashboard codebase. Six faults found and fixed
  while checking it in a real browser, including three separate causes of a
  blank page. Added a CI job that rebuilds the dashboard and rejects a stale
  committed build. M6 re-planned around the tracked limitations, with real
  agents under a strict policy as the first task.
- **2026-12-05 (later):** M6 in progress. Connection interception (D30) closes
  the worst behaviour the tool had: a refused connection now says why instead
  of failing silently. Decisions run concurrently (D29) so a prompt cannot
  freeze the sandbox. Running real agents found two things worth more than the
  code: npm cannot send proxy credentials, so the proxy now identifies its
  caller instead (D32); and tools misbehave without their own state directory.
  Verified profiles for Claude Code, npm, and git, plus `policy suggest` for
  everything else. Four tracked issues closed (I8, I10, and partly I3 and I6),
  three new ones recorded (I14, I15, and the pre-existing I13 reclassified).
- **2026-12-05 (later still):** protected paths and file visibility (D36-D40).
  The kernel filter now tests call arguments, which is what makes watching
  file changes cost about 5% instead of being unusable; without it every file
  a build reads would round-trip. Files that run later on the user's machine
  (git hooks, `.envrc`, editor task files) are protected by default, including
  against symlinks, renames and deletes. The syscall table is checked against
  the running kernel rather than trusted. Both parsers fuzzed. Benchmarks
  published. One new issue recorded (I16: this protection is not proof against
  a program built to defeat it).
- **2026-12-05 (end of day):** closed an io_uring bypass (D41) that would have
  made protected paths and connection watching avoidable, since io_uring work
  never passes through a seccomp filter. Found by asking what else could reach
  a file, rather than by a test failing. Added `policy upgrade` (D42), which
  closes I11. Two items remain in M6: `sendto` interception and a security
  review pass.
- **2026-12-05 (night):** datagram sends watched (D43), which closes I3 and
  with it name lookups as a route round the proxy. Measuring first showed
  these calls are rare, so the cost is nil — the opposite of file opens.
  Introducing the argument-test field broke the file traps, which lost their
  test and so intercepted every file open; shared libraries stopped loading.
  Caught by writing a test for the filter GlassJail actually installs rather
  than small examples, then made impossible to repeat (D44) and harmless if
  it ever happens again (D45). Security review pass done; one fix (D46) and
  one documented caveat came out of it. Only I6/I16 remain in M6, and M9
  closes both.
- **2026-12-05 (M7):** tool-call announcements and attribution (D47-D50). The
  comparison the plan promised now exists: what the agent said beside what it
  did, with the leftover counted. Announcements grant nothing, and a test
  confirms a call that lies about its purpose is refused all the same.
  Building it exposed that GlassJail's own machinery was showing up as the
  agent's activity — its announcement socket as connections, its helper as
  programs, shell redirects as file changes — all now left out. M6 closed.
- **2026-12-05 (M8):** licence, version stamping, release workflow,
  walkthrough, and the end-to-end audit above. Two line-by-line reviews found
  eleven defects, each now fixed, all but one with a test that fails without
  the fix. The two worth singling out: policy paths were never resolved through symbolic
  links while the paths they were compared against always were, which refused
  every file change in a project reached through a link and could quietly
  drop a `protect` entry (D51) — and the same cause let a policy reach
  GlassJail's own trust store through `~/.config`; and `openat2` kept its
  flags where the calling process could change them after they were read, so
  it is now refused like io_uring (D52). The rest: the proxy refuses callers
  it cannot name (D53), abandoned prompts are withdrawn (D54), the record is
  closed last (D55), `doctor` no longer claims kernel enforcement it never
  requested (D56), IPv6 destinations can be written as rules at all, the
  announcement tracker cannot grow without bound, and three lifecycle faults
  in the control socket. Documentation gained [CLI.md](CLI.md) because a
  dozen flags existed only in the binary, and the README's transcripts are
  now generated from real runs instead of edited by hand. v0.1.0 tagged and
  published: amd64 and arm64 static binaries with checksums, verified by
  downloading them back, checking the sums, and running the published binary.
  All eight milestones closed. What stays open is in the issue table; I6 and
  I16 — a watched decision is not a boundary — are the ones worth a
  milestone of their own, which became M9.
- **2026-12-05 (M9):** the limitation the project had documented from the
  start is gone. A decision about a path or an address used to be handed
  back to the kernel, which read that path or address again out of memory
  the process could rewrite in between; now the supervisor performs the
  call itself and answers with the result (D57-D62). Four race tests
  measure it: with the fix removed, a second thread rewriting the target in
  a loop won 8 of 400 opens, 23 of 800 renames, 27 of 400 connections and
  22 of 400 datagrams in one run, and wins none now. Finding it work with real tools took two bugs of its own: a
  notification names a *thread*, and `pidfd_open` wants a process, so every
  name lookup curl made was refused until descriptors were looked up
  through the thread's process (D62); and `O_DIRECTORY` is a different
  number on arm64 than on x86-64, which npm found. `rmdir` turned out to be
  missing from the watched calls on amd64 altogether. The dashboard now has
  browser tests (D63), which close the last two tracked issues about it,
  and a kernel newer than this code knows about makes a test fail rather
  than passing unnoticed (D64). Five tracked issues closed: I6, I12, I13,
  I16, and the enforcement half of I3.
- **2026-12-07 (demo, rebuilt):** the first demo video was a slideshow
  *about* the product, with a 20-year-old synthetic voice laid over it
  afterwards; set beside a walkthrough of another project it did not hold
  up, and it was rebuilt from scratch. The new one is made voice-first:
  `demo/story.mjs` holds every scene, line and cue; Kokoro, a neural voice
  model that runs locally, speaks and measures each line; the timeline comes
  out of those measurements; and the picture plays to it over the **real
  dashboard** — a live session waiting for an answer that the video gives,
  then a finished agent session walked through with a ring around whatever
  is being spoken about and the rest blurred. Captions measure within a
  frame or two of their words. The script and `.srt` subtitles are generated
  from the same source, so none of the three can drift from the others.
- **2026-12-08 (demo, recorded):** it still looked generated, layers moving
  over a web page, so the demo is now a screen recording and the pipeline
  above is gone. An Ubuntu desktop runs in the VM; a terminal is typed into,
  the real dashboard is clicked in a real browser, and a few plain slides
  are turned. Each version is one take, while `demo/screen/director.mjs`
  drives the keyboard and mouse to a script whose voice was made first, and
  the numbers it speaks are read off the screen during the take. Recording
  it turned up two bugs. The dashboard showed a session that had exited as
  incomplete, because watchers heard it had ended before its exit status
  was saved (D66). And under a strict policy, connections through the proxy
  were not attributed to the tool call they happened in, so a call that
  fetched a page listed only a name-service socket (D67).

