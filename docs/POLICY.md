# Policy reference

A policy decides what a command run by `glassjail run` may do. There are
two ways it is enforced, and the difference is worth understanding.

**The kernel's rules (Linux Landlock)** cover where the command may read,
write, and run programs, and which TCP ports it may use. They are installed
before the command starts, cannot be removed, and hold even if GlassJail
has a bug.

**GlassJail's own decisions** cover what no kernel rule can express: the
paths in `protect`, which sit inside a directory the command may otherwise
write, and the per-destination network rules. For these, GlassJail pauses
the system call, decides, and then **carries the call out itself** with the
arguments it checked — opening the file and handing back the descriptor,
connecting the command's own socket, sending the datagram. The kernel never
runs the call, so a refusal and an approval are both exact: there is no
second reading of the path or address for a program to race. The few calls
that cannot be carried out this way are refused instead, and
[Limits](#limits) lists them.

## Where the policy comes from

1. `glassjail run -policy FILE`, if given
2. otherwise `.glassjail.json` in the project directory (`-project`, default: the current directory)
3. otherwise the [built-in default](../internal/policy/default.json)

`glassjail run -no-walls` observes without confining anything. No policy is
loaded, so it records the programs the command runs and nothing else — no
connections, no file changes — and the channels that would bypass watching
are left alone.

## Format

```json
{
  "version": 1,
  "filesystem": {
    "read":    ["/etc", "~/.gitconfig"],
    "write":   [".", "/tmp"],
    "execute": ["/usr", "/bin", "."],
    "protect": [".git/hooks", ".envrc"]
  },
  "network": {
    "connect": [],
    "bind": [0],
    "proxy": {
      "allow": ["github.com", "*.github.com", "proxy.golang.org"],
      "deny": ["*.tracker.example"],
      "default": "ask"
    }
  },
  "env": {
    "pass": ["PATH", "HOME", "LC_*"],
    "set":  { "CI": "1" }
  }
}
```

| Field | Meaning |
|---|---|
| `filesystem.read` | Read files and list directories |
| `filesystem.write` | Also create, modify, rename, and delete. Implies read |
| `filesystem.execute` | Also run programs. Implies read |
| `filesystem.protect` | Paths that may not be changed, even where writing is otherwise allowed. See below |
| `network` | Omit to leave the network unrestricted. When present, direct TCP is limited to the ports in `connect` and `bind` (`bind: [0]` allows ephemeral ports). Needs Landlock ABI 4 |
| `network.proxy` | Route web traffic through GlassJail's egress proxy; see below |
| `env.pass` | Variables passed through. A trailing `*` matches a prefix. Every other variable is removed |
| `env.set` | Variables set (or overridden) for the command. `GLASSJAIL=1` is always set |

Rules for paths:
- Each path grants access to everything beneath it.
- `~` is your home directory. Relative paths are relative to the project.
- Missing paths are skipped.
- Anything not granted is denied.
- Standard devices (`/dev/null`, `/dev/tty`, `/dev/pts`, ...) are always available.

Unknown fields are errors, so a typo can't silently weaken a policy.

## Protecting paths inside the project

A command needs to write to its project, and that includes files which run
on your machine later, outside the sandbox: a git hook fires on your next
commit, `.envrc` runs when you enter the directory, an editor task file runs
when you press a key. Granting the project and hoping is not enough.

The kernel's walls cannot express this. Landlock rules only ever *grant*
access, so there is no way to say "this directory, except that file". So the
paths in `protect` are enforced by intercepting the calls that change a
file:

```console
$ glassjail run -- sh -c 'echo bad > .git/hooks/pre-commit'
glassjail: file [62393] deny  write /tmp/project/.git/hooks/pre-commit: the policy protects /tmp/project/.git/hooks
sh: 1: cannot create .git/hooks/pre-commit: Permission denied
```

Writing, creating, deleting, renaming onto, linking to, and truncating a
protected path are all refused, and so is reaching one through a symbolic
link. Reading is unaffected.

The built-in policy protects `.git/hooks`, `.git/config`, `.envrc`,
`.vscode/tasks.json`, and `.vscode/launch.json`. Set `protect` to `[]` to
turn the whole mechanism off.

**What it costs.** Read-only opens are filtered out inside the kernel, so
the thousands of files a build reads never reach GlassJail. Only calls that
mean to change something are inspected, and those GlassJail performs itself. Measured on a full Go rebuild of
this project, best of five runs each: 6.08 s unsandboxed, 6.21 s inside the
walls with nothing protected, 6.24 s with every change watched and
performed by GlassJail. An earlier set on a quieter machine gave 4.8, 4.8
and 5.1 s. Run-to-run variation is around 0.2 s — about the size of the
difference — so treat the cost as "a few per cent", not a precise figure.

**Why the answer holds.** The path comes out of the calling process's
memory, which it can rewrite the moment the answer is given — so GlassJail
does not hand the call back to the kernel. It performs the operation
itself, against a descriptor for the directory it checked, by the name
within it, with symbolic links refused.

A test races it: one thread opens a file the policy allows while another
rewrites the path to one it refuses, four hundred times. With the old
behaviour 8 of those 400 opens landed on the protected file, and 23 of 800
renames landed on a refused name — figures that move from run to run, as a
race does. They are now zero, and the test fails if the behaviour comes
back.

Paths *outside* the walls are a different matter again: those the kernel
refuses outright, whatever GlassJail decides.

**Two channels had to be closed for any of this to mean anything.** Both are
refused with `ENOSYS`, the error a kernel too old to have them gives, which
is what callers check for before falling back to ordinary calls.

- **io_uring.** A program submits file and network work through a shared
  queue, and the kernel carries it out without those operations passing
  through the filter — so a program could simply ask io_uring instead.
  Refused whenever the walls are on.
- **openat2.** It is the one call that keeps its open flags, and its own
  resolution rules, in memory rather than in registers. Neither the
  decision nor a faithful re-run of the call can be based on memory the
  process can rewrite, so it is refused while files are watched; programs
  that use it fall back to `openat`, whose flags are in a register.

With `-no-walls`, both behave as they do outside.

## Network control

With a `network.proxy` section, the command can reach the network only through a
local proxy that GlassJail runs for the session. The command's environment
gets `HTTP_PROXY`, `HTTPS_PROXY` (and the lower-case forms) pointing at it,
plus `NO_PROXY=localhost,127.0.0.1,::1` so a program's own loopback traffic
does not go through it. The kernel allows connections
to the proxy's port and to nothing else (plus any ports you list in `connect`),
so a program that ignores the proxy settings simply cannot connect.

The proxy checks each destination against your rules:

| Field | Meaning |
|---|---|
| `allow` | Destinations that are always permitted |
| `deny` | Destinations that are never permitted. Deny wins over allow |
| `default` | What happens to everything else: `"ask"` (the default) pauses the connection until you answer, `"allow"` permits it and records it, `"deny"` refuses it |
| `ask_timeout` | How long a prompt waits before the connection is refused. Default `"2m"`, range 5s to 1h |
| `allow_private` | Permit destinations on local or private networks. Off by default. Note that it also lets the command reach services on your own machine *through the proxy*, even ports the walls would not let it dial directly; the proxy still refuses to connect to itself |

Destination patterns are a host with an optional port:

| Pattern | Matches |
|---|---|
| `example.com` | that host, on ports 80 and 443 |
| `*.example.com` | any subdomain of example.com, at any depth (not example.com itself) |
| `example.com:22` | that host, on port 22 only |
| `example.com:*` | that host, on any port |
| `*` | any host, on ports 80 and 443 |
| `*:*` | anything |
| `93.184.216.34` | that address, on ports 80 and 443 |
| `[2001:db8::1]:443` | that address on that port; an IPv6 address needs brackets to carry a port |

A `*.` pattern never matches an IP address, so `*.0.0.1` cannot match
`127.0.0.1`; `*` means any host, addresses included. A `*.` pattern needs at
least two labels after it. An address is matched as an address rather than
as text, so every spelling of one IPv6 address matches the same pattern.

The proxy refuses to connect to addresses on the local machine or a private
network (loopback, `10.x`, `192.168.x`, link-local, and similar), even for allowed
destinations, unless `allow_private` is set. It resolves each name once and
connects to the address it checked.

It tunnels HTTPS without looking inside, so it sees which host a program talks to
and how much data moves, never the content.

The proxy needs no password. Requiring one breaks common toolchains (npm, for
one, does not send proxy credentials), and it would protect little: a process
outside the sandbox already has the network to itself. Instead the proxy
identifies the process behind each connection — through `/proc` — and serves
only processes inside the sandbox. A caller it cannot identify is refused,
with the refusal recorded: the check would be worth nothing if not being
able to answer the question counted as a yes.

### Connections that skip the proxy

A program can ignore the proxy settings and try to reach the network on its
own, either by connecting or by sending a datagram that carries its own
destination. Both are intercepted, recorded, and decided:

```console
glassjail: connect [34540] direct deny  127.0.0.53:53: the policy sends network traffic through GlassJail's proxy
glassjail: connect [34612] datagram deny  8.8.8.8:53: the policy sends network traffic through GlassJail's proxy
```

That second line is what closes name lookups as a way out: a program could
otherwise send whatever it liked inside a DNS query. A send on a socket that
was already connected carries no destination, and the kernel filter drops
those, so ordinary traffic costs nothing.

One consequence worth knowing: **a policy that lists ports but has no proxy
now needs port 53 in `connect` for name lookups to work**, because UDP is
judged by the same rules as TCP. A policy with a proxy does not, since the
proxy resolves names itself.

Without this, such a connection just failed inside the command with no
explanation. Both answers are exact. A refusal means the call never runs. An
approval means GlassJail borrows the command's own socket and connects it to
the address it checked, so the connection ends up where the decision said —
and the kernel's port rules still apply to the result, so an approval can
never widen what the walls allow.

Where the policy restricts nothing, there is no decision to enforce and the
kernel runs the call as it would without GlassJail; the event is recorded
either way.

Two consequences of GlassJail making the connection. A signal arriving
while a slow connection is being made no longer interrupts it, so a program
that retries sees `EISCONN` — which is what a restarted `connect` reports
for a socket that is already connected. And a blocking connection holds one
of the supervisor's decision slots until it finishes.

Connections to sockets on this machine (a container daemon's, for example) are
recorded too, with their paths, and listed separately in the report.

### Approvals

When a destination needs approval, the connection pauses and the prompt goes to
`glassjail watch`, which you run in a second terminal. The agent's own screen is
untouched.

```console
─── approval needed · 19:13:18 ───────────────────────
  curl -sI -m 30 https://archive.ubuntu.com/  (pid 32315)
  wants to connect to  archive.ubuntu.com:443
  [o] allow once   [s] allow for this session   [a] always allow
  [d] deny once    [x] deny for this session    [n] always deny
>
```

- **once** applies to the connections waiting right now; the next one asks again.
- **session** lasts until the session ends.
- **always / always deny** also adds a `host:port` rule to the policy file and approves the updated file. This refuses to run if the file changed since the session started, so edits the command made to its own policy are never approved for you. The built-in policy has no file; create one with `glassjail policy init -strict`.
- Several connections to the same destination share one prompt.
- If nobody answers within `ask_timeout`, the connection is refused.
- If every program waiting for a prompt gives up first, the prompt is withdrawn rather than left on screen.
- Several watchers can attach at once; the first answer wins.

`glassjail ui` answers the same prompts in a browser, and shows the session's
destinations, programs, and timeline as it goes. It prints a link rather than
opening one; `glassjail ui -open` asks the desktop to open it.

Only you can answer: the control channel is a private socket guarded by a
per-session secret that the confined command cannot read, and watchers inside the
sandbox are turned away. The dashboard listens on loopback only and requires the
key in the link it prints.

## Trust

A sandboxed command can usually write to its project, and that includes the
project's policy file. So GlassJail uses a policy file only if you have approved
its exact content (the same model as direnv's `allow`):

```console
$ glassjail policy init                    # write the default policy to .glassjail.json and trust it
$ glassjail policy init -strict            # same, with all network traffic routed through the egress proxy
$ glassjail policy init -profile claude    # same, plus what a known tool needs (see docs/AGENTS.md)
$ glassjail policy profiles                # list the known tool profiles
$ glassjail policy show                    # see what it allows on this machine, and whether it is trusted
$ glassjail policy trust                   # approve the current content after editing it
$ glassjail policy suggest [-apply]        # list what a session was refused, as rules you could add
$ glassjail policy upgrade [-apply]        # add entries that later versions put in the built-in policy
$ glassjail policy forget                  # withdraw approval, e.g. after deleting the file on purpose
```

- **The policy changes** (by you or by the command): `run` refuses until you
  review it and run `glassjail policy trust` again.
- **A trusted policy file is deleted:** `run` refuses instead of falling
  back to the built-in policy, which could be looser.
- **A policy grants write access to GlassJail's own state** (the trust list
  in `~/.config/glassjail`, or the session recordings in
  `~/.local/state/glassjail`), or to any folder containing them, such as
  your home directory: the policy is rejected. Otherwise a sandboxed command
  could approve its own changes or rewrite the record of what it did.
- **A policy grants read access to the recordings:** `run` and `policy show`
  print a warning. Recordings contain past command lines, and the watcher
  secret of a running session lives there.

Approvals are stored by content hash in `~/.config/glassjail/trusted.json`.

## The built-in default

The default is meant for everyday development:
- The project, temp directories (`/tmp`, `/var/tmp`, `/dev/shm`), and common tool caches (`~/.cache`, `~/go`, `~/.npm`, `~/.cargo`) are writable.
- System directories, `/tmp`, `~/go/bin`, `~/.local/bin`, `~/.local/lib`, and `~/.rustup` are readable and executable — `~/go/bin` so that a GlassJail installed with `go install` can be run from inside a session, to announce tool calls.
- A few config files (`~/.gitconfig`, `~/.config/git`, `~/.config/go`) and the system's DNS settings are readable.
- **Everything else in your home directory is invisible**, including SSH keys, cloud credentials, desktop keyrings, browser profiles, shell history, other projects, and token files such as `~/.npmrc` or `~/.netrc`. A test pins this list.
- Files inside the project that would run later are protected (see above).
- Environment variables are reduced to an allowlist, so tokens such as `GITHUB_TOKEN` don't reach the command.
- The network is unrestricted. For per-destination control, use `glassjail policy init -strict`.

## Limits

- **The kernel's own port rules are by port only:** a port in `connect` is reachable on every host as far as the kernel is concerned. The destination rules narrow that, and GlassJail makes the connection itself so that the narrowing holds. That is still why the strict policy opens no direct ports: a port nobody opens needs no rule.
- **Programs that ignore the proxy settings can't reach the network.** Most tools honor `HTTPS_PROXY` (curl, git, npm, pip, Go, and many others); those that don't now get a clear refusal instead of an unexplained failure. SSH and database protocols need a `connect` entry for their port.
- **UDP is GlassJail's decision, not the kernel's.** Both routes are covered — connecting, and sending a datagram that carries its destination — and where the policy restricts the destination, GlassJail sends the datagram itself. Two shapes cannot be sent that way and are refused instead: a message carrying ancillary data, which may be a descriptor, and a multi-message `sendmmsg`, whose per-message results would have to be written back into the process's memory. Landlock ABI 10 could enforce UDP ports in the kernel; GlassJail does not request it, and `glassjail doctor` says so.
- **Connections to UNIX sockets on this machine are left to the walls.** The filesystem rules decide which socket files the command can reach, so GlassJail records the connection and lets the kernel make it; performing it in the supervisor would hand the command a socket the walls had refused, since the supervisor is not inside them. Landlock ABI 9 could restrict them by path as well, which GlassJail does not request. Signal and abstract-socket scoping *is* kernel-enforced, from ABI 6.
- **Allowed file changes stop being recorded after 20,000 in one session.** A large build writes tens of thousands of files, and past that the list stops being worth its size; the report says so where it happens. Refusals are always recorded.
- **GlassJail can't run inside another GlassJail session.** The kernel allows one supervisor per process tree.
- **Policy files created by an earlier version** keep the path lists they were created with. `glassjail policy upgrade` lists what later versions added and adds it on request, leaving the rest of the file alone.
