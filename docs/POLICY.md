# Policy reference

A policy decides what a command run by `glassjail run` may do. The kernel
enforces it (Linux Landlock), so it holds even for programs that try to
work around it.

## Where the policy comes from

1. `glassjail run -policy FILE`, if given
2. otherwise `.glassjail.json` in the project directory (`-project`, default: the current directory)
3. otherwise the [built-in default](../internal/policy/default.json)

`glassjail run -no-walls` observes without confining anything.

## Format

```json
{
  "version": 1,
  "filesystem": {
    "read":    ["/etc", "~/.gitconfig"],
    "write":   [".", "/tmp"],
    "execute": ["/usr", "/bin", "."]
  },
  "network": { "connect": [443], "bind": [0] },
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
| `network` | Omit to leave TCP unrestricted. When present, TCP `connect` and `bind` are limited to the listed ports; `bind: [0]` allows ephemeral ports. Needs Landlock ABI 4 |
| `env.pass` | Variables passed through. A trailing `*` matches a prefix. Every other variable is removed |
| `env.set` | Variables set (or overridden) for the command. `GLASSJAIL=1` is always set |

Rules for paths:
- Each path grants access to everything beneath it.
- `~` is your home directory. Relative paths are relative to the project.
- Missing paths are skipped.
- Anything not granted is denied.
- Standard devices (`/dev/null`, `/dev/tty`, `/dev/pts`, ...) are always available.

Unknown fields are errors, so a typo can't silently weaken a policy.

## Trust

A sandboxed command can usually write to its project, and that includes the
project's policy file. So GlassJail uses a policy file only if you have approved
its exact content (the same model as direnv's `allow`):

```console
$ glassjail policy init      # write the default policy to .glassjail.json and trust it
$ glassjail policy show      # see what it allows on this machine, and whether it is trusted
$ glassjail policy trust     # approve the current content after editing it
$ glassjail policy forget    # withdraw approval, e.g. after deleting the file on purpose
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
  print a warning, because recordings contain past command lines.

Approvals are stored by content hash in `~/.config/glassjail/trusted.json`.

## The built-in default

The default is meant for everyday development:
- The project, temp directories, and common tool caches (`~/.cache`, `~/go`, `~/.npm`, `~/.cargo`) are writable.
- System directories, `~/.local/bin`, and `~/.local/lib` are readable and executable.
- A few config files (`~/.gitconfig`, `~/.config/git`, `~/.config/go`) are readable.
- **Everything else in your home directory is invisible**, including SSH keys, cloud credentials, desktop keyrings, browser profiles, shell history, other projects, and token files such as `~/.npmrc` or `~/.netrc`. A test pins this list.
- Environment variables are reduced to an allowlist, so tokens such as `GITHUB_TOKEN` don't reach the command.
- The network is unrestricted. Per-destination network control arrives with the egress proxy (M3).

## Limits

- **TCP rules are by port only:** allowing port 443 allows it to any host. Domain-level control comes with the egress proxy.
- **Some protections depend on the kernel.** UDP and pathname UNIX sockets can only be restricted on kernels with Landlock ABI 9/10. Signal and abstract-socket scoping needs ABI 6. `glassjail doctor` and `glassjail policy show` list what your kernel supports.
