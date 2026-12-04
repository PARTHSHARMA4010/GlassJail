# Development

GlassJail uses Linux kernel features (Landlock, seccomp user-notify), so its
sandbox code only runs on Linux. On macOS, development happens in a small
Lima VM; editing and git stay on the host.

## Requirements

- Go (version in `go.mod` or newer)
- Linux with Landlock enabled and seccomp user-notify available.
  `glassjail doctor` checks both. Development and CI currently run on Linux 7.0 (Landlock ABI 8).
- macOS: [Lima](https://lima-vm.io) (`brew install go lima`)

Kernel-dependent tests skip on machines without these features, unless
`GLASSJAIL_REQUIRE_KERNEL=1` is set (CI and `make test-vm` set it), in which
case they fail.

## Common tasks

| Task | Command |
|---|---|
| Unit tests on the host | `make test` |
| Create or start the VM | `make vm` |
| Shell inside the VM (same path as the checkout) | `make vm-shell` |
| Full test suite inside the VM | `make test-vm` |
| Check kernel support | `go run ./cmd/glassjail doctor` (inside Linux) |
| Stop / delete the VM | `make vm-stop` / `make vm-delete` |

The VM is disposable: `make vm-delete && make vm` rebuilds it from
`dev/lima.yaml`. The checkout is mounted read-write at the same absolute path,
so builds inside the VM see host edits immediately.
