# Development

GlassJail uses Linux kernel features (Landlock, seccomp user-notify), so its
sandbox code only runs on Linux. On macOS, development happens in a small
Lima VM; editing and git stay on the host.

## Requirements

- Go (version in `go.mod` or newer)
- Linux: kernel 6.8+ with Landlock enabled (`glassjail doctor` checks this)
- macOS: [Lima](https://lima-vm.io) (`brew install go lima`)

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
