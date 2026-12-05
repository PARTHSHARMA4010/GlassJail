# Development

GlassJail uses Linux kernel features (Landlock, seccomp user-notify), so its
sandbox code only runs on Linux. On macOS, development happens in a small
Lima VM; editing and git stay on the host.

## Requirements

- Go (version in `go.mod` or newer)
- Linux with Landlock enabled and seccomp user-notify available.
  `glassjail doctor` checks both. Development runs in a Lima VM on Linux 7.0
  (Landlock ABI 8); CI runs on GitHub's `ubuntu-24.04` images, amd64 and arm64.
- macOS: [Lima](https://lima-vm.io) (`brew install go lima`)
- Node 22+ only to change the dashboard (`web/`)

Kernel-dependent tests skip on machines without these features, unless
`GLASSJAIL_REQUIRE_KERNEL=1` is set (CI and `make test-vm` set it), in which
case they fail.

## Starting from nothing

On a machine that has never seen this project, in order:

```bash
brew install go lima                 # on macOS; on Linux, just Go
git clone https://github.com/PARTHSHARMA4010/GlassJail.git
cd GlassJail
make test                            # the tests that need no kernel features
```

On Linux that is already everything: `make build && ./bin/glassjail doctor`.

On macOS the sandbox itself needs a Linux kernel, so:

```bash
make vm                              # creates the VM and mounts this checkout
make test-vm                         # the whole suite, kernel tests included
make vm-shell                        # a shell in the VM, same path as here
```

`make vm` installs everything the project's own commands need — Go, Node,
python3, `bc`, git, curl — from `dev/lima.yaml`, so nothing else is
required by hand. The checkout can live anywhere: the VM mounts whatever
directory `make vm` was run from.

Two things are installed only when you want them:

```bash
cd web && npm ci                                      # to change the dashboard
make vm-shell                                         # then, inside the VM:
cd web && npx playwright install --with-deps chromium # for make test-browser
```

To push, the repository expects its own GitHub login rather than whatever
the machine's is, which is one command and one setting:

```bash
GH_CONFIG_DIR="$HOME/.config/gh-parthsharma4010" gh auth login
git config --local credential.helper \
  '!GH_CONFIG_DIR="$HOME/.config/gh-parthsharma4010" gh auth git-credential'
git config --local user.name  "Parth Sharma"
git config --local user.email "146720781+PARTHSHARMA4010@users.noreply.github.com"
```

## Common tasks

| Task | Command |
|---|---|
| Unit tests on the host | `make test` |
| Build the binary (this platform / Linux) | `make build` / `make build-linux` |
| `go vet` on darwin and both Linux architectures | `make vet` |
| Create or start the VM | `make vm` |
| Shell inside the VM (same path as the checkout) | `make vm-shell` |
| Full test suite inside the VM | `make test-vm` |
| The dashboard in a real browser | `make test-browser` (once: `cd web && npx playwright install chromium` inside the VM) |
| The checks behind the documentation's claims | the scripts in [dev/checks/](../dev/checks) — run any of them inside Linux |
| Rebuild the demo video | see [demo/README.md](../demo/README.md) |
| Fuzz a parser | `go test -run xxx -fuzz FuzzParse ./internal/policy/` (or `./internal/hostrule/`) |
| Build the dashboard | `make web` |
| Check the committed dashboard matches its source | `make web-check` |
| Build everything | `make all` |
| Check kernel support | `go run ./cmd/glassjail doctor` (inside Linux) |
| Stop / delete the VM | `make vm-stop` / `make vm-delete` |

The VM is disposable: `make vm-delete && make vm` rebuilds it from
`dev/lima.yaml`. The checkout is mounted read-write at the same absolute path,
so builds inside the VM see host edits immediately.

## The checks behind the claims

Everything the documentation asserts about real tools and real output comes
from a script in [dev/checks/](../dev/checks), each of which builds the
binary first and takes nothing from the machine it runs on:

| Script | What it answers |
|---|---|
| `smoke.sh` | Does every documented command behave, from a clean state? (41 checks) |
| `heavy.sh` | Do real tools work when the supervisor performs the file operations — a git commit, `tar`, `install`, `sed -i`, `truncate`, writes to devices — and are the protected paths still refused? |
| `realcheck.sh` | Do `go build`, `git`, `curl`, `node` and `npm` work under the default walls and through the proxy? |
| `approve-e2e.sh` | Does a prompt reach `glassjail watch`, and does answering it let the request through? |
| `bench.sh` | What do the walls and the file watching cost on a real build? |
| `walkthrough.sh`, `readme-transcripts.sh` | The transcripts in the documentation, produced rather than written |
| `agent-profile.sh` | What does a tool ask for, under a policy that allows nothing? |

## The dashboard

`web/` holds the dashboard (React, TypeScript, Vite). `make web` builds it into
`internal/ui/dist`, which is **committed**: that way building GlassJail needs
only Go, and `go install` gives a working binary. CI rebuilds the dashboard and
fails if the committed output no longer matches the source, so run `make web`
and commit the result whenever you change `web/`.

`make test-browser` drives both of them in headless Chromium: it builds
GlassJail, records a session, and checks the page renders with no console
errors, that the link's key is moved into a cookie and stripped from the
address, and that a request without it gets a 401. Every fault this
dashboard has had was a browser fault invisible to the Go tests, which is
what those tests are for. CI runs them on every push.

The same build serves two purposes:

- `glassjail ui` serves it over loopback and streams live updates.
- `glassjail report -html` inlines the script, the styles, and the session's
  data into one file that opens anywhere with no server. The page keeps a
  placeholder (`/*GLASSJAIL_DATA*/null`) for that data; leave it in place.

To work on the dashboard, `make web && glassjail ui` is the loop: the build
takes a second or two, and the page reloads against a real session with real
data. `npm run dev` serves the page with hot reload, but its API requests go
to the dev server rather than to `glassjail ui`, and the session data and the
approval endpoints are not there — so it is useful for layout and styling
only. `glassjail report -html` is the other quick way to see a page with real
data in it.
