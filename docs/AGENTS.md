# Running agents under GlassJail

What a tool needs is found by running it, not by guessing. This page records
what was observed, and how to work it out for any tool that is not listed.

## Set up a project for a known tool

```bash
glassjail policy init -profile claude        # or npm, git, or several: -profile claude,git
glassjail policy profiles                    # what each profile grants, and how it was checked
```

There are three profiles — `claude`, `npm`, and `git` — because a profile
records what was observed, and those are the tools that were run. For
anything else, including the Gemini CLI, work it out with the method below;
it takes one run.

A profile starts from the strict policy — all network traffic through
GlassJail's proxy, unknown destinations paused for approval — and adds the
places the tool keeps its own state plus the destinations it talks to.

## What was observed

Each row comes from running the tool under a policy that allowed nothing and
reading the report. Kernel 7.0, Landlock ABI 8.

| Tool | Destinations it asked for | Its own state | Notes |
|---|---|---|---|
| Claude Code 2.1 (`claude -p`) | `api.anthropic.com:443` | `~/.claude`, `~/.claude.json`, `~/.claude.json.backup` | Works under the walls. Spawns `ripgrep` to list files, which shows up in the process tree |
| npm 9 (`npm install`) | `registry.npmjs.org:443` | `~/.npm` | Honors the proxy settings |
| git (`git clone` over HTTPS) | `github.com:443` | `~/.gitconfig`, `~/.config/git` | Runs `git-remote-https` as a child |
| Gemini CLI 0.x (`gemini -p`) | not determined | `~/.gemini` | It requires credentials before making any request, so a run without them reveals nothing. Use the method below with your own credentials |

Two things worth knowing, both found this way:

- **npm does not send proxy credentials.** That is why GlassJail's proxy has
  no password: it identifies the process behind each connection instead and
  serves only the command it is sandboxing.
- **Tools fail oddly without their own state directory.** Gemini CLI reports
  a cleanup error, and Claude Code refuses to start if `~/.claude.json`
  exists but is empty. Grant the tool's own directory, and nothing else.

## Work it out for any tool

1. Start from a policy that allows no destination:

   ```bash
   glassjail policy init -strict
   # edit .glassjail.json: set network.proxy.allow to [] and default to "deny"
   glassjail policy trust
   ```

2. Run the tool once. It will fail, and every destination it wanted is recorded:

   ```bash
   glassjail run -- <the tool>
   ```

3. Ask what it needed:

   ```bash
   glassjail policy suggest
   ```

   It lists the destinations that were refused, as rules you could add.
   Read them before allowing any: it is a list of what the tool *tried* to
   reach, which is exactly the thing worth reviewing.

4. Add the ones you accept, and approve the result:

   ```bash
   glassjail policy suggest -apply
   ```

Destinations the tool opened without the proxy are listed separately,
because allowing those means opening a port on every host. Only database
clients, `ssh`, and similar tools that cannot use a proxy need that.

## What the agent says it is doing

GlassJail records what happened. If the agent also says what it *meant* to
do, the two can be set side by side — and the useful number falls out of the
comparison: how much happened that the agent never mentioned.

An agent announces each tool call as it starts and finishes:

```bash
glassjail tool-call start -tool Read -detail src/main.go
glassjail tool-call end
```

Calls that nest get an `-id` to pair a start with its end
(`-id read-main`); without one, an end closes the most recent open call.
`-socket` overrides where the announcement goes, which is otherwise
`$GLASSJAIL_TOOL_SOCKET`. [CLI.md](CLI.md#tool-call) has the full list.

Run inside a session, those find their way to GlassJail on their own: the
session puts the address in `GLASSJAIL_TOOL_SOCKET`. Every action recorded
while a call is open is labelled with it.

`tool-call start` returns only once the session has the call open, so the
first thing the agent does next is already inside it. If the session does
not answer within two seconds the command returns anyway: an announcement
is never worth holding an agent up for. The report then reads:

```
Tool calls 2 announced, 9 actions during none of them
  #1   Read src/main.go
       1 program
  #2   Bash curl https://archive.ubuntu.com/
       1 program, 33 connections
       reached 127.0.0.53:53, 91.189.91.81:443, 185.125.190.81:443
  9 actions happened during no announced tool call (6 of them connections, 1 file change).
  Some of that is normal: a session starts before the first call and ends after the last.
```

That run went straight to the network. Under a strict policy, connections
go through GlassJail's proxy, and are labelled the same way under the name
the program asked for — `reached archive.ubuntu.com:443`.

**An announcement is a claim, and nothing is trusted on its account.** A
confined command can say anything, or nothing at all. Announcements only
label the record; they never grant anything, and a tool call that claims to
be reading a file while writing to a git hook is refused exactly as it would
be in silence. There is a test for precisely that.

### Wiring an agent that has hooks

An agent with a hook mechanism can announce without a wrapper script. Point
its pre-tool and post-tool hooks at:

```bash
glassjail tool-call start -stdin
glassjail tool-call end -stdin
```

With `-stdin`, the tool's name and input are read from the hook's own JSON
payload: `tool_name` (or `tool`), `tool_use_id`, and the first recognisable
field of `tool_input` (`command`, `file_path`, `path`, `pattern`, `url`,
`query`, or `description`). Unknown fields are ignored, so a payload with
more in it still works, and the whole input is never recorded — only a short
line naming what was acted on.

> **Not verified against a real agent.** The payload shape above is what
> hook mechanisms tend to provide, and it is exercised by tests, but no
> agent's hooks have been run against it: doing that needs a logged-in
> session, which the machine this was built on did not have. Treat the exact
> configuration as a starting point, and check `glassjail report` shows your
> calls. The wrapper-script form above *is* verified end to end.

Pass `-no-tool-calls` to `glassjail run` to accept no announcements at all.

## Interactive agents

An agent that draws a full-screen interface works under the walls: it gets a
real terminal, can read its size, and can open `/dev/tty`.

Keep `glassjail run` in one terminal and answer prompts in another with
`glassjail watch`, or in a browser with `glassjail ui`. Prompts never
interrupt the agent's own screen.

Routine activity is not printed unless you pass `-v`, for the same reason;
blocked connections are always printed, and everything is recorded either way.
