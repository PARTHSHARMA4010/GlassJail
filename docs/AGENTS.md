# Running agents under GlassJail

What a tool needs is found by running it, not by guessing. This page records
what was observed, and how to work it out for any tool that is not listed.

## Set up a project for a known tool

```bash
glassjail policy init -profile claude        # or npm, git, or several: -profile claude,git
glassjail policy profiles                    # what each profile grants, and how it was checked
```

A profile starts from the strict policy — all network traffic through
GlassJail's proxy, unknown destinations paused for approval — and adds the
places the tool keeps its own state plus the destinations it talks to.

## What was observed

Each row comes from running the tool under a policy that allowed nothing and
reading the report. Kernel 7.0, Landlock ABI 8.

| Tool | Destinations it asked for | Its own state | Notes |
|---|---|---|---|
| Claude Code 2.1 (`claude -p`) | `api.anthropic.com:443` | `~/.claude`, `~/.claude.json` | Works under the walls. Spawns `ripgrep` to list files, which shows up in the process tree |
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

## Interactive agents

An agent that draws a full-screen interface works under the walls: it gets a
real terminal, can read its size, and can open `/dev/tty`.

Keep `glassjail run` in one terminal and answer prompts in another with
`glassjail watch`, or in a browser with `glassjail ui`. Prompts never
interrupt the agent's own screen.

Routine activity is not printed unless you pass `-v`, for the same reason;
blocked connections are always printed, and everything is recorded either way.
