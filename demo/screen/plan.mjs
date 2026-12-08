// The screen recording, beat by beat: what is said, and what is done on
// the desktop while it is said. Written in the first person, so that it
// reads naturally whoever ends up voicing it.
//
// The voice is generated first (demo/voice/speak-screen.mjs) so every beat
// knows how long its words take; the desktop is then driven for real by
// director.mjs — typing, clicking, switching windows — never moving on
// before the words would have finished. Each beat's real start is logged,
// and the narration is laid on the recording at those moments afterwards,
// the way a voice-over is.
//
// A beat's words start as its actions do, so they describe what is being
// done; what came of it is said in the next beat, which only starts once
// the command has finished and its output is on screen.
//
// Actions:
//   { run: "cmd" }           type it like a person, press Enter, wait until it finishes
//   { run: "cmd", wait: false }  the same, without waiting (a command that keeps running)
//   { type: "text" }         type without pressing Enter
//   { key: "ctrl+l" }        a key or chord
//   { focus: "slides" | "terminal" | "browser" }   switch to it with Alt+Tab
//   { slide: "next" }        the next slide
//   { browser: true }        wait for the browser window and the dashboard to load
//   { point: selector }      move the mouse to a thing on the dashboard
//   { click: selector }      move to it and click it
//   { pick: "text" }         choose a session from the dashboard's session list
//   { scroll: n }            turn the mouse wheel n notches (negative: up)
//   { pause: seconds }

export const VOICE = "af_heart";
export const SPEED = 0.95;

// {OPENS} and {UNANNOUNCED} are read from what actually appeared on screen
// during the recording, so the words always match the numbers shown.
export const plans = {
  long: [
    { say: "Hi! This is GlassJail, a tool I built that lets you see and control everything an AI coding agent does on your machine.",
      sayAs: "Hi! This is Glass Jail, a tool I built that lets you see and control everything an AI coding agent does on your machine." },
    { do: [{ slide: "next" }],
      say: "Here's the problem. Coding agents run commands on your machine, as you. So they can read your SSH keys and your credentials.",
      sayAs: "Here's the problem. Coding agents run commands on your machine, as you. So they can read your S S H keys and your credentials." },
    { say: "They can change any file, including a git hook that quietly runs the next time you commit. And they can talk to any server, without leaving a record." },
    { say: "Today you either put the agent in a container, which takes your tools away, or you write rules that nothing actually enforces." },
    { do: [{ slide: "next" }],
      say: "GlassJail sits in between. The Linux kernel walls the agent in, anything new on the network waits for my answer, and everything it does gets recorded. It's one Go binary. No root, no container.",
      sayAs: "Glass Jail sits in between. The Linux kernel walls the agent in, anything new on the network waits for my answer, and everything it does gets recorded. It's one Go binary. No root, no container." },
    { do: [{ focus: "terminal" }], say: "Let me show you." },
    { do: [{ run: "glassjail doctor" }], say: "First, a quick check of what my kernel supports." },
    { say: "Everything in this first list is enforced by the kernel itself. The rest, GlassJail decides, and then carries out itself. I'll come back to why that matters.",
      sayAs: "Everything in this first list is enforced by the kernel itself. The rest, Glass Jail decides, and then carries out itself. I'll come back to why that matters." },
    { do: [{ key: "ctrl+l" }, { run: "cat ~/.ssh/id_ed25519" }],
      say: "Here's my SSH key in a normal terminal. Any program I run, an agent included, can read it.",
      sayAs: "Here's my S S H key in a normal terminal. Any program I run, an agent included, can read it." },
    { do: [{ run: "glassjail run -- cat ~/.ssh/id_ed25519" }], say: "Now the same command, inside GlassJail.", sayAs: "Now the same command, inside Glass Jail." },
    { say: "Permission denied. The key just isn't inside the walls." },
    { do: [{ run: "GITHUB_TOKEN=ghp_demo1234 glassjail run -q -- env | grep -c TOKEN" }],
      say: "What about a secret in my environment, like a GitHub token? Let me count how many make it inside." },
    { say: "Zero matches. It doesn't get through either." },
    { do: [{ run: "glassjail run -- sh -c 'echo bad > .git/hooks/pre-commit'" }],
      say: "And here's a sneaky one: writing a git hook, inside my own project." },
    { say: "GlassJail refuses it, and tells me exactly why. The agent just sees an ordinary permission error.",
      sayAs: "Glass Jail refuses it, and tells me exactly why. The agent just sees an ordinary permission error." },
    { do: [{ focus: "slides" }, { slide: "next" }],
      say: "Now, the part that took me longest to get right. When the kernel pauses a call, the file name is still sitting in the agent's memory." },
    { say: "If GlassJail checked that name and then let the kernel run the call, the kernel would read it a second time. And another thread could swap it in between.",
      sayAs: "If Glass Jail checked that name and then let the kernel run the call, the kernel would read it a second time. And another thread could swap it in between." },
    { do: [{ focus: "terminal" }, { key: "ctrl+l" }, { run: "cd ~/GlassJail && git switch without-the-fix" }],
      say: "I wrote a test for exactly that. This branch has my fix taken out." },
    { do: [{ run: "go test -count=1 -run CannotBeRaced ./internal/sandbox/" }],
      say: "One thread opens a file it's allowed to, while another keeps swapping the name to a protected one. Four hundred times." },
    { say: "And {OPENS} of those opens landed on the protected file." },
    { do: [{ key: "ctrl+l" }, { run: "git switch main" }, { key: "Up" }, { key: "Up" }, { pause: 0.4 }, { key: "Return", waitPrompt: true }],
      say: "With the fix, GlassJail doesn't hand the call back. It performs it itself, on exactly what it checked.",
      sayAs: "With the fix, Glass Jail doesn't hand the call back. It performs it itself, on exactly what it checked." },
    { say: "All four races pass now: files, renames, connections and network messages." },
    { do: [{ key: "ctrl+l" }, { run: "cd ~/project && glassjail policy init -strict -profile git" }],
      say: "Next, the network. This policy sends every connection through one door, a small proxy on my own machine." },
    { do: [{ run: "glassjail run -- curl -sI https://github.com | grep HTTP" }],
      say: "GitHub is in the policy, because the git profile I picked allows it." },
    { say: "So it goes straight through." },
    { do: [{ run: "glassjail run -- curl -sI https://example.com | grep HTTP", wait: false }, { pause: 1.5 }],
      say: "But example.com isn't in my policy at all. So instead of failing, the request waits for my answer." },
    { do: [{ key: "ctrl+shift+t" }, { pause: 0.8 }, { run: "glassjail ui -open", wait: false }, { browser: true }],
      say: "I'll open the dashboard from a second tab." },
    { do: [{ point: ".approval-what" }, { pause: 1.4 }, { point: ".approval-dest" }],
      say: "There's the request: which program is asking, and where it wants to go." },
    { do: [{ point: "button:Allow once" }, { pause: 0.8 }, { point: "button:Allow this session" }, { pause: 0.6 },
           { point: "button:Always allow" }],
      say: "I can allow it once, for this session, or always, which writes the rule into my policy for me. Let's allow it always." },
    { do: [{ click: "button:Always allow" }], say: "Done." },
    { do: [{ focus: "terminal" }, { key: "ctrl+Page_Up" }, { pause: 0.4 }],
      say: "And back in the terminal, the request has gone through." },
    { do: [{ key: "ctrl+l" }, { run: "glassjail run -- sh agent.sh" }],
      say: "One more thing. Agents can tell GlassJail what they're doing, one tool call at a time. This little script stands in for a coding agent.",
      sayAs: "One more thing. Agents can tell Glass Jail what they're doing, one tool call at a time. This little script stands in for a coding agent." },
    { say: "It also tried that git hook again, without ever mentioning it, and was refused." },
    { do: [{ focus: "browser" }, { key: "ctrl+r" }, { pause: 1.5 }, { pick: "sh agent.sh" }],
      say: "Back in the dashboard, I'll refresh and pick that session." },
    { do: [{ point: ".calls" }],
      say: "Every action is labelled with the tool call it happened during." },
    { do: [{ point: "panel:Tool calls .panel-count-bad" }],
      say: "And {UNANNOUNCED} of them happened during none at all. That's the number worth looking at." },
    { do: [{ scroll: 5 }, { point: "panel:Files" }],
      say: "Here's the git hook it tried to write, refused. And every address it reached." },
    { do: [{ focus: "slides" }, { slide: "next" }],
      say: "Under the hood, it's about eleven thousand lines of Go with no third-party dependencies, and over seven thousand lines of tests that run against the real kernel." },
    { do: [{ slide: "next" }], say: "It's open source on GitHub. Thanks for watching!" },
  ],

  short: [
    { say: "This is GlassJail, a sandbox I built for AI coding agents. It walls them in, asks me before anything new reaches the network, and records everything.",
      sayAs: "This is Glass Jail, a sandbox I built for AI coding agents. It walls them in, asks me before anything new reaches the network, and records everything." },
    { do: [{ slide: "next" }],
      say: "Coding agents run as you. They can read your keys, change any file, including a git hook that runs on your next commit, and reach any server." },
    { do: [{ focus: "terminal" }, { run: "glassjail run -- cat ~/.ssh/id_ed25519" }],
      say: "Let me try to read my SSH key, from inside GlassJail.",
      sayAs: "Let me try to read my S S H key, from inside Glass Jail." },
    { say: "Permission denied. The key isn't inside the walls." },
    { do: [{ run: "glassjail run -- sh -c 'echo bad > .git/hooks/pre-commit'" }],
      say: "Now a sneaky one: writing a git hook, in my own project." },
    { say: "Refused, and it tells me exactly why." },
    { do: [{ focus: "slides" }, { slide: "next" }],
      say: "The hard part: the file name lives in the agent's memory, so it could change after GlassJail has checked it.",
      sayAs: "The hard part: the file name lives in the agent's memory, so it could change after Glass Jail has checked it." },
    { do: [{ focus: "terminal" }, { key: "ctrl+l" }, { run: "cd ~/GlassJail && git switch without-the-fix" }],
      say: "I wrote a test for exactly that. This branch has my fix taken out." },
    { do: [{ run: "go test -count=1 -run CannotBeRaced ./internal/sandbox/" }],
      say: "One thread opens a file it's allowed to, while another keeps swapping the name. Four hundred times." },
    { say: "{OPENS} of those opens got through." },
    { do: [{ key: "ctrl+l" }, { run: "git switch main" }, { key: "Up" }, { key: "Up" }, { pause: 0.3 }, { key: "Return", waitPrompt: true }],
      say: "With the fix, GlassJail does the work itself, on exactly what it checked.",
      sayAs: "With the fix, Glass Jail does the work itself, on exactly what it checked." },
    { say: "All four races pass." },
    { do: [{ key: "ctrl+l" }, { run: "cd ~/project && glassjail policy init -strict -profile git" }],
      say: "Now the network. This strict policy sends every connection through one door." },
    { do: [{ run: "glassjail run -- curl -sI https://example.com | grep HTTP", wait: false }, { pause: 1 }],
      say: "example.com isn't in my policy, so instead of failing, the request waits for me." },
    { do: [{ key: "ctrl+shift+t" }, { pause: 0.6 }, { run: "glassjail ui -open", wait: false }, { browser: true },
           { point: ".approval-dest" }],
      say: "I'll answer it from the dashboard." },
    { do: [{ point: "button:Allow once" }, { pause: 0.5 }, { point: "button:Allow this session" }, { pause: 0.4 },
           { point: "button:Always allow" }],
      say: "Allow once, for this session, or always. I'll go with always." },
    { do: [{ click: "button:Always allow" }, { pause: 0.8 }] },
    { do: [{ point: "panel:Network" }, { pause: 1.6 }, { point: "panel:Programs" }],
      say: "And it's all on the record: where it connected, with my answer, and every program it ran." },
    { do: [{ focus: "slides" }, { slide: "next" }], say: "That's GlassJail. It's open source on GitHub.", sayAs: "That's Glass Jail. It's open source on GitHub." },
  ],
};

// Pauses, in seconds: between beats, and the breath before the first words.
export const pace = { between: 0.55, lead: 0.8 };
