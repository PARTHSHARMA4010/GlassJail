// The demo, scene by scene: what is on screen, what is said, and what
// happens at each line. One file drives everything — the voice is generated
// from it (demo/voice/speak.mjs), the timings come out of the voice, and the
// browser plays the picture to those timings (web/scripts/film.mjs) — so the
// words and the picture cannot drift apart.
//
// A line is { text } for the caption, with an optional { say } when it should
// be pronounced differently from how it is written, and optional cues: what
// to do on screen when the line starts, or `at: "end"` once it has been said.
//
// Scene kinds:
//   slide    a title with cards, lit one at a time        cue { card: i }
//   term     real terminal output from demo/captured.js   cue { type: id } { mark: "regex" } { unmark: true }
//   diagram  the decide-then-act picture                  cue { step: n }
//   ui       the live dashboard itself                     cue { focus: selector } { click: text } { session: text } { clear: true }

export const VOICE = "af_heart";
// A shade slower than the model's own pace, which is brisk for explaining.
export const SPEED = 0.94;

// The chapter label above each caption, numbered as the reference video does.
export const scenes = {
  intro: {
    kind: "slide", chapter: "Welcome", kicker: "Demo walkthrough", layout: "title",
    title: "GlassJail",
    sub: "See and control everything your AI coding agent does.",
    foot: "Parth Sharma · github.com/PARTHSHARMA4010/GlassJail",
    lines: [
      { text: "Welcome. This video walks you through GlassJail from start to finish: the problem, how it works, and a live demo.",
        say: "Welcome. This video walks you through Glass Jail from start to finish: the problem, how it works, and a live demo." },
    ],
  },

  problem: {
    kind: "slide", chapter: "The problem", kicker: "The problem", layout: "grid",
    title: "Your coding agent runs with everything you have",
    cards: [
      { title: "Your keys", body: "SSH keys, cloud credentials, and tokens in your environment." },
      { title: "Your repository", body: "Including a git hook, which runs the next time you commit." },
      { title: "Your network", body: "Any address on the internet, with no record of which." },
    ],
    lines: [
      { text: "AI coding agents now run commands on your machine all day. They install packages, run tests, and edit your files." },
      { text: "To do that, they run as you. Whatever you can read, they can read.", cues: [{ card: 0 }] },
      { text: "Whatever you can change, they can change, including files that run later, like a git hook that runs on your next commit.", cues: [{ card: 1 }] },
      { text: "And they can reach any address on the internet, with no record of where they went.", cues: [{ card: 2 }] },
    ],
  },

  today: {
    kind: "term", chapter: "What happens today", title: "an ordinary terminal",
    lines: [
      { text: "Here is an ordinary terminal, which is exactly what an agent gets.", cues: [{ type: "problem_read" }] },
      { text: "It can read your private SSH key.", say: "It can read your private S S H key.", cues: [{ mark: "PRIVATE KEY" }] },
      { text: "And it can write a git hook.", cues: [{ type: "problem_hook" }] },
      { text: "Nothing stops it, and nothing records that it happened.", cues: [{ mark: "^written" }] },
      { text: "Today the choice is a container, which takes your tools away, or a list of rules that nothing enforces.", cues: [{ unmark: true }] },
    ],
  },

  idea: {
    kind: "slide", chapter: "The idea", kicker: "The idea", layout: "list",
    title: "Walls, a doorman, and a flight recorder",
    cards: [
      { title: "1 · Walls", body: "The Linux kernel limits where the agent can read, write and run programs." },
      { title: "2 · Ask", body: "A network address it has never used waits for your answer." },
      { title: "3 · Record", body: "Every program, connection and file change, with the reason for each decision." },
      { title: "4 · Compare", body: "What the agent said it was doing, next to what it actually did." },
    ],
    lines: [
      { text: "GlassJail is one small program that runs your agent for you. No root access, no container, nothing running in the background.",
        say: "Glass Jail is one small program that runs your agent for you. No root access, no container, nothing running in the background." },
      { text: "One: walls. The Linux kernel itself limits where the agent can read, write, and run programs.", cues: [{ card: 0 }] },
      { text: "Two: it asks. A network address the agent has never used waits until you say yes.", cues: [{ card: 1 }] },
      { text: "Three: it records every program, connection and file change, with the reason for each decision.", cues: [{ card: 2 }] },
      { text: "And four: it compares what the agent said it was doing with what actually happened.", cues: [{ card: 3 }] },
    ],
  },

  kernel: {
    kind: "term", chapter: "Your kernel", title: "glassjail doctor",
    lines: [
      { text: "It starts by checking what your kernel can do.", cues: [{ type: "doctor" }] },
      { text: "These protections are enforced by the kernel itself, so they hold even if GlassJail has a bug.",
        say: "These protections are enforced by the kernel itself, so they hold even if Glass Jail has a bug.",
        cues: [{ mark: "Enforced by the kernel|✓" }] },
      { text: "These are decisions no kernel rule can express. GlassJail makes them, and then carries them out itself.",
        say: "These are decisions no kernel rule can express. Glass Jail makes them, and then carries them out itself.",
        cues: [{ mark: "Enforced by GlassJail|·|The kernel never|Calls that cannot" }] },
    ],
  },

  walls: {
    kind: "term", chapter: "The walls", title: "glassjail run",
    lines: [
      { text: "Now the same agent, inside GlassJail. First, the private key.",
        say: "Now the same agent, inside Glass Jail. First, the private key.", cues: [{ type: "walls_secret" }] },
      { text: "Permission denied. The key is not inside the walls, so it cannot be read.", cues: [{ mark: "Permission denied" }] },
      { text: "Secrets in your environment don't reach it either.", cues: [{ unmark: true }, { type: "walls_token" }] },
      { text: "Zero matches for the token.", cues: [{ mark: "^0$" }] },
      { text: "And the build still works, because this is your own machine with most of it taken away, not a container.",
        cues: [{ unmark: true }, { type: "walls_work" }, { mark: "the build still works" }] },
    ],
  },

  gap: {
    kind: "slide", chapter: "Files that run later", kicker: "Files that run later", layout: "list",
    title: "The kernel can only say yes",
    cards: [
      { title: "Rules only grant access", body: "There is no way to say: this folder, except that one file." },
      { title: "A git hook lives in the project", body: "And the agent must be able to edit the project." },
      { title: "So GlassJail is asked first", body: "For those paths, the kernel pauses the call and asks GlassJail." },
    ],
    lines: [
      { text: "There is one gap. The kernel's rules only ever grant access. They cannot say: this folder, except that one file.", cues: [{ card: 0 }] },
      { text: "And a git hook lives inside the project, which the agent has to be able to edit.", cues: [{ card: 1 }] },
      { text: "So for those paths, GlassJail uses a second kernel feature: the kernel pauses the call and asks GlassJail first.",
        say: "So for those paths, Glass Jail uses a second kernel feature: the kernel pauses the call and asks Glass Jail first.",
        cues: [{ card: 2 }] },
    ],
  },

  hook: {
    kind: "term", chapter: "Files that run later", title: "glassjail run",
    lines: [
      { text: "Watch the agent try to write the hook.", cues: [{ type: "walls_hook" }] },
      { text: "GlassJail refuses it, and says exactly why: the policy protects the hooks folder.",
        say: "Glass Jail refuses it, and says exactly why: the policy protects the hooks folder.",
        cues: [{ mark: "deny  write" }] },
      { text: "The agent sees an ordinary permission error. You see the reason, and so does the record.",
        cues: [{ mark: "Permission denied|recorded" }] },
    ],
  },

  hard: {
    kind: "diagram", chapter: "The hard part", kicker: "The hard part", phase: "problem",
    title: "Deciding is not enough",
    lines: [
      { text: "This next part took the longest to get right." },
      { text: "When the kernel pauses a call, the file name is still sitting in the agent's memory.", cues: [{ step: 1 }] },
      { text: "GlassJail reads it, and decides.", say: "Glass Jail reads it, and decides.", cues: [{ step: 2 }] },
      { text: "But if GlassJail then handed the call back, the kernel would read that memory a second time.",
        say: "But if Glass Jail then handed the call back, the kernel would read that memory a second time.", cues: [{ step: 3 }] },
      { text: "A program could change the name in between, and the decision and the action would be about two different files.", cues: [{ step: 4 }] },
    ],
  },

  race: {
    kind: "term", chapter: "The hard part", title: "go test · the old approach",
    lines: [
      { text: "Here is a test of exactly that. One thread opens a file the policy allows, while another keeps changing the name to a protected one, four hundred times.",
        cues: [{ type: "race_before" }] },
      { text: "With the old approach, {OPENS} of those four hundred opens landed on the protected file.", cues: [{ mark: "landed" }] },
    ],
  },

  fix: {
    kind: "diagram", chapter: "The hard part", kicker: "The fix", phase: "fix",
    title: "Decide and act in one step",
    lines: [
      { text: "So GlassJail stopped handing the call back. It opens the file it checked, itself, and hands the agent the result.",
        say: "So Glass Jail stopped handing the call back. It opens the file it checked, itself, and hands the agent the result.",
        cues: [{ step: 5 }] },
      { text: "For a network connection, it connects the agent's own socket to the address it checked." },
      { text: "The kernel never runs the call, so there is nothing left to change.", cues: [{ step: 6 }] },
    ],
  },

  fixed: {
    kind: "term", chapter: "The hard part", title: "go test · now",
    lines: [
      { text: "Now the same tests pass every time, for files, renames, connections and network messages.",
        cues: [{ type: "race_after" }, { mark: "PASS" }] },
      { text: "A refusal was always exact. Now an approval is exact too." },
    ],
  },

  network: {
    kind: "term", chapter: "The doorman", title: "glassjail run · strict policy",
    lines: [
      { text: "Next, the network. With a strict policy, every connection goes through one door: a small proxy on your own machine.",
        cues: [{ type: "net_allowed" }] },
      { text: "An allowed address goes straight through.", cues: [{ mark: "http_code=200" }] },
      { text: "A denied one is refused in milliseconds, and the reason is written down.",
        cues: [{ unmark: true }, { type: "net_denied" }, { mark: "net deny" }] },
      { text: "And a program that tries to go around the proxy can't. The kernel only lets it reach the proxy's port.",
        cues: [{ unmark: true }, { type: "net_direct" }, { mark: "direct deny" }] },
    ],
  },

  approve: {
    kind: "ui", chapter: "Live approval", session: "live",
    lines: [
      { text: "An address the policy has never seen waits for you. Here it is, live, in the dashboard.", cues: [{ focus: ".approval-card" }] },
      { text: "Which program is asking, and where it wants to go.", cues: [{ focus: ".approval-what, .approval-dest" }] },
      { text: "You can allow it once, for this session, or always, which writes the rule into the policy for you.", cues: [{ focus: ".approval-actions" }] },
      { text: "Let's allow it once.", hold: 1.6, cues: [{ click: "Allow once" }] },
      { text: "The connection goes through, and the decision is recorded with everything else.", cues: [{ at: 0.6, focus: "panel:Network" }] },
    ],
  },

  record: {
    kind: "ui", chapter: "The flight recorder", session: "agent",
    lines: [
      { text: "Every session is recorded. Here is a complete agent session from earlier.", cues: [{ session: "agent" }, { at: 1.2, clear: true }] },
      { text: "At the top: how it ended, how long it ran, and how many connections were blocked.", cues: [{ focus: ".status-row" }] },
      { text: "The files panel shows the git hook it was refused, and why.", cues: [{ focus: "panel:Files" }] },
      { text: "The network panel lists every address, with the bytes sent and received.", cues: [{ focus: "panel:Network" }] },
      { text: "And the timeline shows every program it ran, in order.", cues: [{ focus: "panel:Timeline" }] },
    ],
  },

  intent: {
    kind: "ui", chapter: "Said versus did", session: "agent",
    lines: [
      { text: "Agents can also tell GlassJail what they're doing, one tool call at a time.",
        say: "Agents can also tell Glass Jail what they're doing, one tool call at a time.", cues: [{ focus: "panel:Tool calls" }] },
      { text: "Every action is then labelled with the call it happened during.", cues: [{ focus: ".calls" }] },
      { text: "Which gives you the number that matters: six actions happened during no announced call at all.",
        cues: [{ focus: "panel:Tool calls", pulse: "panel:Tool calls .panel-count-bad" }] },
      { text: "And an announcement never grants anything. A call that says it's reading a file is still refused if it writes to a git hook.",
        cues: [{ clear: true }] },
    ],
  },

  built: {
    kind: "slide", chapter: "How it's built", kicker: "How it's built", layout: "stats",
    title: "Written against the kernel, not around it",
    stats: [
      { value: "0", label: "third-party dependencies" },
      { value: "{GO}", label: "lines of Go" },
      { value: "{TESTS}", label: "lines of tests, on the real kernel" },
      { value: "2", label: "processor architectures in CI" },
    ],
    lines: [
      { text: "GlassJail is written in Go, with no third-party dependencies at all.",
        say: "Glass Jail is written in Go, with no third-party dependencies at all.", cues: [{ card: 0 }] },
      { text: "The kernel interfaces, the filter, the proxy and the dashboard server are built directly on the standard library.", cues: [{ card: 1 }] },
      { text: "Over seven thousand lines of tests run against the real kernel, on two processor architectures, plus browser tests for the dashboard.",
        cues: [{ card: 2 }, { at: 4.5, card: 3 }] },
      { text: "And every design decision, including the ones that turned out to be wrong, is written down in the repository.", cues: [{ card: -1 }] },
    ],
  },

  questions: {
    kind: "slide", chapter: "Questions you'll get", kicker: "Presenting it", layout: "list",
    title: "Questions you'll get",
    cards: [
      { title: "“Isn't this just a container?”", body: "No. It uses your own tools and files, with most of the machine taken away." },
      { title: "“What if GlassJail has a bug?”", body: "The walls are kernel rules, set before the agent starts. They hold anyway." },
      { title: "“Can a program change its mind after the check?”", body: "No. GlassJail acts on exactly what it checked, and four tests prove it." },
      { title: "“Does it read my traffic?”", body: "No. It sees where connections go and how much data moves, never what's inside." },
    ],
    lines: [
      { text: "A few questions you're likely to get." },
      { text: "Isn't this just a container? No. It uses your own tools and files, with most of the machine taken away.", cues: [{ card: 0 }] },
      { text: "What if GlassJail has a bug? The walls are kernel rules, set before the agent starts, so they hold anyway.",
        say: "What if Glass Jail has a bug? The walls are kernel rules, set before the agent starts, so they hold anyway.", cues: [{ card: 1 }] },
      { text: "Can a program change a file name after the check? No. GlassJail acts on exactly what it checked.",
        say: "Can a program change a file name after the check? No. Glass Jail acts on exactly what it checked.", cues: [{ card: 2 }] },
      { text: "And does it read your traffic? No. It sees where connections go and how much data moves, never what's inside.", cues: [{ card: 3 }] },
    ],
  },

  close: {
    kind: "slide", chapter: "Thank you", kicker: "Open source · MIT", layout: "title",
    title: "GlassJail",
    sub: "See and control everything your AI coding agent does.",
    foot: "github.com/PARTHSHARMA4010/GlassJail",
    lines: [
      { text: "That's GlassJail. See and control everything your AI coding agent does. It's all on GitHub.",
        say: "That's Glass Jail. See and control everything your AI coding agent does. It's all on GitHub." },
    ],
  },

  // ── The short cut reuses the same scenes, with fewer words ────────────
  introShort: {
    kind: "slide", chapter: "Welcome", kicker: "Demo", layout: "title",
    title: "GlassJail",
    sub: "Kernel walls, live approvals and a complete record, for AI coding agents.",
    foot: "github.com/PARTHSHARMA4010/GlassJail",
    lines: [
      { text: "This is GlassJail: kernel walls, live approvals, and a complete record, for AI coding agents.",
        say: "This is Glass Jail: kernel walls, live approvals, and a complete record, for AI coding agents." },
    ],
  },
  problemShort: {
    kind: "slide", chapter: "The problem", kicker: "The problem", layout: "grid",
    title: "Your coding agent runs with everything you have",
    cards: [
      { title: "Your keys", body: "SSH keys, cloud credentials, and tokens in your environment." },
      { title: "Your repository", body: "Including a git hook, which runs the next time you commit." },
      { title: "Your network", body: "Any address on the internet, with no record of which." },
    ],
    lines: [
      { text: "Coding agents run commands as you. Whatever you can read, they can read.", cues: [{ card: 0 }] },
      { text: "Whatever you can change, they can change, including a git hook that runs on your next commit.", cues: [{ card: 1 }] },
      { text: "And they can reach anything on the internet, with no record of where they went.", cues: [{ card: 2 }] },
      { text: "Today the choice is a container, which takes your tools away, or rules that nothing enforces.", cues: [{ card: -1 }] },
    ],
  },
  ideaShort: {
    kind: "slide", chapter: "The idea", kicker: "The idea", layout: "list",
    title: "Walls, a doorman, and a flight recorder",
    cards: [
      { title: "1 · Walls", body: "The Linux kernel limits where the agent can read, write and run programs." },
      { title: "2 · Ask", body: "A network address it has never used waits for your answer." },
      { title: "3 · Record", body: "Every program, connection and file change, with the reason for each decision." },
      { title: "4 · Compare", body: "What the agent said it was doing, next to what it actually did." },
    ],
    lines: [
      { text: "GlassJail is one small program that runs your agent for you. No root, no container.",
        say: "Glass Jail is one small program that runs your agent for you. No root, no container." },
      { text: "The kernel walls it in, a new address waits for your answer, everything is recorded, and what it said is compared with what it did.",
        cues: [{ card: 0 }, { at: 1.6, card: 1 }, { at: 3.6, card: 2 }, { at: 5.2, card: 3 }] },
    ],
  },
  wallsShort: {
    kind: "term", chapter: "The walls", title: "glassjail run",
    lines: [
      { text: "Inside GlassJail, the private key is out of reach.",
        say: "Inside Glass Jail, the private key is out of reach.", cues: [{ type: "walls_secret" }, { mark: "Permission denied" }] },
      { text: "And the git hook is refused, with the reason recorded.",
        cues: [{ unmark: true }, { type: "walls_hook" }, { mark: "deny  write" }] },
    ],
  },
  hardShort: {
    kind: "diagram", chapter: "The hard part", kicker: "The hard part", phase: "problem",
    title: "Deciding is not enough",
    lines: [
      { text: "The hard part: the file name lives in the agent's memory.", cues: [{ step: 1 }, { at: 1.5, step: 2 }] },
      { text: "If GlassJail handed the call back, the kernel would read it a second time, and a program could change it in between.",
        say: "If Glass Jail handed the call back, the kernel would read it a second time, and a program could change it in between.",
        cues: [{ step: 3 }, { at: 3.2, step: 4 }] },
    ],
  },
  raceShort: {
    kind: "term", chapter: "The hard part", title: "go test · the old approach",
    lines: [
      { text: "In this test, {OPENS} of four hundred opens landed on the protected file.", cues: [{ type: "race_before" }, { mark: "landed" }] },
    ],
  },
  fixShort: {
    kind: "diagram", chapter: "The fix", kicker: "The fix", phase: "fix",
    title: "Decide and act in one step",
    lines: [
      { text: "So GlassJail does the work itself, on exactly what it checked. Now the tests pass every time.",
        say: "So Glass Jail does the work itself, on exactly what it checked. Now the tests pass every time.",
        cues: [{ step: 5 }, { at: 3.5, step: 6 }] },
    ],
  },
  networkShort: {
    kind: "term", chapter: "The doorman", title: "glassjail run · strict policy",
    lines: [
      { text: "With a strict policy, the network has one door. An allowed address goes straight through.",
        cues: [{ type: "net_allowed" }, { mark: "http_code=200" }] },
      { text: "A denied one is refused, with the reason written down.",
        cues: [{ unmark: true }, { type: "net_denied" }, { mark: "net deny" }] },
    ],
  },
  approveShort: {
    kind: "ui", chapter: "Live approval", session: "live",
    lines: [
      { text: "An address the policy has never seen waits for you in the dashboard.", cues: [{ focus: ".approval-card" }] },
      { text: "Allow it once, for the session, or always.", hold: 1.6, cues: [{ focus: ".approval-actions" }, { at: "end", click: "Allow once" }] },
      { text: "It goes through, and the answer is recorded.", cues: [{ at: 0.4, focus: "panel:Network" }] },
    ],
  },
  intentShort: {
    kind: "ui", chapter: "Said versus did", session: "agent",
    lines: [
      { text: "And every action is labelled with the tool call the agent announced.", cues: [{ session: "agent" }, { at: 1.2, focus: "panel:Tool calls" }] },
      { text: "Here, six happened during none of them.",
        cues: [{ focus: "panel:Tool calls", pulse: "panel:Tool calls .panel-count-bad" }] },
    ],
  },
  builtShort: {
    kind: "slide", chapter: "How it's built", kicker: "How it's built", layout: "stats",
    title: "Written against the kernel, not around it",
    stats: [
      { value: "0", label: "third-party dependencies" },
      { value: "{GO}", label: "lines of Go" },
      { value: "{TESTS}", label: "lines of tests, on the real kernel" },
      { value: "2", label: "processor architectures in CI" },
    ],
    lines: [
      { text: "It's written in Go with no third-party dependencies, and tested against the real kernel on two processor architectures.",
        cues: [{ card: 0 }, { at: 2.2, card: 1 }, { at: 4.4, card: 2 }, { at: 6.2, card: 3 }] },
    ],
  },
  closeShort: {
    kind: "slide", chapter: "Thank you", kicker: "Open source · MIT", layout: "title",
    title: "GlassJail",
    sub: "See and control everything your AI coding agent does.",
    foot: "github.com/PARTHSHARMA4010/GlassJail",
    lines: [
      { text: "That's GlassJail. It's all on GitHub.", say: "That's Glass Jail. It's all on GitHub." },
    ],
  },
};

export const versions = {
  long: ["intro", "problem", "today", "idea", "kernel", "walls", "gap", "hook", "hard", "race", "fix", "fixed",
         "network", "approve", "record", "intent", "built", "questions", "close"],
  short: ["introShort", "problemShort", "ideaShort", "wallsShort", "hardShort", "raceShort", "fixShort",
          "networkShort", "approveShort", "intentShort", "builtShort", "closeShort"],
};

// Pauses, in seconds: before a scene's first line (while it appears), between
// lines, and after its last line.
export const pace = { lead: 1.0, between: 0.5, tail: 1.0 };
