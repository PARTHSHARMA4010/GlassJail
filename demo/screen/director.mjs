// Drives the desktop for the screen recording: types into the real terminal
// the way a person does, moves and clicks the real mouse, switches windows
// with Alt+Tab, and turns real slides. Nothing on screen is drawn by this
// script; it only presses keys and moves the pointer, through xdotool.
//
//   node director.mjs <plan.json> <long|short> <beats-out.json>
//
// It runs inside the desktop session (record.sh starts it). Each beat waits
// for whatever it started — a command to finish, a page to load — and never
// moves on before its words would have been spoken; the moment each beat
// really began is written out so the narration can be laid on afterwards.
import { execFile } from "node:child_process";
import { readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { promisify } from "node:util";

const [planPath, version, beatsOut] = process.argv.slice(2);
const plan = JSON.parse(readFileSync(planPath, "utf8"));
const beats = plan.versions[version];
const pace = plan.pace;
const run = promisify(execFile);
const sleep = (s) => new Promise((r) => setTimeout(r, s * 1000));
const now = () => Date.now() / 1000;
const rand = (a, b) => a + Math.random() * (b - a);
const xdo = (...args) => run("xdotool", args);

// ── Typing, like a person ───────────────────────────────────────────────
// A little uneven: quicker inside a word, a beat longer after a space or a
// symbol, and now and then a pause as if reading the next part.
async function type(text) {
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    await xdo("type", "--delay", "0", "--", ch);
    let d = rand(0.045, 0.105);
    if (ch === " ") d += rand(0.02, 0.09);
    if (/[-|>/'~&=.]/.test(ch)) d += rand(0.03, 0.08);
    if (Math.random() < 0.04) d += rand(0.15, 0.35);
    await sleep(d);
  }
}

async function key(chord) {
  await xdo("key", "--clearmodifiers", chord);
}

// ── Knowing when a command has finished ─────────────────────────────────
// The demo's shell notes every prompt it draws in /tmp/demo/prompts, with
// the log file of the tab it belongs to.
let tab = null; // the log file of the terminal tab in front
const tabs = []; // in the order they were opened

function newestLog() {
  return readdirSync("/tmp/demo").filter((f) => f.startsWith("term-") && f.endsWith(".log"))
    .map((f) => `/tmp/demo/${f}`).sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs)[0];
}

function promptsSince(t, log) {
  let text = "";
  try { text = readFileSync("/tmp/demo/prompts", "utf8"); } catch { return false; }
  return text.split("\n").some((line) => {
    const [file, when] = line.split(" ");
    return file === log && Number(when) > t;
  });
}

async function waitForPrompt(since, timeout = 180) {
  const end = now() + timeout;
  while (now() < end) {
    if (promptsSince(since, tab)) return;
    await sleep(0.1);
  }
  throw new Error(`no prompt in ${tab} within ${timeout}s`);
}

function lastOutput(log) {
  // Terminal control sequences out: colours, and the window-title and
  // shell-integration ones, which end with either BEL or ESC \.
  return readFileSync(log, "utf8").replace(/\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\r/g, "");
}

// ── Windows ─────────────────────────────────────────────────────────────
// Alt+Tab goes through windows most-recently-used first, as a person's
// fingers would; the window manager shows its switcher while Alt is held.
const mru = [];

async function activeName() {
  try { return (await xdo("getactivewindow", "getwindowname")).stdout.trim(); } catch { return ""; }
}

function nameOf(which) {
  return { slides: /slides/, terminal: /dev@glassjail/, browser: /^(?!.*slides).*Chromium/ }[which];
}

async function focus(which) {
  const at = mru.indexOf(which);
  if (at <= 0) return;
  await xdo("keydown", "alt");
  for (let i = 0; i < at; i++) { await sleep(0.16); await xdo("key", "Tab"); }
  await sleep(0.35);
  await xdo("keyup", "alt");
  await sleep(0.4);
  if (!nameOf(which).test(await activeName())) {
    // The switcher went somewhere else; put it right without fuss.
    await run("wmctrl", ["-a", { terminal: "dev@glassjail", browser: "GlassJail - Chromium", slides: "slides" }[which]]).catch(() => {});
    await sleep(0.3);
  }
  mru.splice(mru.indexOf(which), 1);
  mru.unshift(which);
  // Back at the keyboard, the pointer gets nudged out of the way of the text.
  if (which === "terminal") {
    const at = await mouseAt();
    if (at.x < 1650 || at.y < 860) await moveTo(Math.round(rand(1720, 1820)), Math.round(rand(930, 1010)));
  }
}

// ── The mouse ───────────────────────────────────────────────────────────
async function mouseAt() {
  const out = (await xdo("getmouselocation", "--shell")).stdout;
  return { x: Number(out.match(/X=(\d+)/)[1]), y: Number(out.match(/Y=(\d+)/)[1]) };
}

// A hand moves in a slight curve, quick in the middle and slow at the ends.
async function moveTo(x, y) {
  const from = await mouseAt();
  const dist = Math.hypot(x - from.x, y - from.y);
  if (dist < 3) return;
  const steps = Math.max(14, Math.min(48, Math.round(dist / 22)));
  const time = Math.min(1.1, 0.32 + dist / 2200);
  const bend = rand(-0.08, 0.08) * dist;
  const nx = -(y - from.y) / dist, ny = (x - from.x) / dist;
  for (let i = 1; i <= steps; i++) {
    const t = i / steps;
    const e = t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2;
    const arc = Math.sin(Math.PI * t) * bend;
    await xdo("mousemove", String(Math.round(from.x + (x - from.x) * e + nx * arc)),
      String(Math.round(from.y + (y - from.y) * e + ny * arc)));
    await sleep(time / steps);
  }
}

// ── The dashboard, read through the browser's debugging port ────────────
// Only to find where things are: every click is a real mouse click.
async function page() {
  for (let i = 0; i < 100; i++) {
    try {
      const list = await (await fetch("http://127.0.0.1:9222/json")).json();
      const p = list.find((t) => t.type === "page" && t.url.startsWith("http://127.0.0.1"));
      if (p) return p.webSocketDebuggerUrl;
    } catch {}
    await sleep(0.2);
  }
  throw new Error("the browser never opened the dashboard");
}

async function evaluate(expression) {
  const ws = new WebSocket(await page());
  await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
  const reply = new Promise((r) => { ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id === 1) r(d); }; });
  ws.send(JSON.stringify({ id: 1, method: "Runtime.evaluate", params: { expression, returnByValue: true, awaitPromise: true } }));
  const d = await reply;
  ws.close();
  return d.result?.result?.value;
}

// Where an element is on the screen. "panel:Name" is the dashboard panel
// with that heading, optionally followed by a selector inside it, and
// "button:Label" is the button with that label.
async function where(spec) {
  return evaluate(`(() => {
    const spec = ${JSON.stringify(spec)};
    let el = null;
    const m = spec.match(/^panel:(.+?)(?:\\s+([.#\\[].*))?$/);
    if (m) {
      const p = [...document.querySelectorAll("section.panel")].find((s) => s.querySelector("h2")?.textContent.trim() === m[1].trim());
      el = p && (m[2] ? p.querySelector(m[2]) : p);
    } else if (spec.startsWith("button:")) {
      el = [...document.querySelectorAll("button")].find((b) => b.textContent.trim() === spec.slice(7));
    } else {
      el = document.querySelector(spec);
    }
    if (!el) return null;
    el.scrollIntoView({ block: "nearest" });
    const r = el.getBoundingClientRect();
    const k = devicePixelRatio;
    const top = screenY + (outerHeight - innerHeight);
    return { x: (screenX + r.left) * k, y: (top + r.top) * k, w: r.width * k, h: r.height * k };
  })()`);
}

async function point(spec, { click = false } = {}) {
  const r = await where(spec);
  if (!r) { console.warn("director: nothing on the page matches", spec); return; }
  // A person points somewhere sensible inside a thing, not its exact centre.
  const x = r.x + r.w * (click ? 0.5 : rand(0.3, 0.6));
  const y = r.y + r.h * (click ? 0.5 : rand(0.35, 0.6));
  await moveTo(Math.round(x), Math.round(y));
  if (click) { await sleep(rand(0.15, 0.3)); await xdo("click", "1"); }
}

async function pick(text) {
  await point(".session-picker select", { click: true });
  await sleep(0.6);
  const moves = await evaluate(`(() => {
    const s = document.querySelector(".session-picker select");
    const want = [...s.options].findIndex((o) => o.textContent.includes(${JSON.stringify(text)}));
    return want < 0 ? 0 : want - s.selectedIndex;
  })()`);
  for (let i = 0; i < Math.abs(moves); i++) { await key(moves < 0 ? "Up" : "Down"); await sleep(0.22); }
  await sleep(0.3);
  await key("Return");
}

async function scroll(n) {
  for (let i = 0; i < Math.abs(n); i++) { await xdo("click", n > 0 ? "5" : "4"); await sleep(0.09); }
  await sleep(0.5);
}

async function waitForBrowser() {
  await page();
  for (let i = 0; i < 100; i++) {
    if (await evaluate(`!!document.querySelector(".header")`).catch(() => false)) break;
    await sleep(0.2);
  }
  await sleep(0.6);
  mru.splice(mru.indexOf("browser"), mru.includes("browser") ? 1 : 0);
  mru.unshift("browser");
}

// ── Beats ───────────────────────────────────────────────────────────────
const values = {};

async function act(a) {
  if (a.run) {
    await type(a.run);
    await sleep(rand(0.25, 0.5));
    const t = now();
    await key("Return");
    if (a.wait !== false) await waitForPrompt(t);
    if (/go test/.test(a.run)) {
      // The shell notes the prompt a moment before the terminal's log has
      // caught up with the last of the output, so give it a moment.
      for (let i = 0; i < 30 && !values.OPENS; i++) {
        const m = lastOutput(tab).match(/(\d+) of \d+ opens landed/g);
        if (m) values.OPENS = m[m.length - 1].match(/^\d+/)[0];
        else await sleep(0.1);
      }
    }
    if (/agent\.sh/.test(a.run)) {
      const r = JSON.parse((await run("glassjail", ["report", "-json", "last"])).stdout);
      values.UNANNOUNCED = String(r.intent?.unannounced ?? "");
    }
  }
  if (a.type) await type(a.type);
  if (a.key) {
    const t = now();
    await key(a.key);
    if (a.key === "ctrl+shift+t") {
      // A new tab: wait for its shell, and keep track of which tab is in front.
      for (let i = 0; i < 50 && newestLog() === tab; i++) await sleep(0.1);
      tab = newestLog();
      tabs.push(tab);
      await waitForPrompt(t - 1).catch(() => {});
    }
    if (a.key === "ctrl+Page_Up") tab = tabs[Math.max(0, tabs.indexOf(tab) - 1)];
    if (a.key === "ctrl+Page_Down") tab = tabs[Math.min(tabs.length - 1, tabs.indexOf(tab) + 1)];
    if (a.waitPrompt) await waitForPrompt(t);
  }
  if (a.focus) await focus(a.focus);
  if (a.slide) await key(a.slide === "next" ? "Right" : "Left");
  if (a.browser) await waitForBrowser();
  if (a.point) await point(a.point);
  if (a.click) await point(a.click, { click: true });
  if (a.pick) await pick(a.pick);
  if (a.scroll) await scroll(a.scroll);
  if (a.pause) await sleep(a.pause);
}

// The terminal that record.sh opened is the first tab; the slides are in
// front of it.
tab = newestLog();
tabs.push(tab);
mru.push("slides", "terminal");

const log = [];
await sleep(pace.lead);
for (const [i, beat] of beats.entries()) {
  const start = now();
  log.push({ i, start, dur: beat.dur });
  for (const a of beat.do ?? []) {
    try { await act(a); } catch (e) { console.error(`director: beat ${i}:`, e.message); }
  }
  const left = start + beat.dur - now();
  if (left > 0) await sleep(left);
  await sleep(pace.between);
}
await sleep(2.5); // the last slide stays up a moment after the last words
writeFileSync(beatsOut, JSON.stringify({ version, beats: log, values, end: now() }, null, 2));
console.log(`director: ${log.length} beats, ${(now() - log[0].start).toFixed(1)}s, values ${JSON.stringify(values)}`);
