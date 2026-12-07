// The demo's picture, played to the voice's timeline over the live dashboard.
//
// web/scripts/film.mjs loads this into a real `glassjail ui` page, hands it
// the timeline (demo/timeline.json) and the captured terminal output
// (demo/captured.js), and records the result. Slides, terminals and the
// diagram are layers over the page; a dashboard scene fades them away and
// works on the page itself — a ring around what is being talked about, the
// rest blurred, and real clicks on real buttons.
(() => {
  const S = (window.__gjShow = { done: false });
  let data = null;
  let root, stage, caption, chapEl, sayEl, dim, ring, cursor, cover;
  let events = [], next = 0, t0 = 0;
  let sceneEl = null, term = null, flow = null;
  let focus = null, shownRect = null;

  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  };

  S.load = (payload) => {
    data = payload;
    root = el("div"); root.id = "gj-show";
    stage = el("div", "stage");
    dim = el("div", "dim");
    ring = el("div", "ring");
    cursor = el("div", "cursor");
    cursor.innerHTML = `<svg viewBox="0 0 24 24" width="26" height="26"><path d="M4 2.5 L4 19.5 L8.6 15.4 L11.6 22 L14.6 20.7 L11.7 14.2 L18 14.2 Z"
      fill="#fff" stroke="#0a0c10" stroke-width="1.4" stroke-linejoin="round"/></svg>`;
    caption = el("div", "caption");
    chapEl = el("div", "chap");
    sayEl = el("div", "say");
    caption.append(chapEl, sayEl);
    cover = el("div", "cover");
    root.append(stage, dim, ring, cursor, caption, cover);
    document.body.appendChild(root);
    events = buildEvents(data.version);
  };

  // Shows the first scene behind the cover, so that nothing of the page
  // underneath is seen in the moment the cover comes away.
  S.prepare = () => enter(data.version.scenes[0], true);
  S.flash = () => cover.classList.add("white");
  S.start = () => {
    cover.classList.remove("white");
    cover.classList.add("off");
    t0 = performance.now();
    requestAnimationFrame(loop);
  };

  function buildEvents(version) {
    const list = [];
    version.scenes.forEach((scene, si) => {
      if (si > 0) list.push({ t: scene.start, o: 0, run: () => enter(scene) });
      scene.lines.forEach((line, li) => {
        list.push({ t: line.start, o: 1, run: () => say(scene, line, li) });
        for (const cue of line.cues) list.push({ t: cue.t, o: 2, run: () => apply(scene, cue) });
      });
    });
    list.push({ t: version.total, o: 3, run: () => { S.done = true; } });
    return list.sort((a, b) => a.t - b.t || a.o - b.o);
  }

  function loop() {
    const now = (performance.now() - t0) / 1000;
    while (next < events.length && events[next].t <= now) {
      try { events[next].run(); } catch (e) { console.error("demo cue failed", e); }
      next++;
    }
    track();
    if (!S.done) requestAnimationFrame(loop);
  }

  // ── Scenes ────────────────────────────────────────────────────────────
  function enter(scene, first = false) {
    clearFocus();
    if (scene.kind === "ui") {
      stage.classList.remove("on");
      if (sceneEl) sceneEl.classList.remove("on");
      window.scrollTo({ top: 0, behavior: "instant" });
      return;
    }
    const old = sceneEl;
    sceneEl = el("div", "scene");
    term = flow = null;
    if (scene.kind === "slide") slide(scene);
    if (scene.kind === "term") terminal(scene);
    if (scene.kind === "diagram") diagram(scene);
    stage.appendChild(sceneEl);
    stage.classList.add("on");
    if (old) { old.classList.remove("on"); setTimeout(() => old.remove(), 600); }
    // A frame for the browser to lay it out, so the entrance animates.
    requestAnimationFrame(() => requestAnimationFrame(() => sceneEl.classList.add("on")));
    if (first) caption.classList.remove("on");
  }

  function heading(scene) {
    if (scene.kicker) sceneEl.append(el("div", "kicker", scene.kicker));
    sceneEl.append(el("h1", null, scene.title));
    if (scene.sub && scene.layout !== "title") sceneEl.append(el("div", "sub", scene.sub));
  }

  function slide(scene) {
    if (scene.layout === "title") {
      sceneEl.classList.add("title");
      const k = el("div", "kicker");
      k.append(el("span", "mark-dot"), document.createTextNode(scene.kicker || ""));
      sceneEl.append(k, el("h1", null, scene.title), el("div", "sub", scene.sub || ""));
      if (scene.foot) sceneEl.append(el("div", "foot", scene.foot));
      return;
    }
    heading(scene);
    const cards = el("div", `cards ${scene.layout || "list"}`);
    const items = scene.layout === "stats"
      ? scene.stats.map((s) => [s.value, s.label])
      : scene.cards.map((c) => [c.title, c.body]);
    for (const [title, body] of items) {
      const c = el("div", "card");
      c.append(el("b", null, title), el("span", null, body));
      cards.append(c);
    }
    sceneEl.append(cards);
  }

  // ── The terminal ──────────────────────────────────────────────────────
  function terminal(scene) {
    const box = el("div", "term");
    const bar = el("div", "bar");
    bar.append(el("i"), el("i"), el("i"), el("span", null, scene.title || "terminal"));
    const pre = el("pre");
    box.append(bar, pre);
    sceneEl.append(box);
    term = { box, pre, mark: null, queue: Promise.resolve() };
  }

  // Red is for an actual refusal or failure, not for a line that merely
  // talks about refusals ("a refusal and an approval are both exact").
  const BAD = /\bdeny\b|denied|^--- FAIL|^FAIL|landed on|cannot create|BLOCKED|http_code=000/;

  function addLine(text, kind) {
    const n = el("span", `ln ${kind || ""}`);
    n.textContent = text;
    if (!text && kind !== "cmd") n.classList.add("blank");
    if (/^glassjail:/.test(text)) n.classList.add("gj");
    if (BAD.test(text)) n.dataset.bad = "1";
    term.pre.append(n);
    markOne(n);
    follow();
    return n;
  }

  function markOne(n) {
    if (!term.mark) { n.classList.remove("on", "bad"); return; }
    const hit = term.mark.test(n.textContent);
    n.classList.toggle("on", hit);
    n.classList.toggle("bad", hit && n.dataset.bad === "1");
  }

  function remark() {
    term.box.classList.toggle("marking", !!term.mark);
    term.pre.querySelectorAll(".ln").forEach(markOne);
    follow();
  }

  // Keeps what matters in view: the first marked line when something is
  // marked, otherwise the newest output.
  function follow() {
    const pre = term.pre;
    const hit = term.mark && pre.querySelector(".ln.on");
    if (hit) {
      const top = hit.offsetTop - pre.clientHeight * 0.3;
      pre.scrollTop = Math.max(0, Math.min(top, pre.scrollHeight - pre.clientHeight));
    } else {
      pre.scrollTop = pre.scrollHeight;
    }
  }

  const wait = (ms) => new Promise((r) => setTimeout(r, ms));

  function type(id) {
    const c = data.captured[id];
    if (!c) return;
    const t = term;
    t.queue = t.queue.then(async () => {
      if (t !== term) return;
      const line = addLine("", "cmd");
      const caret = el("span", "caret");
      const text = c.cmd;
      const per = Math.min(32, 1400 / Math.max(text.length, 1));
      for (let i = 1; i <= text.length; i++) {
        line.textContent = text.slice(0, i);
        line.append(caret);
        await wait(per);
      }
      await wait(260);
      caret.remove();
      for (const out of String(c.out).replace(/\s+$/, "").split("\n")) {
        if (t !== term) return;
        addLine(out, "out");
        await wait(48);
      }
    });
  }

  // ── The diagram ───────────────────────────────────────────────────────
  function diagram(scene) {
    heading(scene);
    const grid = el("div", "flow");
    const card = (who, what, why, extra = "") => {
      const c = el("div", `card ${extra}`);
      c.append(el("div", "who", who), el("b", null, what), el("span", null, why));
      return c;
    };
    const ask = card("The agent", 'open("notes.txt")', "The kernel pauses the call.");
    const arrow = () => {
      const a = el("div", "arrow");
      a.innerHTML = `<svg viewBox="0 0 40 16" width="40" height="16"><path d="M2 8H34M28 2L35 8L28 14" fill="none"
        stroke="#6b7382" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
      return a;
    };
    const a1 = arrow();
    const decide = card("GlassJail", 'reads "notes.txt"', "From the agent's memory. Allowed.");
    const a2 = arrow();
    const run = card("The kernel", "runs the call", "Reading the name from memory a second time.");
    const meanwhile = card("Meanwhile, another thread", '"notes.txt" → ".git/hooks/pre-commit"',
      "The name changes between the two reads.", "meanwhile");
    const banner = card("GlassJail", "The kernel never runs the call: decided and done in one step.",
      "Nothing is left to change.", "banner");
    grid.append(ask, a1, decide, a2, run, meanwhile, banner);
    sceneEl.append(grid);
    flow = { ask, a1, decide, a2, run, meanwhile, banner };
    if (scene.phase === "fix") {
      [ask, a1, decide, a2, run, meanwhile].forEach((n) => n.classList.add("shown"));
      run.classList.add("gone");
      meanwhile.classList.add("gone");
    }
  }

  function step(n) {
    const f = flow;
    if (!f) return;
    const show = (...xs) => xs.forEach((x) => x.classList.add("shown"));
    if (n === 1) show(f.ask);
    if (n === 2) show(f.a1, f.decide);
    if (n === 3) show(f.a2, f.run);
    if (n === 4) { f.meanwhile.classList.add("bad"); show(f.meanwhile); f.run.classList.add("bad"); }
    if (n === 5) {
      f.run.classList.remove("gone", "bad");
      f.run.querySelector(".who").textContent = "GlassJail";
      f.run.querySelector("b").textContent = 'opens "notes.txt" itself';
      f.run.querySelector("span").textContent = "And hands the agent the result.";
      f.run.classList.add("good");
    }
    if (n === 6) { f.banner.classList.add("good"); show(f.banner); }
  }

  // ── The live dashboard ────────────────────────────────────────────────
  function find(spec) {
    const out = [];
    for (const part of spec.split(",").map((s) => s.trim())) {
      const m = part.match(/^panel:(.+?)(?:\s+([.#\[].*))?$/);
      if (m) {
        const panel = [...document.querySelectorAll("section.panel")]
          .find((p) => p.querySelector("h2")?.textContent.trim() === m[1].trim());
        if (!panel) continue;
        const inner = m[2] ? panel.querySelector(m[2]) : panel;
        if (inner) out.push(inner);
      } else {
        out.push(...document.querySelectorAll(part));
      }
    }
    return out;
  }

  function setFocus(spec) {
    const targets = find(spec);
    if (!targets.length) { console.warn("demo: nothing matches", spec); return; }
    focus = targets;
    const r = targets[0].getBoundingClientRect();
    if (r.top < 70 || r.bottom > innerHeight - 200) {
      // Leave room for the caption at the bottom of the frame.
      const y = scrollY + r.top - Math.max(90, (innerHeight - 200 - Math.min(r.height, innerHeight - 280)) / 2);
      window.scrollTo({ top: Math.max(0, y), behavior: "smooth" });
    }
    dim.classList.add("on");
    ring.classList.add("on");
  }

  function clearFocus() {
    document.querySelectorAll(".gj-pulse").forEach((n) => n.classList.remove("gj-pulse"));
    focus = null;
    dim.classList.remove("on");
    ring.classList.remove("on");
  }

  // Every frame, the ring and the clear hole in the blur ease towards the
  // element being talked about, so they follow it through scrolling and
  // through the page changing underneath.
  function track() {
    if (!focus) return;
    // What was being talked about has gone — an answered prompt disappears
    // from the page — so the ring goes with it rather than circling nothing.
    if (!focus.some((t) => t.isConnected)) { clearFocus(); return; }
    let x1 = Infinity, y1 = Infinity, x2 = -Infinity, y2 = -Infinity;
    for (const t of focus) {
      if (!t.isConnected) continue;
      const r = t.getBoundingClientRect();
      x1 = Math.min(x1, r.left); y1 = Math.min(y1, r.top); x2 = Math.max(x2, r.right); y2 = Math.max(y2, r.bottom);
    }
    if (!isFinite(x1)) return;
    const pad = 8;
    const goal = { x: x1 - pad, y: Math.max(8, y1 - pad), w: x2 - x1 + pad * 2, h: Math.min(y2 + pad, innerHeight - 8) - Math.max(8, y1 - pad) };
    if (!shownRect) shownRect = { ...goal };
    // Once it has arrived, leave it alone: redrawing a blur every frame for
    // nothing is the expensive part.
    const still = ["x", "y", "w", "h"].every((k) => Math.abs(goal[k] - shownRect[k]) < 0.3);
    if (still && ring.dataset.placed === "1") return;
    ring.dataset.placed = still ? "1" : "0";
    for (const k of ["x", "y", "w", "h"]) shownRect[k] += (goal[k] - shownRect[k]) * 0.2;
    const { x, y, w, h } = shownRect;
    Object.assign(ring.style, { left: `${x}px`, top: `${y}px`, width: `${w}px`, height: `${h}px` });
    const r = 14, W = innerWidth, H = innerHeight;
    dim.style.clipPath = `path(evenodd, "M0 0H${W}V${H}H0Z M${x + r} ${y}H${x + w - r}A${r} ${r} 0 0 1 ${x + w} ${y + r}` +
      `V${y + h - r}A${r} ${r} 0 0 1 ${x + w - r} ${y + h}H${x + r}A${r} ${r} 0 0 1 ${x} ${y + h - r}V${y + r}A${r} ${r} 0 0 1 ${x + r} ${y}Z")`;
  }

  async function click(label) {
    const button = [...document.querySelectorAll("button")].find((b) => b.textContent.trim() === label);
    if (!button) { console.warn("demo: no button", label); return; }
    const r = button.getBoundingClientRect();
    const x = r.left + r.width / 2, y = r.top + r.height / 2;
    cursor.style.transition = "none";
    cursor.style.transform = `translate(${x + 180}px, ${y + 150}px)`;
    cursor.classList.add("on");
    await wait(30);
    cursor.style.transition = "";
    cursor.style.transform = `translate(${x - 4}px, ${y - 2}px)`;
    await wait(800);
    const ripple = el("div", "ripple");
    Object.assign(ripple.style, { left: `${x}px`, top: `${y}px` });
    root.append(ripple);
    setTimeout(() => ripple.remove(), 700);
    await wait(120);
    button.click();
    await wait(900);
    cursor.classList.remove("on");
  }

  function pickSession(which) {
    const select = document.querySelector(".session-picker select");
    const want = data.sessions?.[which];
    if (!select || !want) return;
    const option = [...select.options].find((o) => o.textContent.includes(want));
    if (!option) { console.warn("demo: no session", want); return; }
    // React tracks a select's value itself, so set it the way a person would.
    Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(select, option.value);
    select.dispatchEvent(new Event("change", { bubbles: true }));
    window.scrollTo({ top: 0, behavior: "instant" });
  }

  // ── Captions and cues ─────────────────────────────────────────────────
  function say(scene, line) {
    const label = scene.number ? `${scene.number} · ${scene.chapter}` : scene.chapter;
    if (!caption.classList.contains("on")) {
      chapEl.textContent = label;
      sayEl.textContent = line.text;
      caption.classList.add("on");
      return;
    }
    sayEl.classList.add("swap");
    setTimeout(() => {
      chapEl.textContent = label;
      sayEl.textContent = line.text;
      sayEl.classList.remove("swap");
    }, 170);
  }

  function apply(scene, cue) {
    if ("card" in cue && sceneEl) {
      sceneEl.querySelectorAll(".card").forEach((c, i) => c.classList.toggle("on", i === cue.card));
    }
    if (cue.type && term) type(cue.type);
    if ((cue.mark || cue.unmark) && term) {
      const t = term;
      t.queue = t.queue.then(async () => {
        if (t !== term) return;
        if (cue.mark) await wait(180); // let the last line settle first
        t.mark = cue.mark ? new RegExp(cue.mark) : null;
        remark();
      });
    }
    if (cue.step) step(cue.step);
    if (cue.focus) setFocus(cue.focus);
    if (cue.pulse) find(cue.pulse).forEach((n) => n.classList.add("gj-pulse"));
    if (cue.clear) clearFocus();
    if (cue.click) click(cue.click);
    if (cue.session) pickSession(cue.session);
  }
})();
