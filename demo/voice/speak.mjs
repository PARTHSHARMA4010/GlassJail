// Speaks the demo's narration and works out when everything happens.
//
//   cd demo/voice && npm install && node speak.mjs [voice]
//
// The voice comes first and the picture follows it: every line in
// demo/story.mjs is spoken by Kokoro, a neural voice model that runs on this
// machine, and measured. From those lengths come the moments every line
// starts and every cue fires, written to demo/timeline.json, and one
// narration track per version, built sample by sample so a line starts
// exactly where the timeline says it does.
//
// Nothing is sent anywhere: the model is downloaded once from Hugging Face
// and runs locally. Lines are cached by their words and voice, so changing
// one line only speaks that line again.
import { KokoroTTS } from "kokoro-js";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { SPEED, VOICE, pace, scenes, versions } from "../story.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const demo = join(here, "..");
const repo = join(demo, "..");
const voice = process.argv[2] || VOICE;
const RATE = 24000;
const cacheDir = join(here, "out", "lines");
mkdirSync(cacheDir, { recursive: true });

// ── Figures the narration quotes, taken from the project itself ─────────
function captured() {
  const src = readFileSync(join(demo, "captured.js"), "utf8");
  return JSON.parse(src.slice(src.indexOf("{"), src.lastIndexOf(";")));
}
function countLines(dir, keep) {
  let n = 0;
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name.startsWith(".")) continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) n += countLines(path, keep);
    else if (keep(name)) n += readFileSync(path, "utf8").split("\n").length - 1;
  }
  return n;
}
const hundreds = (n) => (Math.round(n / 100) * 100).toLocaleString("en-US");
const race = captured().race_before?.out ?? "";
const values = {
  OPENS: (race.match(/(\d+) of \d+ opens landed/) || [])[1] ?? "some",
  GO: hundreds(["cmd", "internal"].reduce((n, d) => n + countLines(join(repo, d), (f) => f.endsWith(".go") && !f.endsWith("_test.go")), 0)),
  TESTS: hundreds(["cmd", "internal"].reduce((n, d) => n + countLines(join(repo, d), (f) => f.endsWith("_test.go")), 0)),
};
const fill = (s) => String(s).replace(/\{(\w+)\}/g, (_, k) => values[k] ?? `{${k}}`);
console.log("figures:", values);

// ── Speaking, with a cache ───────────────────────────────────────────────
let tts;
async function speak(text) {
  const key = createHash("sha256").update(`${voice}\n${SPEED}\n${text}`).digest("hex").slice(0, 16);
  const path = join(cacheDir, `${key}.f32`);
  if (existsSync(path)) {
    const raw = readFileSync(path);
    return new Float32Array(raw.buffer, raw.byteOffset, raw.byteLength / 4);
  }
  tts ??= await KokoroTTS.from_pretrained("onnx-community/Kokoro-82M-v1.0-ONNX", { dtype: "q8", device: "cpu" });
  const audio = await tts.generate(text, { voice, speed: SPEED });
  if (audio.sampling_rate !== RATE) throw new Error(`expected ${RATE} Hz, got ${audio.sampling_rate}`);
  const samples = trimSilence(audio.audio);
  writeFileSync(path, Buffer.from(samples.buffer, samples.byteOffset, samples.byteLength));
  return samples;
}

// The model pads each line with a little silence of its own; trimming it
// leaves the pauses to the timeline, where they can be the same everywhere.
function trimSilence(samples, threshold = 0.004, keep = Math.round(RATE * 0.03)) {
  let start = 0, end = samples.length;
  while (start < end && Math.abs(samples[start]) < threshold) start++;
  while (end > start && Math.abs(samples[end - 1]) < threshold) end--;
  return samples.slice(Math.max(0, start - keep), Math.min(samples.length, end + keep));
}

// ── The timeline ────────────────────────────────────────────────────────
const round = (s) => Math.round(s * 1000) / 1000;
const timeline = { voice, rate: RATE, values, versions: {} };

for (const [version, ids] of Object.entries(versions)) {
  let t = 0.4; // a breath before the first frame moves
  let chapter = 0;
  const out = [];
  const track = []; // [startSeconds, samples]
  for (const id of ids) {
    const scene = scenes[id];
    if (!scene) throw new Error(`no scene ${id}`);
    const first = out.length === 0;
    const last = id === ids[ids.length - 1];
    if (!first && !last && scene.chapter !== out[out.length - 1]?.chapter) chapter++;
    const start = t;
    t += pace.lead;
    const lines = [];
    for (const [i, line] of scene.lines.entries()) {
      const text = fill(line.text);
      const samples = await speak(fill(line.say ?? line.text));
      const dur = samples.length / RATE;
      track.push([t, samples]);
      const cues = (line.cues ?? []).map((c) => {
        const { at, ...what } = c;
        const when = at === "end" ? t + dur : t + (at ?? 0);
        return { t: round(when), ...what };
      });
      lines.push({ text, start: round(t), dur: round(dur), cues });
      t += dur + (i < scene.lines.length - 1 ? pace.between + (line.hold ?? 0) : pace.tail);
    }
    const resolved = JSON.parse(fill(JSON.stringify({ ...scene, lines: undefined })));
    out.push({ id, ...resolved, number: first || last ? 0 : chapter, start: round(start), end: round(t), lines });
    process.stdout.write(`  ${version} ${id.padEnd(14)} ${(t - start).toFixed(1).padStart(5)}s\n`);
  }
  const total = t + 0.6;
  timeline.versions[version] = { total: round(total), scenes: out };
  writeWav(join(here, "out", `${version}.wav`), track, total);
  console.log(`${version}: ${(total / 60).toFixed(2)} min, ${out.length} scenes`);
}

writeFileSync(join(demo, "timeline.json"), JSON.stringify(timeline, null, 2) + "\n");
writeTranscripts(timeline);
console.log("wrote demo/timeline.json, demo/SCRIPT.md, demo/video/*.srt and demo/voice/out/{long,short}.wav");

// The words, as they are spoken and when: a readable script, and subtitle
// files a video site can show as captions.
function writeTranscripts(tl) {
  const clock = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;
  const srtTime = (s) => {
    const ms = Math.round(s * 1000);
    const p = (n, w = 2) => String(n).padStart(w, "0");
    return `${p(Math.floor(ms / 3600000))}:${p(Math.floor(ms / 60000) % 60)}:${p(Math.floor(ms / 1000) % 60)},${p(ms % 1000, 3)}`;
  };
  const md = [
    "# Demo narration",
    "",
    "Generated from [story.mjs](story.mjs) by `demo/voice/speak.mjs`; edit the story, not this file.",
    "Times are where each line starts in the finished video.",
    "",
  ];
  mkdirSync(join(demo, "video"), { recursive: true });
  for (const [version, v] of Object.entries(tl.versions)) {
    md.push(`## ${version === "long" ? "The full walkthrough" : "The short cut"} — ${clock(v.total)}`, "");
    const srt = [];
    let n = 0;
    for (const scene of v.scenes) {
      const label = scene.number ? `${scene.number} · ${scene.chapter}` : scene.chapter;
      md.push(`### ${clock(scene.start)} ${label}`, "");
      for (const line of scene.lines) {
        md.push(`- \`${clock(line.start)}\` ${line.text}`);
        srt.push(String(++n), `${srtTime(line.start)} --> ${srtTime(line.start + line.dur + 0.25)}`, line.text, "");
      }
      md.push("");
    }
    writeFileSync(join(demo, "video", `glassjail-${version}.srt`), srt.join("\n"));
  }
  writeFileSync(join(demo, "SCRIPT.md"), md.join("\n"));
}

// One mono 16-bit track, every line placed at the sample its timeline says.
function writeWav(path, track, seconds) {
  const n = Math.ceil(seconds * RATE);
  const mix = new Float32Array(n);
  for (const [at, samples] of track) mix.set(samples.subarray(0, Math.max(0, n - Math.round(at * RATE))), Math.round(at * RATE));
  const data = Buffer.alloc(n * 2);
  for (let i = 0; i < n; i++) data.writeInt16LE(Math.max(-32768, Math.min(32767, Math.round(mix[i] * 32767))), i * 2);
  const head = Buffer.alloc(44);
  head.write("RIFF", 0); head.writeUInt32LE(36 + data.length, 4); head.write("WAVE", 8);
  head.write("fmt ", 12); head.writeUInt32LE(16, 16); head.writeUInt16LE(1, 20); head.writeUInt16LE(1, 22);
  head.writeUInt32LE(RATE, 24); head.writeUInt32LE(RATE * 2, 28); head.writeUInt16LE(2, 32); head.writeUInt16LE(16, 34);
  head.write("data", 36); head.writeUInt32LE(data.length, 40);
  writeFileSync(path, Buffer.concat([head, data]));
}
