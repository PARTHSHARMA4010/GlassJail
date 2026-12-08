// Speaks the screen recording's narration, before and after recording.
//
//   node speak-screen.mjs              before: writes ../screen/plan.json, with how
//                                      long each beat's words take
//   node speak-screen.mjs mix long     after: lays the words on the recording at the
//                                      moments each beat really began, and makes the
//                                      finished videos: ../video/glassjail-long.mp4,
//                                      and the same without the voice, -silent.mp4
//
// Kokoro speaks every line on this machine; nothing is sent anywhere. Lines
// are cached by their words, so a second run only speaks what changed.
import { KokoroTTS } from "kokoro-js";
import ffmpeg from "ffmpeg-static";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { SPEED, VOICE, pace, plans } from "../screen/plan.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const demo = join(here, "..");
const RATE = 24000;
const cacheDir = join(here, "out", "lines");
mkdirSync(cacheDir, { recursive: true });

let tts;
async function speak(text) {
  const key = createHash("sha256").update(`${VOICE}\n${SPEED}\n${text}`).digest("hex").slice(0, 16);
  const path = join(cacheDir, `${key}.f32`);
  if (existsSync(path)) {
    const raw = readFileSync(path);
    return new Float32Array(raw.buffer, raw.byteOffset, raw.byteLength / 4);
  }
  tts ??= await KokoroTTS.from_pretrained("onnx-community/Kokoro-82M-v1.0-ONNX", { dtype: "q8", device: "cpu" });
  const audio = await tts.generate(text, { voice: VOICE, speed: SPEED });
  const samples = trim(audio.audio);
  writeFileSync(path, Buffer.from(samples.buffer, samples.byteOffset, samples.byteLength));
  return samples;
}

function trim(s, threshold = 0.004, keep = Math.round(RATE * 0.03)) {
  let a = 0, b = s.length;
  while (a < b && Math.abs(s[a]) < threshold) a++;
  while (b > a && Math.abs(s[b - 1]) < threshold) b--;
  return s.slice(Math.max(0, a - keep), Math.min(s.length, b + keep));
}

// Before recording the numbers are not known yet; these stand in for them,
// so the beats are about as long as they will be.
const guesses = { OPENS: "32", UNANNOUNCED: "6" };
const fill = (s, values) => String(s).replace(/\{(\w+)\}/g, (_, k) => values[k] ?? guesses[k] ?? k);

if (process.argv[2] !== "mix") {
  const out = { pace, versions: {} };
  for (const [version, beats] of Object.entries(plans)) {
    out.versions[version] = [];
    let total = 0;
    for (const beat of beats) {
      const dur = beat.say ? (await speak(fill(beat.sayAs ?? beat.say, {}))).length / RATE : 0;
      out.versions[version].push({ ...beat, dur: Math.round(dur * 1000) / 1000 });
      total += dur + pace.between;
    }
    console.log(`${version}: ${beats.length} beats, ${(total / 60).toFixed(1)} min of words`);
  }
  writeFileSync(join(demo, "screen", "plan.json"), JSON.stringify(out, null, 2) + "\n");
  console.log("wrote demo/screen/plan.json");
  process.exit(0);
}

// ── After recording ─────────────────────────────────────────────────────
const version = process.argv[3] || "long";
const rec = JSON.parse(readFileSync(join(demo, "video", `screen-${version}.beats.json`), "utf8"));
const beats = plans[version];
const t0 = rec.recording_start;
const end = rec.end - t0;
const track = [];
const srt = [];
const script = [`# The screen recording's narration — ${version}`, "",
  "Each line with the moment it starts in the video. Read it over the silent copy,",
  "or use it to check the voice-over that comes with it.", ""];
const clock = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;
const stamp = (s) => {
  const ms = Math.round(s * 1000), p = (n, w = 2) => String(n).padStart(w, "0");
  return `${p(Math.floor(ms / 3600000))}:${p(Math.floor(ms / 60000) % 60)}:${p(Math.floor(ms / 1000) % 60)},${p(ms % 1000, 3)}`;
};

// A line of narration becomes subtitles the way sites and players expect
// them: at most two lines of about 42 characters each. Sentences that fit
// share one; a longer sentence is cut at a comma or a colon. Each is shown
// for its share of the line, by length, which is close to how long its
// words take.
const SUB = 42;
function cues(text, at, dur) {
  const pieces = [];
  for (let s of text.split(/(?<=[.!?])\s+/)) {
    while (s.length > 2 * SUB) {
      let cut = Math.max(s.lastIndexOf(", ", 2 * SUB), s.lastIndexOf(": ", 2 * SUB));
      if (cut < SUB / 2) cut = s.lastIndexOf(" ", 2 * SUB);
      pieces.push(s.slice(0, cut + 1).trim());
      s = s.slice(cut + 1).trim();
    }
    pieces.push(s);
  }
  const groups = [];
  for (const p of pieces) {
    if (groups.length && groups.at(-1).length + 1 + p.length <= 2 * SUB) groups[groups.length - 1] += ` ${p}`;
    else groups.push(p);
  }
  const total = groups.reduce((n, g) => n + g.length, 0);
  let t = at;
  return groups.map((g) => {
    const d = (dur * g.length) / total;
    const cue = { from: t, to: t + d, text: wrap(g) };
    t += d;
    return cue;
  });
}
// Two lines, broken at the space nearest the middle.
function wrap(s) {
  if (s.length <= SUB) return s;
  let best = -1;
  for (let i = 0; i < s.length; i++) {
    if (s[i] === " " && (best < 0 || Math.abs(i - s.length / 2) < Math.abs(best - s.length / 2))) best = i;
  }
  return best < 0 ? s : `${s.slice(0, best)}\n${s.slice(best + 1)}`;
}

if (beats.length !== rec.beats.length) {
  throw new Error(`the recording has ${rec.beats.length} beats and the plan ${beats.length}: record it again`);
}
for (const k of new Set(beats.flatMap((b) => [...String(b.say ?? "").matchAll(/\{(\w+)\}/g)].map((m) => m[1])))) {
  if (!rec.values[k]) throw new Error(`the recording never showed {${k}}; the words would be a guess`);
}

let late = 0;
const spoken = [];
for (const [i, beat] of beats.entries()) {
  if (!beat.say) continue;
  const at = rec.beats[i].start - t0;
  const samples = await speak(fill(beat.sayAs ?? beat.say, rec.values));
  const dur = samples.length / RATE;
  const next = rec.beats[i + 1] ? rec.beats[i + 1].start - t0 : end;
  if (at + dur > next + 0.05) late = Math.max(late, at + dur - next);
  track.push([at, samples]);
  spoken.push({ i, at, dur });
  const text = fill(beat.say, rec.values);
  const lineCues = cues(text, at, dur);
  const last = lineCues.at(-1);
  last.to = Math.max(last.to, Math.min(at + dur + 0.2, next)); // a moment longer, if there is room
  for (const c of lineCues) srt.push(String(srt.filter((x) => x === "").length + 1), `${stamp(c.from)} --> ${stamp(c.to)}`, c.text, "");
  script.push(`- \`${clock(at)}\` ${text}`);
}
if (late > 0) console.warn(`note: one line runs ${late.toFixed(2)}s into the next beat`);
// Quiet stretches, longest first: where the words could cover more of what
// is happening on screen.
const quiet = spoken.map((s, k) => ({ ...s, gap: (spoken[k + 1]?.at ?? end) - (s.at + s.dur) }))
  .filter((s) => s.gap > 3).sort((a, b) => b.gap - a.gap);
for (const s of quiet) console.log(`quiet: ${s.gap.toFixed(1)}s at ${clock(s.at + s.dur)}, after "${beats[s.i].say.slice(0, 48)}…"`);

const n = Math.ceil(end * RATE);
const mix = new Float32Array(n);
for (const [at, s] of track) {
  const from = Math.round(at * RATE);
  mix.set(s.subarray(0, Math.max(0, n - from)), from);
}
const data = Buffer.alloc(n * 2);
for (let i = 0; i < n; i++) data.writeInt16LE(Math.max(-32768, Math.min(32767, Math.round(mix[i] * 32767))), i * 2);
const head = Buffer.alloc(44);
head.write("RIFF", 0); head.writeUInt32LE(36 + data.length, 4); head.write("WAVE", 8); head.write("fmt ", 12);
head.writeUInt32LE(16, 16); head.writeUInt16LE(1, 20); head.writeUInt16LE(1, 22); head.writeUInt32LE(RATE, 24);
head.writeUInt32LE(RATE * 2, 28); head.writeUInt16LE(2, 32); head.writeUInt16LE(16, 34); head.write("data", 36);
head.writeUInt32LE(data.length, 40);
const wav = join(here, "out", `screen-${version}.wav`);
writeFileSync(wav, Buffer.concat([head, data]));
writeFileSync(join(demo, "video", `glassjail-${version}.srt`), srt.join("\n"));
writeFileSync(join(demo, "video", `glassjail-${version}-script.md`), script.join("\n") + "\n");
console.log(`mixed ${version}: ${clock(end)} long, values ${JSON.stringify(rec.values)}`);

// ── The finished videos ─────────────────────────────────────────────────
// The recording is encoded once, in the form every site takes (H.264 High,
// 1080p at 30 frames a second, the index at the front so it plays while it
// downloads), with the voice levelled to the loudness those sites expect.
// The silent copy is the same picture with no sound, to voice yourself.
const video = join(demo, "video");
const narrated = join(video, `glassjail-${version}.mp4`);
const silent = join(video, `glassjail-${version}-silent.mp4`);
execFileSync(ffmpeg, ["-nostdin", "-v", "error", "-y",
  "-i", join(video, `screen-${version}.mkv`), "-i", wav, "-t", end.toFixed(3),
  "-map", "0:v", "-map", "1:a",
  "-c:v", "libx264", "-preset", "slow", "-crf", "20", "-profile:v", "high", "-level", "4.1",
  "-pix_fmt", "yuv420p", "-r", "30", "-g", "60",
  "-af", "loudnorm=I=-16:TP=-1.5:LRA=11", "-c:a", "aac", "-b:a", "160k", "-ar", "48000", "-ac", "2",
  "-movflags", "+faststart", narrated], { stdio: "inherit" });
execFileSync(ffmpeg, ["-nostdin", "-v", "error", "-y", "-i", narrated, "-map", "0:v", "-c", "copy",
  "-movflags", "+faststart", silent], { stdio: "inherit" });
const mb = (p) => (statSync(p).size / 1e6).toFixed(1);
console.log(`wrote demo/video/glassjail-${version}.mp4 (${mb(narrated)} MB) and -silent.mp4 (${mb(silent)} MB)`);
