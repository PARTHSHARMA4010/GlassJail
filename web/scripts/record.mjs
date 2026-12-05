// Records the demo player to a video file.
//
//   cd web && node scripts/record.mjs long    -> demo/video/glassjail-long.webm
//   cd web && node scripts/record.mjs short   -> demo/video/glassjail-short.webm
//
// The video is silent: the narration is in demo/SCRIPT.md, and
// demo/narrate.sh turns it into audio you lay over this. The captions are
// burned in, so the video also works on its own with the sound off.
import { chromium } from "@playwright/test";
import { mkdirSync, renameSync, readdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const repo = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const which = process.argv[2] === "short" ? "short" : "long";
const out = join(repo, "demo", "video");
const scratch = join(out, ".raw");
mkdirSync(scratch, { recursive: true });

const size = { width: 1920, height: 1080 };
const browser = await chromium.launch();
const context = await browser.newContext({
  viewport: size,
  recordVideo: { dir: scratch, size },
});
const page = await context.newPage();
const url = `file://${join(repo, "demo", "player.html")}?start=1${which === "short" ? "#short" : ""}`;
await page.goto(url);
// A moment of the opening frame before anything moves, and a moment of the
// closing one after it stops.
await page.waitForTimeout(1200);
await page.waitForFunction(() => window.DEMO_DONE === true, null, { timeout: 15 * 60_000 });
await page.waitForTimeout(2500);

await context.close();
await browser.close();

const raw = readdirSync(scratch).filter((f) => f.endsWith(".webm"));
if (raw.length !== 1) throw new Error(`expected one recording, found ${raw.length}`);
const final = join(out, `glassjail-${which}.webm`);
rmSync(final, { force: true });
renameSync(join(scratch, raw[0]), final);
rmSync(scratch, { recursive: true, force: true });
console.log("wrote", final);
