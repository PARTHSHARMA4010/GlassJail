// Frames from the demo player, for checking how it looks and for stills.
//
//   cd web && node scripts/frames.mjs [#short]
//
// It steps scene by scene, waits for each one's animation, and writes a PNG
// per scene into demo/frames/.
import { chromium } from "@playwright/test";
import { mkdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const repo = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const hash = process.argv[2] === "#short" ? "#short" : "";
const out = join(repo, "demo", "frames");
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1920, height: 1080 } });
await page.goto(`file://${join(repo, "demo", "player.html")}${hash}`);
const count = await page.evaluate(() => scenes.length);
console.log(`${count} scenes`);

await page.keyboard.press("Space"); // start
for (let i = 0; i < count; i++) {
  // Let the scene's own animation finish before photographing it.
  await page.waitForTimeout(i === 0 ? 5500 : 1000);
  const settle = await page.evaluate(() => current);
  await page.waitForTimeout(Math.min(settle * 0.75, 9000));
  const name = `${String(i + 1).padStart(2, "0")}-${await page.evaluate(() =>
    (document.getElementById("chapter").textContent || "scene").replace(/[^a-z]+/gi, "-"))}.png`;
  await page.screenshot({ path: join(out, name) });
  console.log("  ", name);
  await page.keyboard.press("ArrowRight");
}
await browser.close();
