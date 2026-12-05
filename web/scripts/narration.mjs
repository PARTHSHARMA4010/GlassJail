// Exports the narration with the timings the video actually uses, so the
// spoken track can be built to match it.
//
//   cd web && node scripts/narration.mjs      -> demo/narration.json
import { chromium } from "@playwright/test";
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const repo = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const browser = await chromium.launch();
const out = {};
for (const which of ["long", "short"]) {
  const page = await browser.newPage({ viewport: { width: 1920, height: 1080 } });
  await page.goto(`file://${join(repo, "demo", "player.html")}${which === "short" ? "#short" : ""}`);
  out[which] = await page.evaluate(() => window.schedule());
  await page.close();
  const m = (out[which].total / 60000).toFixed(1);
  console.log(`${which}: ${out[which].scenes.length} scenes, ${m} min`);
}
await browser.close();
writeFileSync(join(repo, "demo", "narration.json"), JSON.stringify(out, null, 2) + "\n");
console.log("wrote demo/narration.json");
