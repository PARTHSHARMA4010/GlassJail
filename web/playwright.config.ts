import { defineConfig } from "@playwright/test";

// The dashboard's own faults were all browser faults: a page that threw on
// sessionStorage when opened from a file, a script that ran before the
// element it mounts into existed, a stylesheet served as plain text, and a
// content-security policy that refused the page's own inline script. None
// of them can be seen from Go, so these tests drive a real browser.
export default defineConfig({
  testDir: "./tests",
  // Each test builds GlassJail and runs a session, so give it room.
  timeout: 180_000,
  // One browser at a time: the tests start real sessions.
  workers: 1,
  reporter: process.env.CI ? "list" : "line",
  use: { headless: true },
});
