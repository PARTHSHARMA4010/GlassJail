import { test, expect, type ConsoleMessage, type Page } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// The repository root, two levels up from this file. The package is an ES
// module, so the directory comes from the module's own URL.
const repo = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

// A page that reports a console error or a refused request is a page with a
// fault, whatever it looks like: two of the three blank dashboards this
// project shipped said so in the console and nowhere else.
function watchForTrouble(page: Page): string[] {
  const trouble: string[] = [];
  page.on("console", (m: ConsoleMessage) => {
    if (m.type() === "error") trouble.push(`console: ${m.text()}`);
  });
  page.on("pageerror", (e) => trouble.push(`uncaught: ${e.message}`));
  page.on("requestfailed", (r) =>
    trouble.push(`request failed: ${r.url()} (${r.failure()?.errorText})`),
  );
  return trouble;
}

// Directories to remove when the tests are done.
const leftovers: string[] = [];

/** build compiles glassjail into a temporary directory and returns its path. */
function build(): { bin: string; state: string } {
  const dir = mkdtempSync(join(tmpdir(), "glassjail-ui-"));
  leftovers.push(dir);
  const bin = join(dir, "glassjail");
  execFileSync("go", ["build", "-o", bin, "./cmd/glassjail"], { cwd: repo, stdio: "inherit" });
  // A state directory of its own, so the tests neither read nor disturb
  // whatever sessions this machine already has. It goes under the home
  // directory rather than under /tmp, because GlassJail refuses a policy
  // that would let the sandboxed command reach its own state — and the
  // default policy makes /tmp writable.
  const state = mkdtempSync(join(homedir(), ".glassjail-browser-test-"));
  leftovers.push(state);
  mkdirSync(state, { recursive: true });
  return { bin, state };
}

test.afterAll(() => {
  for (const dir of leftovers) rmSync(dir, { recursive: true, force: true });
});

function env(state: string): NodeJS.ProcessEnv {
  return { ...process.env, XDG_STATE_HOME: state, XDG_CONFIG_HOME: join(state, "config") };
}

/** record runs one session, so there is something to show. */
function record(bin: string, state: string): void {
  execFileSync(bin, ["run", "-q", "--", "sh", "-c", "echo hello > out.txt; ls out.txt"], {
    cwd: mkdtempSync(join(tmpdir(), "glassjail-project-")),
    env: env(state),
    stdio: "inherit",
  });
}

test.describe("the dashboard", () => {
  test("a saved report opens from a file with no server", async ({ page }) => {
    const { bin, state } = build();
    record(bin, state);
    const file = join(mkdtempSync(join(tmpdir(), "glassjail-report-")), "report.html");
    execFileSync(bin, ["report", "-html", file], { env: env(state), stdio: "inherit" });

    const trouble = watchForTrouble(page);
    await page.goto(`file://${file}`);

    // The session's own data, inlined into the page.
    await expect(page.getByText("saved report")).toBeVisible();
    await expect(page.getByRole("heading", { level: 1 })).toContainText("sh -c");
    await expect(page.getByText("TIMELINE")).toBeVisible();
    await expect(page.getByText("PROGRAMS")).toBeVisible();
    // The styles have to be inlined too, or the page is readable but wrong.
    const background = await page.evaluate(
      () => getComputedStyle(document.body).backgroundColor,
    );
    expect(background).not.toBe("rgba(0, 0, 0, 0)");
    expect(trouble).toEqual([]);
  });

  test("the live dashboard serves the same page over loopback", async ({ page }) => {
    const { bin, state } = build();
    record(bin, state);

    const ui = spawn(bin, ["ui"], { env: env(state) });
    const url = await new Promise<string>((resolve, reject) => {
      let out = "";
      const timer = setTimeout(() => reject(new Error(`no link printed; saw: ${out}`)), 30_000);
      ui.stdout.on("data", (chunk) => {
        out += String(chunk);
        const found = out.match(/http:\/\/127\.0\.0\.1:\d+\/\?t=\S+/);
        if (found) {
          clearTimeout(timer);
          resolve(found[0]);
        }
      });
      ui.on("error", reject);
    });

    try {
      const trouble = watchForTrouble(page);
      await page.goto(url);
      // The link carries a key, which the server moves into a cookie and
      // then strips from the address.
      expect(page.url()).not.toContain("?t=");
      await expect(page.getByRole("heading", { level: 1 })).toContainText("sh -c");
      await expect(page.getByText("TIMELINE")).toBeVisible();
      expect(trouble).toEqual([]);

      // Without the key, nothing is served: the dashboard is reachable from
      // this machine only, and only with the link it printed.
      const bare = new URL(url);
      bare.search = "";
      const anonymous = await page.request.get(bare.toString(), {
        headers: { cookie: "" },
      });
      expect(anonymous.status()).toBe(401);
    } finally {
      ui.kill("SIGINT");
    }
  });
});
