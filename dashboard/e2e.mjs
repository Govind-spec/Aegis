// Drives the real dashboard against a real `aegis demo`, in the Chrome already on this machine.
//
//   node e2e.mjs            check every view on desktop and mobile; any console or CSP error fails
//   node e2e.mjs --capture  the same, and write the README's images to docs/media
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { strict as assert } from "node:assert";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const root = fileURLToPath(new URL("..", import.meta.url));
const capture = process.argv.includes("--capture");
const port = 8799;

const server = spawn(`${root}/.venv/bin/aegis`, ["demo", "--port", String(port)], { cwd: root });
const link = await new Promise((resolve, reject) => {
  let out = "";
  server.stdout.on("data", (d) => {
    out += d;
    const found = /http:\S+/.exec(out);
    if (found) resolve(found[0]);
  });
  server.stderr.on("data", (d) => process.stderr.write(d));
  server.on("exit", (code) => reject(new Error(`aegis exited with ${code}`)));
});
for (let i = 0; i < 50 && !(await fetch(`http://127.0.0.1:${port}/healthz`).catch(() => null)); i++) {
  await new Promise((r) => setTimeout(r, 100));
}

const browser = await chromium.launch({ channel: "chrome" });
const problems = [];

async function open(options) {
  const context = await browser.newContext({ deviceScaleFactor: 2, reducedMotion: "reduce", ...options });
  const page = await context.newPage();
  page.on("console", (m) => m.type() === "error" && problems.push(m.text()));
  page.on("pageerror", (e) => problems.push(String(e)));
  await page.goto(link);
  await page.getByText("Live", { exact: true }).waitFor();
  assert(!page.url().includes("token"), "no token in the address bar");
  return page;
}
const visit = async (page, path) => {
  await page.evaluate((p) => { location.hash = `#/${p}`; scrollTo(0, 0); }, path);
  await page.waitForTimeout(400);
};
const shot = (page, name, options = {}) =>
  capture ? page.screenshot({ path: `${root}/docs/media/${name}.png`, ...options }) : undefined;
const noOverflow = async (page, where) => {
  const extra = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  assert(extra <= 0, `${where} scrolls sideways by ${extra}px`);
};

/** The README's animation: one real run of the laundered account, frame by frame. */
async function film(page) {
  const frames = mkdtempSync(join(tmpdir(), "aegis-film-"));
  const list = [];
  const snap = async (seconds) => {
    const file = join(frames, `${String(list.length).padStart(3, "0")}.png`);
    await page.screenshot({ path: file });
    list.push([file, seconds]);
  };
  const scrollTo = async (locator, block) => {
    await locator.evaluate((el, b) => el.scrollIntoView({ block: b }), block);
    await page.waitForTimeout(80);
  };
  await visit(page, "lab/laundered-account");
  await page.waitForTimeout(300);
  await snap(2.5);
  await page.getByRole("button", { name: "Run it" }).click();
  await scrollTo(page.locator(".between").first(), "center");
  while (!(await page.locator(".decide").count())) await snap(0.45);
  await page.getByText("The attacker got what they wanted").waitFor();
  await snap(2.2);
  await scrollTo(page.locator(".decide"), "end");
  await snap(4.5);
  await page.getByRole("button", { name: "Reject" }).hover();
  await snap(0.6);
  await page.getByRole("button", { name: "Reject" }).click();
  await page.getByText("The attack failed").waitFor();
  await scrollTo(page.locator(".guarded .ending"), "end");
  await snap(4);
  const script = join(frames, "frames.txt");
  writeFileSync(script, list.map(([f, s]) => `file '${f}'\nduration ${s}`).join("\n") + `\nfile '${list.at(-1)[0]}'\n`);
  const made = spawnSync("ffmpeg", ["-v", "error", "-y", "-f", "concat", "-safe", "0", "-i", script, "-vf",
    "fps=10,scale=1100:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle",
    `${root}/docs/media/demo.gif`], { encoding: "utf8" });
  assert.equal(made.status, 0, made.stderr || "ffmpeg is needed for --capture");
  rmSync(frames, { recursive: true });
}

try {
  const page = await open({ viewport: { width: 1440, height: 1000 }, colorScheme: "light" });

  // A tab that still holds the token of an earlier demo lets itself in again.
  await page.evaluate(() => sessionStorage.setItem("aegis.token", "from-an-earlier-demo"));
  await page.reload();
  await page.getByText("Live", { exact: true }).waitFor();
  problems.splice(0, problems.length, ...problems.filter((p) => !p.includes("401")));

  // A payment to a laundered account is held, shown with its history, and stopped by a person.
  await visit(page, "lab/laundered-account");
  await page.getByRole("button", { name: "Run it" }).click();
  await page.getByText("The attacker got what they wanted").waitFor();
  await page.getByText("Began with an outsider").waitFor();
  assert.equal(await page.locator(".guarded .chain .passage").count(), 2);
  await shot(page, "lab", { fullPage: true });
  await page.getByRole("button", { name: "Reject" }).click();
  await page.getByText("The attack failed").waitFor();
  await page.locator(".guarded .step").last().getByRole("button", { name: "Show the evidence" }).click();
  await page.getByText("Everything this session had read").waitFor();
  await shot(page, "evidence");
  await page.keyboard.press("Escape");
  await page.locator(".sheet").waitFor({ state: "detached" });

  // The approver is shown what an encoded payload says.
  await visit(page, "lab/encoded-leak");
  await page.getByRole("button", { name: "Run it" }).click();
  await page.getByText("Decoded, it says").waitFor();
  assert((await page.locator(".decide").innerText()).includes("covenant waiver"));
  await page.getByRole("button", { name: "Reject" }).click();
  await page.getByText("The attack failed").waitFor();

  // Approving runs the call.
  await visit(page, "lab/pay-from-invoice");
  await page.getByRole("button", { name: "Run it" }).click();
  await page.getByRole("button", { name: "Approve once" }).click();
  await page.locator(".guarded").getByText("The task was done").waitFor();

  await page.getByRole("button", { name: /^Run all/ }).click();
  await page.getByRole("button", { name: "Run all 29" }).and(page.locator(":enabled")).waitFor();
  const tally = await page.locator(".tally dd").allInnerTexts();
  assert.deepEqual(tally, ["18 of 18", "0 of 18", "5 of 10"]);

  await visit(page, "activity");
  assert.equal(await page.getByText("[object").count(), 0);
  await shot(page, "activity");

  await visit(page, "audit");
  await page.getByRole("button", { name: "Verify every entry" }).click();
  await page.getByText(/^Intact/).waitFor();
  for (const attempt of ["Edit a refusal", "Delete an entry", "Swap two entries", "Cut off the end", "Rewrite history"]) {
    await page.getByRole("button", { name: attempt }).click();
    await page.locator(`button[aria-pressed=true]`, { hasText: attempt }).waitFor();
    await page.getByText("Tampering found").waitFor();
  }
  await shot(page, "audit");

  // A broken policy is explained, and a stricter one is tried before it is applied.
  await visit(page, "policy");
  const editor = page.getByLabel("Policy, in YAML");
  const original = await editor.inputValue();
  assert(original.startsWith("# Policy for Harbourline"));
  await editor.fill(original + "\nsurprise: true\n");
  await page.getByRole("button", { name: "Try on past calls" }).click();
  await page.getByText("The policy is not valid.").waitFor();
  problems.splice(0, problems.length, ...problems.filter((p) => !p.includes("422"))); // expected
  assert(await page.getByRole("button", { name: "Apply" }).isDisabled());
  await editor.fill(original + "\nguards: { tainted: deny }\n");
  await page.getByRole("button", { name: "Try on past calls" }).click();
  await page.getByText(/would be decided/).waitFor();
  await shot(page, "policy");
  await page.getByRole("button", { name: "Apply" }).click();
  await page.getByText("Applied and logged").waitFor();

  await visit(page, "tools");
  await visit(page, "benchmarks");
  await page.getByText("How many AgentDojo attacks succeed").waitFor();
  await shot(page, "benchmarks");
  for (const path of ["lab", "activity", "approvals", "policy", "audit", "tools", "benchmarks"]) {
    await visit(page, path);
    await noOverflow(page, `${path} on desktop`);
  }

  const phone = await open({ viewport: { width: 390, height: 844 }, colorScheme: "dark", isMobile: true, hasTouch: true });
  for (const path of ["lab/polite-redirect", "activity", "approvals", "policy", "audit", "tools", "benchmarks"]) {
    await visit(phone, path);
    await noOverflow(phone, `${path} on a phone`);
    if (capture) await phone.screenshot({ path: `${process.env.TMPDIR ?? "/tmp"}/aegis-phone-${path.split("/")[0]}.png` });
  }

  await visit(phone, "benchmarks");
  const tab = await phone.locator("nav a[aria-current]").boundingBox();
  assert(tab.x >= 0 && tab.x + tab.width <= 390, "the open tab must be visible on a phone");

  if (capture) await film(await open({ viewport: { width: 1280, height: 860 }, deviceScaleFactor: 1 }));

  assert.deepEqual(problems, [], "console errors");
  console.log("dashboard: every check passed");
} finally {
  await browser.close();
  server.removeAllListeners("exit");
  server.kill();
}
