/**
 * End-to-end tests: the real CLI against the fixture server
 * (scripts/serve-fixtures.js), asserting the exact verdict of every
 * fixture from the blueprint.
 */
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const ROOT = resolve(new URL("..", import.meta.url).pathname);
const CLI = join(ROOT, "dist", "cli.js");
const EXAMPLES = join(ROOT, "examples");
const PAGE = "http://127.0.0.1:18123";

let server;
before(async () => {
  server = spawn("node", [join(ROOT, "scripts", "serve-fixtures.js")], {
    cwd: ROOT,
    stdio: ["ignore", "pipe", "pipe"],
  });
  await new Promise((resolveReady, reject) => {
    const timer = setTimeout(
      () => reject(new Error("fixture server did not start")),
      10000,
    );
    server.stdout.on("data", (chunk) => {
      if (String(chunk).includes("fixture server ready")) {
        clearTimeout(timer);
        resolveReady();
      }
    });
    server.stderr.on("data", (chunk) => {
      clearTimeout(timer);
      reject(new Error(`fixture server error: ${chunk}`));
    });
  });
});
after(() => {
  if (server) server.kill();
});

async function cli(args, cwd = ROOT) {
  try {
    const { stdout, stderr } = await execFileAsync("node", [CLI, ...args], {
      cwd,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return {
      code: err.code ?? 1,
      stdout: err.stdout ?? "",
      stderr: err.stderr ?? "",
    };
  }
}

function failedRules(stdout) {
  const ids = [];
  for (const m of stdout.matchAll(/^([S][1-7])\s+FAIL/gm)) ids.push(m[1]);
  return ids.sort();
}

test("init scaffolds skimscan.config.json with payment providers", async () => {
  const dir = mkdtempSync(join(tmpdir(), "skimscan-e2e-init-"));
  const r = await cli(["init", dir]);
  assert.equal(r.code, 0);
  assert.match(r.stdout, /created/);
  const cfg = JSON.parse(
    readFileSync(join(dir, "skimscan.config.json"), "utf8"),
  );
  assert.ok(cfg.paymentProviders.includes("js.stripe.com"));
  assert.deepEqual(cfg.pinnedScripts, {});
  const r2 = await cli(["init", dir]);
  assert.equal(r2.code, 2);
  assert.match(r2.stderr, /already exists/);
});

test("audit clean-checkout: CLEAN, exit 0", async () => {
  const r = await cli(
    ["audit", `${PAGE}/clean-checkout/checkout.html`],
    join(EXAMPLES, "clean-checkout"),
  );
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /VERDICT: CLEAN/);
  assert.match(r.stdout, /does not prove the page is clean/);
});

test("audit infohawk-reconstructed (mobile UA): BLOCKED, S1 S2 S3 S4", async () => {
  const r = await cli([
    "audit",
    `${PAGE}/infohawk-reconstructed/checkout.html`,
  ]);
  assert.equal(r.code, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /VERDICT: BLOCKED/);
  assert.deepEqual(failedRules(r.stdout), ["S1", "S2", "S3", "S4"]);
  assert.match(r.stdout, /example-ads\.invalid/);
});

test("audit infohawk-reconstructed --desktop: loader vanishes, CLEAN", async () => {
  const r = await cli([
    "audit",
    "--desktop",
    `${PAGE}/infohawk-reconstructed/checkout.html`,
  ]);
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /VERDICT: CLEAN/);
  assert.doesNotMatch(r.stdout, /example-ads\.invalid/);
});

test("audit papercut-reconstructed: BLOCKED, S2 S4 S6", async () => {
  const r = await cli(
    ["audit", `${PAGE}/papercut-reconstructed/checkout.html`],
    join(EXAMPLES, "papercut-reconstructed"),
  );
  assert.equal(r.code, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /VERDICT: BLOCKED/);
  assert.deepEqual(failedRules(r.stdout), ["S2", "S4", "S6"]);
  assert.match(r.stdout, /89\.116\.171\.109/);
});

test("audit review-checkout: REVIEW, only S7", async () => {
  const r = await cli(["audit", `${PAGE}/review-checkout/checkout.html`]);
  assert.equal(r.code, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /VERDICT: REVIEW/);
  assert.deepEqual(failedRules(r.stdout), ["S7"]);
});

test("audit card-field-read: REVIEW, only S5", async () => {
  const r = await cli(["audit", `${PAGE}/card-field-read/checkout.html`]);
  assert.equal(r.code, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /VERDICT: REVIEW/);
  assert.deepEqual(failedRules(r.stdout), ["S5"]);
});

test("audit support-chat: CLEAN (WebRTC video chat is not a skimmer)", async () => {
  const r = await cli(
    ["audit", `${PAGE}/support-chat/checkout.html`],
    join(EXAMPLES, "support-chat"),
  );
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /VERDICT: CLEAN/);
});

test("check: one line + exit code for CI", async () => {
  const clean = await cli(
    ["check", `${PAGE}/clean-checkout/checkout.html`],
    join(EXAMPLES, "clean-checkout"),
  );
  assert.equal(clean.code, 0);
  assert.match(clean.stdout.trim(), /^CLEAN http/);
  assert.equal(clean.stdout.trim().split("\n").length, 1);
  const blocked = await cli([
    "check",
    `${PAGE}/infohawk-reconstructed/checkout.html`,
  ]);
  assert.equal(blocked.code, 1);
  assert.match(blocked.stdout, /^BLOCKED .*\(failed: S1, S2, S3, S4\)/);
});

test("audit --json: machine-readable verdict matches the text verdict", async () => {
  const r = await cli(
    ["audit", "--json", `${PAGE}/papercut-reconstructed/checkout.html`],
    join(EXAMPLES, "papercut-reconstructed"),
  );
  assert.equal(r.code, 1);
  const parsed = JSON.parse(r.stdout);
  assert.equal(parsed.verdict, "BLOCKED");
  assert.equal(parsed.tool, "skimscan");
  assert.equal(parsed.version, "0.1.0");
  assert.equal(parsed.rules.filter((x) => x.status === "FAIL").length, 3);
  assert.ok(parsed.scripts.length >= 2);
});

test("diff: desktop baseline vs mobile run catches the new loader script", async () => {
  const dir = mkdtempSync(join(tmpdir(), "skimscan-e2e-diff-"));
  const baselinePath = join(dir, "baseline.json");
  const base = await cli([
    "audit",
    "--desktop",
    "--json",
    `${PAGE}/infohawk-reconstructed/checkout.html`,
  ]);
  assert.equal(base.code, 0);
  writeFileSync(baselinePath, base.stdout);
  const d = await cli([
    "diff",
    "--baseline",
    baselinePath,
    `${PAGE}/infohawk-reconstructed/checkout.html`,
  ]);
  assert.equal(d.code, 1, d.stdout + d.stderr);
  assert.match(d.stdout, /added \(1\)/);
  assert.match(d.stdout, /Insds\.js/);
  assert.match(d.stdout, /NOT IN ALLOWLIST/);
});

test("diff: identical inventory exits 0", async () => {
  const dir = mkdtempSync(join(tmpdir(), "skimscan-e2e-diff2-"));
  const baselinePath = join(dir, "baseline.json");
  const cfgPath = join(EXAMPLES, "clean-checkout", "skimscan.config.json");
  const base = await cli([
    "audit",
    "--json",
    "--config",
    cfgPath,
    `${PAGE}/clean-checkout/checkout.html`,
  ]);
  assert.equal(base.code, 0);
  writeFileSync(baselinePath, base.stdout);
  const d = await cli([
    "diff",
    "--baseline",
    baselinePath,
    "--config",
    cfgPath,
    `${PAGE}/clean-checkout/checkout.html`,
  ]);
  assert.equal(d.code, 0, d.stdout + d.stderr);
  assert.match(d.stdout, /no drift/);
});

test("explain: lists all rules, explains S2 with the InfoHawk anchor", async () => {
  const list = await cli(["explain"]);
  assert.equal(list.code, 0);
  for (const id of ["S1", "S2", "S3", "S4", "S5", "S6", "S7"]) {
    assert.match(list.stdout, new RegExp(`^  ${id} `, "m"));
  }
  const s2 = await cli(["explain", "S2"]);
  assert.equal(s2.code, 0);
  assert.match(s2.stdout, /InfoHawk/);
  assert.match(s2.stdout, /27\/11\/2026/);
  const incident = await cli(["explain", "papercut"]);
  assert.equal(incident.code, 0);
  assert.match(incident.stdout, /80/);
  assert.match(incident.stdout, /102,749/);
  const bad = await cli(["explain", "S9"]);
  assert.equal(bad.code, 2);
});

test("audit: bad URL and unreachable host exit 2", async () => {
  const bad = await cli(["audit", "not-a-url"]);
  assert.equal(bad.code, 2);
  assert.match(bad.stderr, /invalid URL/);
  const down = await cli(["audit", "http://127.0.0.1:1/checkout"]);
  assert.equal(down.code, 2);
});
