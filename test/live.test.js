/**
 * Live smoke tests: the public sources the README cites, plus the
 * registry/org name checks. Every check soft-skips on 403/429/network
 * failure (bot protection, rate limits) so CI never goes red on a live
 * source it cannot reach. Name checks assert 404-OR-200: after the repo
 * flips public the org check returns 200 and must still pass.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

async function head(url) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 15000);
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      redirect: "follow",
      headers: { "user-agent": "skimscan-live-smoke/0.1.0" },
    });
    return res.status;
  } finally {
    clearTimeout(timer);
  }
}

function softSkip(t, status, label) {
  if (status === 403 || status === 429 || status === 0) {
    t.skip(
      `${label} unreachable from this runner (HTTP ${status || "network error"}) - soft skip`,
    );
    return true;
  }
  return false;
}

test("live: infohawk.com responds (InfoHawk article source)", async (t) => {
  const status = await head("https://infohawk.com/").catch(() => 0);
  if (softSkip(t, status, "infohawk.com")) return;
  assert.ok(status >= 200 && status < 400, `infohawk.com HTTP ${status}`);
});

test("live: guard.io responds (Guardio PaperCut source)", async (t) => {
  const status = await head("https://guard.io/").catch(() => 0);
  if (softSkip(t, status, "guard.io")) return;
  assert.ok(status >= 200 && status < 400, `guard.io HTTP ${status}`);
});

test("live: npm skimscan is 404 or 200 (not published yet)", async (t) => {
  const status = await head("https://registry.npmjs.org/skimscan").catch(
    () => 0,
  );
  if (softSkip(t, status, "npm registry")) return;
  assert.ok(status === 404 || status === 200, `npm skimscan HTTP ${status}`);
});

test("live: github org repo techdevfun/skimscan is 404 or 200", async (t) => {
  const status = await head(
    "https://api.github.com/repos/techdevfun/skimscan",
  ).catch(() => 0);
  if (softSkip(t, status, "github api")) return;
  assert.ok(
    status === 404 || status === 200,
    `techdevfun/skimscan HTTP ${status}`,
  );
});
