/**
 * Fixture server for tests and the demo. Serves the examples/ tree on two
 * origins so allowlist behaviour is real: pages on 127.0.0.1:18123, the
 * "third-party" host on localhost:18124. Per-fixture headers come from
 * <fixture>/server.json. The infohawk fixture serves its loader script
 * tag only to mobile user agents, matching the public reporting (the
 * skimmer only ran on mobile checkout).
 */
import { createServer } from "node:http";
import { existsSync, readFileSync } from "node:fs";
import { join, resolve, extname } from "node:path";

const ROOT = resolve(new URL("..", import.meta.url).pathname, "examples");
const PAGE_PORT = Number(process.env.SKIMSCAN_PAGE_PORT ?? 18123);
const CDN_PORT = Number(process.env.SKIMSCAN_CDN_PORT ?? 18124);

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".md": "text/plain; charset=utf-8",
};

function isMobile(req) {
  const ua = req.headers["user-agent"] ?? "";
  return /iPhone|Android|Mobile/i.test(ua);
}

function fixtureHeaders(fixture) {
  const p = join(ROOT, fixture, "server.json");
  if (!existsSync(p)) return {};
  try {
    return JSON.parse(readFileSync(p, "utf8")).headers ?? {};
  } catch {
    return {};
  }
}

function handler(req, res) {
  const url = new URL(req.url ?? "/", "http://localhost");
  const rel = decodeURIComponent(url.pathname).replace(/^\/+/, "");
  const full = join(ROOT, rel);
  if (!full.startsWith(ROOT) || !existsSync(full) || !full.includes(".")) {
    res.writeHead(404, { "content-type": "text/plain" });
    res.end("not found\n");
    return;
  }
  const parts = rel.split("/");
  const fixture = parts[0];
  const headers = {
    ...(MIME[extname(full)] ? { "content-type": MIME[extname(full)] } : {}),
  };
  // Page server only: apply the fixture CSP. The CDN origin sends none.
  if (req.socket.localPort === PAGE_PORT) {
    Object.assign(headers, fixtureHeaders(fixture));
  }
  let body = readFileSync(full, "utf8");
  // infohawk loader is mobile-only in the public reporting: desktop
  // user agents get the page without the loader script tag.
  if (
    fixture === "infohawk-reconstructed" &&
    rel.endsWith("checkout.html") &&
    !isMobile(req)
  ) {
    body = body
      .split("\n")
      .filter((line) => !line.includes("Insds.js"))
      .join("\n");
  }
  res.writeHead(200, headers);
  res.end(body);
}

const pageServer = createServer(handler);
const cdnServer = createServer(handler);
pageServer.listen(PAGE_PORT, "127.0.0.1", () => {
  console.log(`fixture pages on http://127.0.0.1:${PAGE_PORT}`);
  cdnServer.listen(CDN_PORT, "127.0.0.1", () => {
    console.log(`fixture third-party origin on http://localhost:${CDN_PORT}`);
    console.log("fixture server ready");
  });
});
