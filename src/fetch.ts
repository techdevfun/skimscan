/**
 * Fetching and static page analysis. skimscan fetches the page HTML and
 * each script it references, with a mobile user agent by default (the
 * InfoHawk skimmer only ran on mobile checkout). It never runs a browser,
 * never executes page code, and never submits a form or enters card data.
 */
import { createHash } from "node:crypto";
import type { CspInfo, ScriptInfo } from "./types.js";
import { DESKTOP_UA, MOBILE_UA } from "./types.js";

export const FETCH_TIMEOUT_MS = 10000;
export const MAX_PAGE_BYTES = 5 * 1024 * 1024;
export const MAX_SCRIPT_BYTES = 2 * 1024 * 1024;

export function userAgentFor(kind: "mobile" | "desktop"): string {
  return kind === "mobile" ? MOBILE_UA : DESKTOP_UA;
}

export function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function hostOfUrl(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return "";
  }
}

async function fetchText(
  url: string,
  ua: string,
  maxBytes: number,
): Promise<{ status: number; text: string; headers: Headers }> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      headers: { "user-agent": ua, accept: "*/*" },
      redirect: "follow",
    });
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > maxBytes) {
      throw new Error(
        `response too large (${buf.length} bytes, limit ${maxBytes})`,
      );
    }
    return {
      status: res.status,
      text: buf.toString("utf8"),
      headers: res.headers,
    };
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new Error(`fetch timed out after ${FETCH_TIMEOUT_MS}ms: ${url}`, {
        cause: err,
      });
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export interface FetchedPage {
  url: string;
  finalUrl: string;
  status: number;
  html: string;
  csp: CspInfo;
}

export function parseCsp(raw: string | null): CspInfo {
  if (!raw) {
    return { present: false, raw: "", connectSrc: [], connectSrcWide: false };
  }
  const directives = new Map<string, string[]>();
  for (const part of raw.split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    directives.set(tokens[0].toLowerCase(), tokens.slice(1));
  }
  const connectSrc = directives.get("connect-src") ?? [];
  const wide = connectSrc.some(
    (t) => t === "*" || t === "https:" || t === "http:",
  );
  return { present: true, raw, connectSrc, connectSrcWide: wide };
}

/** Does a CSP connect-src token list allow this host? Ports are ignored. */
export function connectSrcAllows(
  connectSrc: string[],
  host: string,
  pageHost: string,
): boolean {
  const h = host.toLowerCase().split(":")[0];
  const page = pageHost.toLowerCase().split(":")[0];
  for (const rawToken of connectSrc) {
    const t = rawToken.toLowerCase();
    if (t === "*") return true;
    if (t === "https:" || t === "http:") return true;
    if (t === "'self'" && h === page) return true;
    if (t === "'none'") continue;
    // Host-source tokens may carry a scheme (https://api.example.com)
    // and/or a path; only the host part is compared.
    const hostPart = t
      .replace(/^(?:https?|wss?):\/\//, "")
      .split("/")[0]
      .split(":")[0];
    if (hostPart.startsWith("*.") && h.endsWith(hostPart.slice(1))) return true;
    if (hostPart === h) return true;
  }
  return false;
}

export async function fetchPage(
  url: string,
  uaKind: "mobile" | "desktop",
): Promise<FetchedPage> {
  const ua = userAgentFor(uaKind);
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`invalid URL: ${url}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`unsupported URL scheme (need http or https): ${url}`);
  }
  const { status, text, headers } = await fetchText(url, ua, MAX_PAGE_BYTES);
  if (status < 200 || status >= 300) {
    throw new Error(`fetch ${url} failed with HTTP ${status}`);
  }
  const csp = parseCsp(headers.get("content-security-policy"));
  return { url, finalUrl: url, status, html: text, csp };
}

export interface FoundScript {
  kind: "external" | "inline" | "frame";
  url: string;
  inlineSource?: string;
}

const SCRIPT_SRC_RE = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi;
const SCRIPT_INLINE_RE =
  /<script\b(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)<\/script\s*>/gi;
const IFRAME_SRC_RE = /<iframe\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi;

export function extractScripts(html: string, pageUrl: string): FoundScript[] {
  const found: FoundScript[] = [];
  const seen = new Set<string>();
  const page = new URL(pageUrl);
  const resolve = (raw: string): string | null => {
    const src = raw.trim();
    if (!src || src.startsWith("data:") || src.startsWith("javascript:")) {
      return null;
    }
    try {
      return new URL(src, page).href;
    } catch {
      return null;
    }
  };
  for (const m of html.matchAll(SCRIPT_SRC_RE)) {
    const url = resolve(m[1]);
    if (url && !seen.has(url)) {
      seen.add(url);
      found.push({ kind: "external", url });
    }
  }
  for (const m of html.matchAll(SCRIPT_INLINE_RE)) {
    const body = m[1].trim();
    if (!body) continue;
    const key = `inline:${sha256Hex(body).slice(0, 16)}`;
    if (seen.has(key)) continue;
    seen.add(key);
    found.push({
      kind: "inline",
      url: `${pageUrl}#inline-${found.length}`,
      inlineSource: body,
    });
  }
  for (const m of html.matchAll(IFRAME_SRC_RE)) {
    const url = resolve(m[1]);
    if (url && !seen.has(url)) {
      seen.add(url);
      found.push({ kind: "frame", url });
    }
  }
  return found;
}

export async function fetchScripts(
  found: FoundScript[],
  uaKind: "mobile" | "desktop",
): Promise<{ scripts: ScriptInfo[]; sources: Map<string, string> }> {
  const ua = userAgentFor(uaKind);
  const scripts: ScriptInfo[] = [];
  const sources = new Map<string, string>();
  for (const f of found) {
    const host = hostOfUrl(f.url);
    if (f.kind === "inline") {
      const src = f.inlineSource ?? "";
      scripts.push({
        kind: "inline",
        url: f.url,
        host,
        sha256: sha256Hex(src),
        bytes: Buffer.byteLength(src),
        fetched: true,
      });
      sources.set(f.url, src);
      continue;
    }
    if (f.kind === "frame") {
      // A hosted frame is inventoried by URL only in v0.1.0: fetching and
      // parsing a full framed document is out of scope (see README limits).
      // Its host still counts for S1.
      scripts.push({
        kind: "frame",
        url: f.url,
        host,
        sha256: "",
        bytes: 0,
        fetched: false,
        fetchError: "frame content not fetched in v0.1.0",
      });
      sources.set(f.url, "");
      continue;
    }
    try {
      const { status, text } = await fetchText(f.url, ua, MAX_SCRIPT_BYTES);
      if (status < 200 || status >= 300) {
        scripts.push({
          kind: "external",
          url: f.url,
          host,
          sha256: "",
          bytes: 0,
          fetched: false,
          fetchError: `HTTP ${status}`,
        });
        sources.set(f.url, "");
      } else {
        scripts.push({
          kind: "external",
          url: f.url,
          host,
          sha256: sha256Hex(text),
          bytes: Buffer.byteLength(text),
          fetched: true,
        });
        sources.set(f.url, text);
      }
    } catch (err) {
      scripts.push({
        kind: "external",
        url: f.url,
        host,
        sha256: "",
        bytes: 0,
        fetched: false,
        fetchError: err instanceof Error ? err.message : String(err),
      });
      sources.set(f.url, "");
    }
  }
  return { scripts, sources };
}
