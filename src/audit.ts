/**
 * Rule evaluation (S1-S7). Static analysis only: the fetched HTML and
 * script sources are matched against patterns. No page code is executed.
 */
import {
  connectSrcAllows,
  extractScripts,
  fetchPage,
  fetchScripts,
} from "./fetch.js";
import { hostMatches } from "./config.js";
import type {
  AuditResult,
  RuleResult,
  ScriptInfo,
  SkimscanConfig,
  Verdict,
} from "./types.js";
import { VERSION } from "./types.js";

const WEBRTC_RE = /RTCPeerConnection|createDataChannel/;
const EVAL_RE = /\beval\s*\(|\bFunction\s*\(/;
const SHA_DIGEST_RE = /crypto\.subtle\.digest\s*\(\s*["']SHA-256["']/i;
const CHUNK_RE = /chunk|slice\s*\(|ArrayBuffer/;

const CARD_FIELD_RES = [
  /card[-_]?number/i,
  /cc[-_]?num/i,
  /\bcvv2?\b/i,
  /\bcvc2?\b/i,
  /expiry/i,
  /expiration/i,
  /exp[-_ ]?date/i,
  /exp[-_ ]?month/i,
  /exp[-_ ]?year/i,
  /cardholder/i,
  /credit[-_]?card/i,
];

const EXFIL_RES = [
  /fetch\s*\(\s*["']((?:https?:)?\/\/[^"'\s]+)["']/gi,
  /\.open\s*\(\s*["'][A-Z]+["']\s*,\s*["']((?:https?:)?\/\/[^"'\s]+)["']/gi,
  /sendBeacon\s*\(\s*["']((?:https?:)?\/\/[^"'\s]+)["']/gi,
  /new\s+WebSocket\s*\(\s*["']((?:https?|wss?):\/\/[^"'\s]+)["']/gi,
  /new\s+EventSource\s*\(\s*["']((?:https?:)?\/\/[^"'\s]+)["']/gi,
];

function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return "";
  }
}

function shortHash(sha: string): string {
  return sha ? sha.slice(0, 12) : "(none)";
}

function normalisePinnedHash(hash: string): string {
  return hash.toLowerCase().replace(/^sha256:/, "");
}

function verdictFor(rules: RuleResult[]): Verdict {
  if (rules.some((r) => r.status === "FAIL" && r.severity === "HIGH")) {
    return "BLOCKED";
  }
  if (rules.some((r) => r.status === "FAIL")) return "REVIEW";
  return "CLEAN";
}

export interface AuditOptions {
  uaKind: "mobile" | "desktop";
  config: SkimscanConfig;
}

export async function runAudit(
  url: string,
  opts: AuditOptions,
): Promise<AuditResult> {
  const page = await fetchPage(url, opts.uaKind);
  const pageHost = hostOf(page.finalUrl);
  const found = extractScripts(page.html, page.finalUrl);
  const { scripts, sources } = await fetchScripts(found, opts.uaKind);
  const warnings: string[] = [];

  const fetchedSources: { info: ScriptInfo; source: string }[] = scripts
    .filter((s) => s.fetched)
    .map((s) => ({ info: s, source: sources.get(s.url) ?? "" }));

  // Script inventory warnings: scripts that could not be fetched cannot be audited.
  for (const s of scripts) {
    if (!s.fetched && s.kind === "external") {
      warnings.push(
        `could not fetch script ${s.url} (${s.fetchError ?? "unknown error"}) - not audited`,
      );
    }
  }
  const scriptCount = scripts.filter((s) => s.kind !== "frame").length;
  if (scriptCount <= 1) {
    warnings.push(
      "page has very few scripts - a client-rendered checkout may hide its real scripts from a static fetch (see README Honest limits)",
    );
  }

  const rules: RuleResult[] = [];
  const fail = (
    id: string,
    name: string,
    severity: "HIGH" | "MEDIUM",
    detail: string,
    evidence: string[],
  ): RuleResult => ({ id, name, severity, status: "FAIL", detail, evidence });
  const pass = (
    id: string,
    name: string,
    severity: "HIGH" | "MEDIUM",
    detail: string,
  ): RuleResult => ({
    id,
    name,
    severity,
    status: "PASS",
    detail,
    evidence: [],
  });
  const skip = (
    id: string,
    name: string,
    severity: "HIGH" | "MEDIUM",
    detail: string,
  ): RuleResult => ({
    id,
    name,
    severity,
    status: "SKIP",
    detail,
    evidence: [],
  });

  // S1 - third-party script on a payment page.
  const thirdParty = scripts.filter(
    (s) =>
      s.kind !== "inline" &&
      s.host &&
      s.host.split(":")[0] !== pageHost.split(":")[0] &&
      !hostMatches(s.host, opts.config.allowlistHosts) &&
      !hostMatches(s.host, opts.config.paymentProviders),
  );
  if (thirdParty.length > 0) {
    rules.push(
      fail(
        "S1",
        "THIRD-PARTY-ON-PAYMENT",
        "HIGH",
        `${thirdParty.length} third-party script(s) not in the allowlist`,
        thirdParty.map((s) => `${s.host} (${s.url})`),
      ),
    );
  } else {
    rules.push(
      pass(
        "S1",
        "THIRD-PARTY-ON-PAYMENT",
        "HIGH",
        "no third-party script outside the allowlist",
      ),
    );
  }

  // S3 - dynamic code (eval / Function / chunk + SHA-256 check).
  const dynamic: { info: ScriptInfo }[] = fetchedSources
    .filter(
      ({ source }) =>
        EVAL_RE.test(source) ||
        (SHA_DIGEST_RE.test(source) && CHUNK_RE.test(source)),
    )
    .map(({ info }) => ({ info }));
  if (dynamic.length > 0) {
    rules.push(
      fail(
        "S3",
        "DYNAMIC-CODE",
        "HIGH",
        `${dynamic.length} script(s) use eval/Function or chunk-load with SHA-256 check`,
        dynamic.map((d) => d.info.url),
      ),
    );
  } else {
    rules.push(
      pass(
        "S3",
        "DYNAMIC-CODE",
        "HIGH",
        "no eval/Function or chunk + SHA-256 pattern",
      ),
    );
  }

  // S4 - exfil to a host outside CSP connect-src. Without a CSP header
  // there is no policy to check against, so S4 is skipped and S7 fires.
  if (!page.csp.present) {
    rules.push(
      skip(
        "S4",
        "EXFIL-OUTSIDE-CSP",
        "HIGH",
        "no CSP header - nothing to check against (see S7)",
      ),
    );
  } else {
    const bad: string[] = [];
    for (const { info, source } of fetchedSources) {
      for (const re of EXFIL_RES) {
        re.lastIndex = 0;
        for (const m of source.matchAll(re)) {
          let target = m[1];
          if (target.startsWith("//")) target = "https:" + target;
          let host: string;
          try {
            host = new URL(target, page.finalUrl).host;
          } catch {
            continue;
          }
          if (!connectSrcAllows(page.csp.connectSrc, host, pageHost)) {
            bad.push(`${host} (in ${info.url})`);
          }
        }
      }
    }
    const exfilEvidence = [...new Set(bad)];
    if (exfilEvidence.length > 0) {
      rules.push(
        fail(
          "S4",
          "EXFIL-OUTSIDE-CSP",
          "HIGH",
          `${exfilEvidence.length} exfil target(s) outside CSP connect-src`,
          exfilEvidence,
        ),
      );
    } else {
      rules.push(
        pass(
          "S4",
          "EXFIL-OUTSIDE-CSP",
          "HIGH",
          "no fetch/XHR/Beacon/WebSocket target outside connect-src",
        ),
      );
    }
  }

  // S5 - card-field read by a script that is not from an allowlisted
  // payment provider.
  const cardReads: string[] = [];
  for (const { info, source } of fetchedSources) {
    const exempt =
      info.kind !== "inline" &&
      (hostMatches(info.host, opts.config.paymentProviders) ||
        hostMatches(info.host, opts.config.allowlistHosts));
    if (exempt) continue;
    const hit = CARD_FIELD_RES.find((re) => re.test(source));
    if (hit) cardReads.push(`${info.url} (matches ${hit.source})`);
  }
  if (cardReads.length > 0) {
    rules.push(
      fail(
        "S5",
        "CARD-FIELD-READ",
        "MEDIUM",
        `${cardReads.length} non-provider script(s) read card fields`,
        cardReads,
      ),
    );
  } else {
    rules.push(
      pass(
        "S5",
        "CARD-FIELD-READ",
        "MEDIUM",
        "no non-provider script reads card fields",
      ),
    );
  }

  // S2 - WebRTC data channel, only when it rides with a card-field read,
  // an off-policy exfil, or dynamic code on the same page. A plain video
  // chat widget does not fail S2 (see examples/support-chat).
  const s3Failed = rules.some((r) => r.id === "S3" && r.status === "FAIL");
  const s4Failed = rules.some((r) => r.id === "S4" && r.status === "FAIL");
  const s5Failed = rules.some((r) => r.id === "S5" && r.status === "FAIL");
  const companion = s5Failed
    ? "card-field read (S5)"
    : s4Failed
      ? "off-policy exfil (S4)"
      : s3Failed
        ? "dynamic code (S3)"
        : "";
  const webrtc = fetchedSources
    .filter(({ source }) => WEBRTC_RE.test(source))
    .map(({ info }) => info);
  if (webrtc.length > 0 && companion) {
    rules.push(
      fail(
        "S2",
        "WEBRTC-CHANNEL",
        "HIGH",
        `WebRTC data channel in ${webrtc.length} script(s) together with ${companion}`,
        webrtc.map((s) => s.url),
      ),
    );
  } else if (webrtc.length > 0) {
    rules.push(
      pass(
        "S2",
        "WEBRTC-CHANNEL",
        "HIGH",
        `WebRTC present in ${webrtc.length} script(s) but no card read, off-policy exfil, or dynamic code on the page`,
      ),
    );
  } else {
    rules.push(
      pass(
        "S2",
        "WEBRTC-CHANNEL",
        "HIGH",
        "no WebRTC data channel in page scripts",
      ),
    );
  }

  // S6 - hosted-form drift: a pinned script changed hash.
  const pinnedEntries = Object.entries(opts.config.pinnedScripts);
  const drift: string[] = [];
  const missing: string[] = [];
  for (const [pinnedUrl, pinnedHash] of pinnedEntries) {
    const foundScript = scripts.find((s) => s.url === pinnedUrl);
    if (!foundScript) {
      missing.push(pinnedUrl);
      continue;
    }
    if (!foundScript.fetched) {
      warnings.push(
        `pinned script ${pinnedUrl} could not be fetched - hash not verified`,
      );
      continue;
    }
    if (normalisePinnedHash(pinnedHash) !== foundScript.sha256.toLowerCase()) {
      drift.push(
        `${pinnedUrl} (expected ${shortHash(normalisePinnedHash(pinnedHash))}, got ${shortHash(foundScript.sha256)})`,
      );
    }
  }
  if (missing.length > 0) {
    warnings.push(
      `pinned script(s) not present on the page: ${missing.join(", ")}`,
    );
  }
  if (drift.length > 0) {
    rules.push(
      fail(
        "S6",
        "HOSTED-FORM-DRIFT",
        "HIGH",
        `${drift.length} pinned script(s) changed hash since approval`,
        drift,
      ),
    );
  } else if (pinnedEntries.length > 0) {
    rules.push(
      pass(
        "S6",
        "HOSTED-FORM-DRIFT",
        "HIGH",
        `${pinnedEntries.length} pinned script(s) match their approved hash`,
      ),
    );
  } else {
    rules.push(
      skip(
        "S6",
        "HOSTED-FORM-DRIFT",
        "HIGH",
        "no pinned scripts in config - nothing to compare",
      ),
    );
  }

  // S7 - CSP missing or connect-src too wide.
  if (!page.csp.present) {
    rules.push(
      fail(
        "S7",
        "CSP-WEAK",
        "MEDIUM",
        "no Content-Security-Policy header on the payment page",
        [],
      ),
    );
  } else if (page.csp.connectSrc.length === 0) {
    rules.push(
      fail(
        "S7",
        "CSP-WEAK",
        "MEDIUM",
        "CSP present but no connect-src directive",
        [],
      ),
    );
  } else if (page.csp.connectSrcWide) {
    rules.push(
      fail(
        "S7",
        "CSP-WEAK",
        "MEDIUM",
        `connect-src too wide: ${page.csp.connectSrc.join(" ")}`,
        [],
      ),
    );
  } else {
    rules.push(
      pass(
        "S7",
        "CSP-WEAK",
        "MEDIUM",
        `CSP present, connect-src: ${page.csp.connectSrc.join(" ")}`,
      ),
    );
  }

  // Keep rule order S1-S7 in output.
  rules.sort((a, b) => a.id.localeCompare(b.id));

  return {
    tool: "skimscan",
    version: VERSION,
    url: page.finalUrl,
    fetchedAt: new Date().toISOString(),
    userAgent: opts.uaKind === "mobile" ? "mobile" : "desktop",
    userAgentKind: opts.uaKind,
    verdict: verdictFor(rules),
    rules,
    scripts,
    csp: page.csp,
    warnings,
  };
}

export function exitForVerdict(v: Verdict): number {
  return v === "CLEAN" ? 0 : 1;
}
