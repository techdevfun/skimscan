/**
 * Output rendering: human-readable audit tables and machine JSON.
 * Keep text lines short (the demo GIF wraps at 112 columns).
 */
import type { AuditResult } from "./types.js";

export const CLEAN_NOTE =
  "No known skimmer pattern detected in this fetch - this does not prove the page is clean.";
export const PERMISSION_NOTE =
  "Only audit sites you own or operate, or that you have permission to audit.";

function pad(s: string, n: number): string {
  return s.length >= n ? s : s + " ".repeat(n - s.length);
}

export function renderAudit(a: AuditResult): string {
  const lines: string[] = [];
  lines.push(`skimscan audit: ${a.url}`);
  lines.push(
    `user agent: ${a.userAgentKind} (mobile UA is the default - the InfoHawk skimmer only ran on mobile checkout)`,
  );
  const ext = a.scripts.filter((s) => s.kind === "external").length;
  const inl = a.scripts.filter((s) => s.kind === "inline").length;
  const frm = a.scripts.filter((s) => s.kind === "frame").length;
  lines.push(
    `scripts: ${a.scripts.length} (${ext} external, ${inl} inline, ${frm} frame) - CSP: ${a.csp.present ? "present" : "missing"}`,
  );
  lines.push("");
  lines.push(
    `${pad("RULE", 5)} ${pad("RESULT", 7)} ${pad("SEVERITY", 9)} DETAIL`,
  );
  for (const r of a.rules) {
    lines.push(
      `${pad(r.id, 5)} ${pad(r.status, 7)} ${pad(r.severity, 9)} ${r.detail}`,
    );
    for (const ev of r.evidence) {
      lines.push(`       - ${ev}`);
    }
  }
  lines.push("");
  for (const w of a.warnings) {
    lines.push(`warning: ${w}`);
  }
  lines.push(`VERDICT: ${a.verdict}`);
  if (a.verdict === "CLEAN") lines.push(CLEAN_NOTE);
  lines.push(PERMISSION_NOTE);
  return lines.join("\n");
}

export function renderCheck(a: AuditResult): string {
  const failed = a.rules.filter((r) => r.status === "FAIL").map((r) => r.id);
  if (a.verdict === "CLEAN") return `CLEAN ${a.url}`;
  return `${a.verdict} ${a.url} (failed: ${failed.join(", ") || "none"})`;
}

export interface DiffResult {
  url: string;
  baselineScripts: number;
  currentScripts: number;
  added: string[];
  removed: string[];
  changed: string[];
  newUnallowlisted: string[];
  exitCode: number;
}

export function renderDiff(d: DiffResult): string {
  const lines: string[] = [];
  lines.push(`skimscan diff: ${d.url}`);
  lines.push(
    `baseline: ${d.baselineScripts} scripts - current: ${d.currentScripts} scripts`,
  );
  if (d.added.length > 0) {
    lines.push(`added (${d.added.length}):`);
    for (const u of d.added) lines.push(`  + ${u}`);
  }
  if (d.removed.length > 0) {
    lines.push(`removed (${d.removed.length}):`);
    for (const u of d.removed) lines.push(`  - ${u}`);
  }
  if (d.changed.length > 0) {
    lines.push(`changed hash (${d.changed.length}):`);
    for (const u of d.changed) lines.push(`  ~ ${u}`);
  }
  if (d.newUnallowlisted.length > 0) {
    lines.push(
      `NEW SCRIPT NOT IN ALLOWLIST (${d.newUnallowlisted.length}) - gate fails:`,
    );
    for (const u of d.newUnallowlisted) lines.push(`  ! ${u}`);
  }
  if (
    d.added.length === 0 &&
    d.removed.length === 0 &&
    d.changed.length === 0
  ) {
    lines.push("no drift - inventory matches the baseline");
  }
  return lines.join("\n");
}

export function toJson(value: unknown): string {
  return JSON.stringify(value, null, 2);
}
