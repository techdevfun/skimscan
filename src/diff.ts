/**
 * Inventory drift: compare the current script inventory of a URL against
 * a baseline taken from an earlier `audit --json` run. Exit 1 when a new
 * script appears that is not in the allowlist, or when a script that was
 * in the baseline changed hash (the PaperCut pattern: one line added to
 * a shared form).
 */
import { hostMatches } from "./config.js";
import type { AuditResult, SkimscanConfig } from "./types.js";
import type { DiffResult } from "./report.js";

function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return "";
  }
}

export function diffInventories(
  baseline: AuditResult,
  current: AuditResult,
  config: SkimscanConfig,
): DiffResult {
  const baseByUrl = new Map(baseline.scripts.map((s) => [s.url, s]));
  const curByUrl = new Map(current.scripts.map((s) => [s.url, s]));
  const added: string[] = [];
  const removed: string[] = [];
  const changed: string[] = [];
  const newUnallowlisted: string[] = [];

  for (const [url, s] of curByUrl) {
    if (!baseByUrl.has(url)) {
      added.push(url);
      // A new script fails the gate unless its host is allowlisted.
      // Same-origin and inline additions count too: PaperCut was one
      // added line in a first-party hosted form, and a new inline
      // script is new code on the checkout. Re-approve the inventory
      // with a fresh audit --json baseline to clear the gate.
      const host = hostOf(url);
      if (
        !hostMatches(host, config.allowlistHosts) &&
        !hostMatches(host, config.paymentProviders)
      ) {
        newUnallowlisted.push(url);
      }
    } else {
      const b = baseByUrl.get(url);
      if (b && s.sha256 && b.sha256 && s.sha256 !== b.sha256) {
        changed.push(url);
      }
    }
  }
  for (const url of baseByUrl.keys()) {
    if (!curByUrl.has(url)) removed.push(url);
  }

  const exitCode = newUnallowlisted.length > 0 || changed.length > 0 ? 1 : 0;
  return {
    url: current.url,
    baselineScripts: baseline.scripts.length,
    currentScripts: current.scripts.length,
    added,
    removed,
    changed,
    newUnallowlisted,
    exitCode,
  };
}
