#!/usr/bin/env node
/**
 * skimscan CLI: audit a checkout page for card-skimmer patterns before
 * you deploy. Static fetch only - no browser, no card data, no code
 * execution. Only audit sites you own or have permission to audit.
 *
 * Commands: init, audit, check, diff, explain. Exit codes: 0 CLEAN,
 * 1 BLOCKED/REVIEW (or diff drift), 2 input or fetch error.
 */
import { existsSync, readFileSync } from "node:fs";
import { relative } from "node:path";
import { exitForVerdict, runAudit } from "./audit.js";
import { loadConfig, writeScaffold } from "./config.js";
import { diffInventories } from "./diff.js";
import {
  PERMISSION_NOTE,
  renderAudit,
  renderCheck,
  renderDiff,
  toJson,
} from "./report.js";
import { INCIDENTS, RULES, findRule } from "./rules.js";
import type { AuditResult } from "./types.js";
import { VERSION } from "./types.js";

const USAGE = `skimscan ${VERSION} - audit a checkout page for card-skimmer patterns before deploy.

Usage:
  skimscan init [dir]                         scaffold skimscan.config.json
  skimscan audit <url> [--desktop] [--json] [--config <path>]
                                              inventory scripts + 7 rules + verdict
  skimscan check <url> [--desktop] [--json] [--config <path>]
                                              CI gate: 1-line verdict + exit code
  skimscan diff --baseline <baseline.json> <url> [--json] [--config <path>]
                                              exit 1 on a new unallowlisted script
  skimscan explain [rule]                     list rules, or explain one (try: S2, infohawk, papercut)

Exit codes: 0 CLEAN, 1 BLOCKED or REVIEW (or diff drift), 2 input/fetch error.
Audit fetches with a mobile user agent by default: the InfoHawk skimmer
only ran on mobile checkout. Use --desktop to compare.
${PERMISSION_NOTE}
CLEAN means "no known pattern detected in this fetch", not "proven clean".`;

interface Flags {
  json: boolean;
  desktop: boolean;
  config?: string;
  baseline?: string;
  positional: string[];
}

function parseFlags(args: string[]): Flags {
  const flags: Flags = { json: false, desktop: false, positional: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--json") flags.json = true;
    else if (a === "--desktop") flags.desktop = true;
    else if (a === "--config") {
      const v = args[++i];
      if (!v) throw new Error("--config needs a path");
      flags.config = v;
    } else if (a === "--baseline") {
      const v = args[++i];
      if (!v) throw new Error("--baseline needs a path");
      flags.baseline = v;
    } else if (a.startsWith("--")) {
      throw new Error(`unknown flag: ${a}`);
    } else {
      flags.positional.push(a);
    }
  }
  return flags;
}

function loadBaseline(path: string): AuditResult {
  if (!existsSync(path)) throw new Error(`baseline not found: ${path}`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, "utf8"));
  } catch (err) {
    throw new Error(
      `invalid JSON in baseline ${path}: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }
  if (
    typeof parsed !== "object" ||
    parsed === null ||
    !Array.isArray((parsed as { scripts?: unknown }).scripts)
  ) {
    throw new Error(
      `invalid baseline ${path}: expected an audit --json object with a scripts array`,
    );
  }
  return parsed as AuditResult;
}

function fail(message: string): never {
  console.error(`error: ${message}`);
  process.exit(2);
}

async function cmdAudit(url: string, flags: Flags): Promise<void> {
  const { config, source } = loadConfig(flags.config);
  let result: AuditResult;
  try {
    result = await runAudit(url, {
      uaKind: flags.desktop ? "desktop" : "mobile",
      config,
    });
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err));
  }
  if (flags.json) {
    console.log(toJson(result));
  } else {
    console.log(renderAudit(result));
    console.log(`config: ${source}`);
  }
  process.exit(exitForVerdict(result.verdict));
}

async function cmdCheck(url: string, flags: Flags): Promise<void> {
  const { config } = loadConfig(flags.config);
  let result: AuditResult;
  try {
    result = await runAudit(url, {
      uaKind: flags.desktop ? "desktop" : "mobile",
      config,
    });
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err));
  }
  if (flags.json) {
    console.log(toJson({ url: result.url, verdict: result.verdict }));
  } else {
    console.log(renderCheck(result));
  }
  console.error(PERMISSION_NOTE);
  process.exit(exitForVerdict(result.verdict));
}

async function cmdDiff(url: string, flags: Flags): Promise<void> {
  if (!flags.baseline) fail("diff needs --baseline <baseline.json>");
  const baseline = loadBaseline(flags.baseline);
  const { config } = loadConfig(flags.config);
  let current: AuditResult;
  try {
    current = await runAudit(url, {
      uaKind: flags.desktop ? "desktop" : "mobile",
      config,
    });
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err));
  }
  const d = diffInventories(baseline, current, config);
  if (flags.json) {
    console.log(toJson(d));
  } else {
    console.log(renderDiff(d));
  }
  process.exit(d.exitCode);
}

function cmdExplain(topic?: string): void {
  if (!topic) {
    console.log("Rules (skimscan 0.1.0):");
    for (const r of RULES) {
      console.log(`  ${r.id} [${r.severity}] ${r.name} - ${r.what}`);
    }
    console.log("");
    console.log("Incidents: explain infohawk | explain papercut");
    console.log("Detail: explain S1 .. S7");
    return;
  }
  const incident = INCIDENTS[topic.toLowerCase()];
  if (incident) {
    console.log(incident);
    return;
  }
  const rule = findRule(topic);
  if (!rule) {
    console.error(`error: unknown rule or incident: ${topic}`);
    process.exit(2);
  }
  console.log(`${rule.id} [${rule.severity}] ${rule.name}`);
  console.log(`What: ${rule.what}`);
  console.log(`Why: ${rule.why}`);
  console.log(`Anchor: ${rule.anchor}`);
}

function cmdInit(dir: string): void {
  try {
    const path = writeScaffold(dir);
    const shown = relative(process.cwd(), path);
    console.log(`created ${shown.startsWith("..") ? path : shown}`);
    console.log(
      "Edit allowlistHosts and pinnedScripts for your checkout, then run:",
    );
    console.log("  skimscan audit https://your-shop.example/checkout");
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err));
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];
  if (!cmd || cmd === "--help" || cmd === "-h") {
    console.log(USAGE);
    return;
  }
  if (cmd === "--version" || cmd === "-v") {
    console.log(`skimscan ${VERSION}`);
    return;
  }
  let flags: Flags;
  try {
    flags = parseFlags(args.slice(1));
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err));
  }
  switch (cmd) {
    case "init":
      cmdInit(flags.positional[0] ?? ".");
      break;
    case "audit": {
      const url = flags.positional[0];
      if (!url) fail("audit needs a URL");
      await cmdAudit(url, flags);
      break;
    }
    case "check": {
      const url = flags.positional[0];
      if (!url) fail("check needs a URL");
      await cmdCheck(url, flags);
      break;
    }
    case "diff": {
      const url = flags.positional[0];
      if (!url) fail("diff needs a URL");
      await cmdDiff(url, flags);
      break;
    }
    case "explain":
      cmdExplain(flags.positional[0]);
      break;
    default:
      console.error(`error: unknown command: ${cmd}`);
      console.log(USAGE);
      process.exit(2);
  }
}

main().catch((err: unknown) => {
  console.error(`error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(2);
});
