/**
 * skimscan.config.json: allowlist hosts, payment providers, and pinned
 * script hashes. Loaded from --config, else ./skimscan.config.json in
 * the working directory, else built-in defaults (no allowlist).
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import type { SkimscanConfig } from "./types.js";

export const CONFIG_FILE = "skimscan.config.json";

export function defaultConfig(): SkimscanConfig {
  return {
    version: 1,
    allowlistHosts: [],
    paymentProviders: [],
    pinnedScripts: {},
  };
}

/** Default payment-provider hosts written by `init`. Trim to the providers you actually use. */
export function scaffoldConfig(): SkimscanConfig {
  return {
    version: 1,
    allowlistHosts: [],
    paymentProviders: [
      "js.stripe.com",
      "checkout.stripe.com",
      "www.paypal.com",
      "www.braintreegateway.com",
      "js.braintreegateway.com",
      "checkoutshopper-live.adyen.com",
    ],
    pinnedScripts: {},
  };
}

export function loadConfig(configPath?: string): {
  config: SkimscanConfig;
  source: string;
} {
  const path = configPath ? resolve(configPath) : resolve(CONFIG_FILE);
  if (!existsSync(path)) {
    return { config: defaultConfig(), source: "defaults (no config file)" };
  }
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch (err) {
    throw new Error(
      `cannot read config ${path}: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `invalid JSON in config ${path}: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`invalid config ${path}: expected a JSON object`);
  }
  const obj = parsed as Record<string, unknown>;
  const config = defaultConfig();
  if (Array.isArray(obj.allowlistHosts)) {
    config.allowlistHosts = obj.allowlistHosts.filter(
      (h): h is string => typeof h === "string",
    );
  }
  if (Array.isArray(obj.paymentProviders)) {
    config.paymentProviders = obj.paymentProviders.filter(
      (h): h is string => typeof h === "string",
    );
  }
  if (
    typeof obj.pinnedScripts === "object" &&
    obj.pinnedScripts !== null &&
    !Array.isArray(obj.pinnedScripts)
  ) {
    for (const [url, hash] of Object.entries(
      obj.pinnedScripts as Record<string, unknown>,
    )) {
      if (typeof hash === "string") config.pinnedScripts[url] = hash;
    }
  }
  return { config, source: configPath ?? CONFIG_FILE };
}

export function writeScaffold(dir: string): string {
  const targetDir = resolve(dir);
  mkdirSync(targetDir, { recursive: true });
  const path = join(targetDir, CONFIG_FILE);
  if (existsSync(path)) {
    throw new Error(
      `${path} already exists - edit it instead of re-scaffolding`,
    );
  }
  writeFileSync(path, JSON.stringify(scaffoldConfig(), null, 2) + "\n");
  return path;
}

/** Host match: exact host, or a "*.example.com" allowlist entry matching subdomains. Ports are ignored. */
export function hostMatches(host: string, patterns: string[]): boolean {
  const h = host.toLowerCase().split(":")[0];
  for (const raw of patterns) {
    const p = raw.toLowerCase().split(":")[0];
    if (p === h) return true;
    if (p.startsWith("*.") && h.endsWith(p.slice(1))) return true;
  }
  return false;
}
