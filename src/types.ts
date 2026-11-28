export const VERSION = "0.1.0";

export const MOBILE_UA =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1";
export const DESKTOP_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

export type Verdict = "CLEAN" | "REVIEW" | "BLOCKED";
export type Severity = "HIGH" | "MEDIUM";
export type RuleStatus = "PASS" | "FAIL" | "SKIP";

export interface RuleResult {
  id: string;
  name: string;
  severity: Severity;
  status: RuleStatus;
  detail: string;
  evidence: string[];
}

export interface ScriptInfo {
  kind: "external" | "inline" | "frame";
  url: string;
  host: string;
  sha256: string;
  bytes: number;
  fetched: boolean;
  fetchError?: string;
}

export interface CspInfo {
  present: boolean;
  raw: string;
  connectSrc: string[];
  connectSrcWide: boolean;
}

export interface AuditResult {
  tool: string;
  version: string;
  url: string;
  fetchedAt: string;
  userAgent: string;
  userAgentKind: "mobile" | "desktop";
  verdict: Verdict;
  rules: RuleResult[];
  scripts: ScriptInfo[];
  csp: CspInfo;
  warnings: string[];
}

export interface SkimscanConfig {
  version: number;
  allowlistHosts: string[];
  paymentProviders: string[];
  pinnedScripts: Record<string, string>;
}
