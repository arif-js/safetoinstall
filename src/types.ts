export type Ecosystem = "npm" | "pypi";
export type Verdict = "allow" | "warn" | "block";
export type Severity = "block" | "warn" | "info" | "trust";

export type CheckId =
  | "policy"
  | "known-malware"
  | "not-found"
  | "look-alike"
  | "new-package"
  | "new-version"
  | "publisher-change"
  | "provenance-dropped"
  | "install-scripts"
  | "risky-code"
  | "vulnerabilities"
  | "deprecated"
  | "agent-instructions"
  | "unknown-source"
  | "could-not-check"
  | "too-large"
  | "no-matching-version"
  | "private-package"
  | "workspace-package"
  | "trust-provenance"
  | "trust-repository"
  | "trust-downloads"
  | "unparsed-command"
  | "script-install"
  | "extra-index";

export interface Finding {
  check: CheckId;
  severity: Severity;
  /** Risk points this finding adds (negative for trust signals). */
  points: number;
  message: string;
  evidence?: Record<string, unknown>;
}

export type SourceKind = "registry" | "git" | "url" | "path" | "workspace";

export interface PackageRef {
  ecosystem: Ecosystem;
  /** Real package name (after alias resolution). */
  name: string;
  /** Version range, exact version or dist tag. Empty means latest. */
  spec: string;
  source: SourceKind;
  /** The text as written in the command. */
  raw: string;
  /** Alias name when installed as alias@npm:real@1. */
  alias?: string;
  /** Downloads and runs at once (npx, pnpm dlx, bunx, uvx). */
  runNow?: boolean;
}

export interface PackageFacts {
  latest?: string;
  created?: string;
  versionPublished?: string;
  publisher?: string;
  previousPublishers?: string[];
  installScripts?: Record<string, string>;
  provenance?: boolean;
  weeklyDownloads?: number;
  repository?: string;
  maintainers?: string[];
  deprecated?: string;
  description?: string;
  advisories?: Array<{ id: string; summary?: string; severity?: string; malicious: boolean }>;
  scannedFiles?: string[];
  registry?: string;
}

export interface PackageResult {
  ecosystem: Ecosystem;
  name: string;
  requested: string;
  version?: string;
  verdict: Verdict;
  /** 0 to 100, higher is riskier. Block findings push it to 100. */
  score: number;
  findings: Finding[];
  facts: PackageFacts;
  checkedAt: string;
  fromCache?: boolean;
  alias?: string;
}

export interface CommandResult {
  verdict: Verdict;
  command: string;
  packages: PackageResult[];
  /** Findings about the command itself (unparsed parts, piped scripts). */
  findings: Finding[];
}
