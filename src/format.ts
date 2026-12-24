import type { CommandResult, Finding, PackageResult, Verdict } from "./types.js";
import type { LockfileDiffResult } from "./guard.js";

const MARK: Record<Verdict, string> = { allow: "ALLOW", warn: "WARN ", block: "BLOCK" };

export const GUIDANCE: Record<Verdict, string> = {
  allow: "No warning signs found by these checks. Safe to go ahead as far as the guard can tell.",
  warn: "Tell the user what was found, in plain words, and ask before installing.",
  block: "Do not install. Pick another package, or tell the user why it was blocked. Only a person can allow it, by approving a change to .guard.json.",
};

function label(r: PackageResult): string {
  const name = r.alias ? `${r.alias} -> ${r.name}` : r.name;
  return `${name}${r.version ? `@${r.version}` : r.requested && r.requested !== r.name ? ` (${r.requested})` : ""}`;
}

export function reasonsOf(findings: Finding[], verdict: Verdict): Finding[] {
  if (verdict === "allow") return findings.filter((x) => x.check === "policy");
  return findings.filter((x) => x.severity === "block" || x.severity === "warn");
}

export function formatPackage(r: PackageResult, verbose = false): string {
  const lines = [`${MARK[r.verdict]}  ${label(r)}${r.fromCache ? "  (cached)" : ""}`];
  const shown = verbose ? r.findings : reasonsOf(r.findings, r.verdict);
  for (const x of shown) lines.push(`        - ${verbose ? `[${x.severity}] ` : ""}${x.message}`);
  return lines.join("\n");
}

export function formatCommand(r: CommandResult): string {
  const lines: string[] = [];
  for (const p of r.packages) lines.push(formatPackage(p));
  for (const x of r.findings.filter((x) => x.severity !== "info")) lines.push(`${MARK[x.severity === "block" ? "block" : "warn"]}  ${x.message}`);
  if (!r.packages.length && !r.findings.length) lines.push("No package installs found in this command.");
  lines.push("", `Verdict: ${r.verdict}. ${GUIDANCE[r.verdict]}`);
  return lines.join("\n");
}

export function formatDiff(r: LockfileDiffResult): string {
  const lines = [`${r.lockfile}: ${r.changes.length} new or changed package${r.changes.length === 1 ? "" : "s"}`];
  for (const p of r.packages) if (p.verdict !== "allow") lines.push(formatPackage(p));
  const allowed = r.packages.filter((p) => p.verdict === "allow").length;
  if (allowed) lines.push(`ALLOW  ${allowed} other package${allowed === 1 ? "" : "s"}`);
  for (const x of r.findings) lines.push(`WARN   ${x.message}`);
  lines.push("", `Verdict: ${r.verdict}.`);
  return lines.join("\n");
}

/** A short, agent friendly view of a result. Package text stays out. */
export function compactPackage(r: PackageResult) {
  return {
    package: r.name,
    ...(r.alias ? { alias: r.alias } : {}),
    ecosystem: r.ecosystem,
    version: r.version ?? null,
    verdict: r.verdict,
    score: r.score,
    reasons: reasonsOf(r.findings, r.verdict).map((x) => ({ check: x.check, severity: x.severity, message: x.message })),
    ...(r.fromCache ? { fromCache: true } : {}),
  };
}
