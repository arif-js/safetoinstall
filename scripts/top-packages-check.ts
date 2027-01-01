/**
 * Test 16: false alarm rate on the most downloaded npm packages, live network.
 * A "new-version" warning is correct for any fresh release, so a package with only that warning is listed but not counted.
 * Run: npm run test:top1000 -- [--count 1000] [--max-rate 2] [--ignore-unreachable] [--report file.json]
 */
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Guard } from "../src/guard.js";
import { verdictOf } from "../src/engine/engine.js";
import { topNpmPackages } from "../src/engine/data.js";
import { DEFAULT_POLICY } from "../src/engine/policy.js";
import type { PackageResult } from "../src/types.js";

const args = process.argv.slice(2);
const opt = (name: string, def: string) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && args[i + 1] ? args[i + 1]! : def;
};
const count = Number(opt("count", "1000"));
const maxRate = Number(opt("max-rate", "2"));
const ignoreUnreachable = args.includes("--ignore-unreachable");
const report = opt("report", "");

const guard = new Guard({ cwd: mkdtempSync(join(tmpdir(), "ig-top-")), cacheDir: mkdtempSync(join(tmpdir(), "ig-top-cache-")), policy: { ...DEFAULT_POLICY }, env: {} });
const names = topNpmPackages().slice(0, count);
const started = Date.now();
const results = await guard.engine.checkAll(names.map((n) => guard.ref(n)), 12);
const relevant = (r: PackageResult) => (ignoreUnreachable ? r.findings.filter((f) => f.check !== "could-not-check") : r.findings);
const warned = results.filter((r) => verdictOf(relevant(r)) !== "allow");
const flagged = warned.filter((r) => verdictOf(relevant(r).filter((f) => f.check !== "new-version")) !== "allow");
const newVersions = warned.filter((r) => !flagged.includes(r));
const unreachable = results.filter((r) => r.findings.some((f) => f.check === "could-not-check" && f.severity !== "info")).length;
const rate = (flagged.length / results.length) * 100;
const print = (r: PackageResult) => {
  const reasons = relevant(r).filter((f) => f.severity === "warn" || f.severity === "block").map((f) => `${f.check}: ${f.message}`);
  console.log(`${r.verdict.toUpperCase()} ${r.name}@${r.version ?? "?"}\n  ${reasons.join("\n  ")}`);
};
if (newVersions.length) console.log(`New versions, not counted as false alarms: ${newVersions.length}`);
newVersions.forEach(print);
if (flagged.length) console.log(`\nFalse alarms: ${flagged.length}`);
flagged.forEach(print);
console.log(`\nChecked ${results.length} packages in ${Math.round((Date.now() - started) / 1000)}s. False alarms: ${flagged.length} (${rate.toFixed(2)}%), limit ${maxRate}%. New versions, not counted: ${newVersions.length}.`);
if (unreachable) console.log(`${unreachable} packages had a source that could not be reached${ignoreUnreachable ? " (not counted)" : ""}.`);
const summary = (r: PackageResult) => ({ name: r.name, version: r.version, verdict: r.verdict, findings: r.findings });
if (report) writeFileSync(report, JSON.stringify({ checked: results.length, flagged: flagged.map(summary), newVersions: newVersions.map(summary), rate }, null, 2));
process.exitCode = rate < maxRate ? 0 : 1;
