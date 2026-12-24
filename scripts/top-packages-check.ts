/**
 * Test 16: false alarm rate on the most downloaded npm packages, live network.
 * Run: npm run test:top1000 -- [--count 1000] [--max-rate 2] [--ignore-unreachable] [--report file.json]
 */
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Guard } from "../src/guard.js";
import { verdictOf } from "../src/engine/engine.js";
import { topNpmPackages } from "../src/engine/data.js";
import { DEFAULT_POLICY } from "../src/engine/policy.js";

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
const flagged = results.filter((r) => {
  const findings = ignoreUnreachable ? r.findings.filter((f) => f.check !== "could-not-check") : r.findings;
  return verdictOf(findings) !== "allow";
});
const unreachable = results.filter((r) => r.findings.some((f) => f.check === "could-not-check" && f.severity !== "info")).length;
const rate = (flagged.length / results.length) * 100;
for (const r of flagged) {
  const reasons = r.findings.filter((f) => (f.severity === "warn" || f.severity === "block") && !(ignoreUnreachable && f.check === "could-not-check")).map((f) => `${f.check}: ${f.message}`);
  console.log(`${r.verdict.toUpperCase()} ${r.name}@${r.version ?? "?"}\n  ${reasons.join("\n  ")}`);
}
console.log(`\nChecked ${results.length} packages in ${Math.round((Date.now() - started) / 1000)}s. False alarms: ${flagged.length} (${rate.toFixed(2)}%), limit ${maxRate}%.`);
if (unreachable) console.log(`${unreachable} packages had a source that could not be reached${ignoreUnreachable ? " (not counted)" : ""}.`);
if (report) writeFileSync(report, JSON.stringify({ checked: results.length, flagged: flagged.map((r) => ({ name: r.name, version: r.version, verdict: r.verdict, findings: r.findings })), rate }, null, 2));
process.exitCode = rate < maxRate ? 0 : 1;
