/**
 * Refreshes data/top-npm.json and data/top-pypi.json from public lists.
 * Run: npm run update-data (needs network access to registry.npmjs.org and hugovk.github.io)
 */
import { writeFileSync } from "node:fs";
import { readTgz } from "../src/analyzer/tar.js";

const today = new Date().toISOString().slice(0, 10);

async function npmTop(): Promise<string[]> {
  const meta = (await (await fetch("https://registry.npmjs.org/npm-high-impact/latest")).json()) as { version: string; dist: { tarball: string } };
  const tgz = Buffer.from(await (await fetch(meta.dist.tarball)).arrayBuffer());
  const { files } = readTgz(tgz, { maxUnpackedBytes: 50 * 1024 * 1024, maxFiles: 1000 }, (p) => p.endsWith("lib/top-download.js"));
  const src = files[0]?.data.toString("utf8") ?? "";
  const names = [...src.matchAll(/'([^']+)'/g)].map((m) => m[1]!);
  if (names.length < 3000) throw new Error(`npm-high-impact gave only ${names.length} names`);
  writeFileSync("data/top-npm.json", JSON.stringify({ source: `npm-high-impact ${meta.version} (MIT), ordered by downloads`, generated: today, packages: names.slice(0, 3000) }, null, 0));
  return names;
}

async function pypiTop(): Promise<string[]> {
  const res = await fetch("https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json");
  const data = (await res.json()) as { rows: Array<{ project: string }> };
  const names = data.rows.map((r) => r.project).slice(0, 1000);
  writeFileSync("data/top-pypi.json", JSON.stringify({ source: "hugovk/top-pypi-packages, 30 days", generated: today, packages: names }, null, 0));
  return names;
}

const npm = await npmTop().catch((e: Error) => (console.error(`npm list not updated: ${e.message}`), []));
const py = await pypiTop().catch((e: Error) => (console.error(`PyPI list not updated: ${e.message}`), []));
console.log(`npm: ${npm.length} names, PyPI: ${py.length} names`);
