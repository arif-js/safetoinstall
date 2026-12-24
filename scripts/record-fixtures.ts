/**
 * Records trimmed npm registry answers for the top packages into test/fixtures/registry,
 * so unit tests run on real data with no live network. Email addresses are left out. Run: npx tsx scripts/record-fixtures.ts [count]
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { trimPackument, packumentUrl, PUBLIC_NPM_REGISTRY, type Packument } from "../src/sources/npm.js";
import { topNpmPackages } from "../src/engine/data.js";

const count = Number(process.argv[2] ?? 100);
const extra = ["esbuild", "sharp", "core-js", "zod"];
const names = [...new Set([...topNpmPackages().slice(0, count), ...extra])];
const dir = join("test", "fixtures", "registry");
mkdirSync(dir, { recursive: true });

function slim(p: Packument): Packument {
  const order = Object.keys(p.versions).filter((v) => p.time[v]).sort((a, b) => Date.parse(p.time[a]!) - Date.parse(p.time[b]!));
  const keep = new Set([...order.slice(-25), ...Object.values(p["dist-tags"])]);
  const versions = Object.fromEntries(Object.entries(p.versions).filter(([v]) => keep.has(v)));
  const time = Object.fromEntries(Object.entries(p.time).filter(([k]) => keep.has(k) || k === "created" || k === "modified"));
  return { ...p, versions, time, readme: p.readme?.slice(0, 3000) };
}

let done = 0;
const queue = [...names];
await Promise.all(
  Array.from({ length: 8 }, async () => {
    while (queue.length) {
      const name = queue.shift()!;
      const res = await fetch(packumentUrl(name, PUBLIC_NPM_REGISTRY), { headers: { accept: "application/json" } });
      if (!res.ok) {
        console.error(`skip ${name}: HTTP ${res.status}`);
        continue;
      }
      const p = slim(trimPackument(await res.json()));
      writeFileSync(join(dir, `${name.replace("/", "__")}.json`), JSON.stringify(p, (key, value: unknown) => (key === "email" ? undefined : value)));
      done++;
    }
  }),
);
writeFileSync(join(dir, "_meta.json"), JSON.stringify({ recordedAt: new Date().toISOString(), packages: names }, null, 1));
console.log(`recorded ${done} packuments`);
