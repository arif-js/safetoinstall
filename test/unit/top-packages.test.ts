import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { FakeNet, makeGuard, recordedNames } from "../helpers/net.js";
import { topNpmPackages } from "../../src/engine/data.js";

const meta = JSON.parse(readFileSync(new URL("../fixtures/registry/_meta.json", import.meta.url), "utf8")) as { recordedAt: string };

describe("phase 0: recorded registry data for the top 100 npm packages", () => {
  it("allows every one of them", async () => {
    const net = new FakeNet();
    const top = topNpmPackages().slice(0, 100);
    const have = new Set(recordedNames());
    for (const n of top) if (have.has(n)) net.recorded(n);
    const g = makeGuard(net, { now: () => Date.parse(meta.recordedAt) + 3 * 24 * 3_600_000 });
    const results = await g.engine.checkAll(top.filter((n) => have.has(n)).map((n) => g.ref(n)));
    expect(results.length).toBeGreaterThanOrEqual(95);
    const flagged = results.filter((r) => r.verdict !== "allow").map((r) => `${r.name}: ${r.findings.filter((f) => f.severity !== "info" && f.severity !== "trust").map((f) => f.message).join("; ")}`);
    expect(flagged).toEqual([]);
  });

  it("blocks every known bad name in the seeded set", async () => {
    const seeded = ["plain-crypto-kit", "crossenv", "discordi.js", "electorn", "loadyaml"];
    const net = new FakeNet();
    for (const n of seeded) net.missingPackage(n).osv("npm", n, [{ id: `MAL-2026-${n.length}`, affected: [{ package: { ecosystem: "npm", name: n }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }] }]);
    const g = makeGuard(net);
    for (const n of seeded) expect((await g.checkPackage(n)).verdict, n).toBe("block");
  });
});
