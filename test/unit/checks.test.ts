import { describe, expect, it } from "vitest";
import { FakeNet, makeGuard, makePackument, makeTgz, attackFixture, DAY, HOUR, NOW } from "../helpers/net.js";
import type { PackageResult } from "../../src/types.js";

const checks = (r: PackageResult) => r.findings.filter((f) => f.severity === "block" || f.severity === "warn").map((f) => f.check);
const OLD = 2 * 365 * DAY;

function establishedPackage(name: string, latestAgo = 200 * DAY, extra: Parameters<typeof makePackument>[1][number] = { version: "2.0.0", ago: latestAgo }) {
  return makePackument(name, [
    { version: "1.0.0", ago: OLD },
    { version: "1.1.0", ago: OLD - 100 * DAY },
    { version: "1.2.0", ago: OLD - 200 * DAY },
    { ...extra, version: extra.version, ago: extra.ago },
  ]);
}

describe("1. known malware", () => {
  it("blocks a name OSV lists as malicious", async () => {
    const net = new FakeNet().packument(establishedPackage("plain-crypto-kit")).osv("npm", "plain-crypto-kit", [
      { id: "MAL-2026-0101", summary: "Malicious code in plain-crypto-kit (npm)", affected: [{ package: { ecosystem: "npm", name: "plain-crypto-kit" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }] },
    ]);
    const r = await makeGuard(net).checkPackage("plain-crypto-kit");
    expect(r.verdict).toBe("block");
    expect(checks(r)).toContain("known-malware");
    expect(r.findings.find((f) => f.check === "known-malware")!.message).toMatch(/MAL-2026-0101/);
  });

  it("blocks only the hijacked versions when OSV lists exact versions", async () => {
    const p = establishedPackage("colorkit-lib", 300 * DAY, { version: "5.6.1", ago: 300 * DAY });
    p.versions["5.6.2"] = { ...p.versions["5.6.1"]!, version: "5.6.2" };
    p.time["5.6.2"] = new Date(NOW - 299 * DAY).toISOString();
    p["dist-tags"].latest = "5.6.2";
    const net = new FakeNet().packument(p).osv("npm", "colorkit-lib", [{ id: "MAL-2026-0202", affected: [{ package: { ecosystem: "npm", name: "colorkit-lib" }, versions: ["5.6.1"] }] }]);
    const g = makeGuard(net);
    expect((await g.checkPackage("colorkit-lib@5.6.1")).verdict).toBe("block");
    expect((await g.checkPackage("colorkit-lib@5.6.2")).verdict).toBe("allow");
  });

  it("blocks npm's security holding package", async () => {
    const p = makePackument("evil-holder", [{ version: "0.0.1-security", ago: 400 * DAY }]);
    p.description = "security holding package";
    const r = await makeGuard(new FakeNet().packument(p)).checkPackage("evil-holder");
    expect(r.verdict).toBe("block");
    expect(checks(r)).toContain("known-malware");
  });
});

describe("2. names that do not exist", () => {
  it("blocks with the may be made up note", async () => {
    const r = await makeGuard(new FakeNet().missingPackage("react-super-form-validator-pro")).checkPackage("react-super-form-validator-pro");
    expect(r.verdict).toBe("block");
    expect(checks(r)).toContain("not-found");
    expect(r.findings.find((f) => f.check === "not-found")!.message).toMatch(/may be made up/);
  });

  it("suggests only real top packages", async () => {
    const r = await makeGuard(new FakeNet().missingPackage("expresss")).checkPackage("expresss");
    expect(r.findings[0]!.evidence!.suggestions).toContain("express");
  });

  it("does the same on PyPI", async () => {
    const r = await makeGuard(new FakeNet().missingPyPI("fastapi-auth-helper-plus")).checkPackage("fastapi-auth-helper-plus", "pypi");
    expect(r.verdict).toBe("block");
    expect(r.findings[0]!.message).toMatch(/may be made up/);
  });
});

describe("3. look alike names", () => {
  it("blocks lodahs, a swapped letter copy of lodash with low downloads", async () => {
    const net = new FakeNet().packument(establishedPackage("lodahs")).downloads("lodahs", 12);
    const r = await makeGuard(net).checkPackage("lodahs");
    expect(r.verdict).toBe("block");
    expect(r.findings.find((f) => f.check === "look-alike")!.evidence!.lookalikeOf).toBe("lodash");
  });

  it("blocks reqeusts on PyPI", async () => {
    const net = new FakeNet()
      .pypi({ info: { name: "reqeusts", version: "1.0.0", summary: "x" }, releases: { "1.0.0": [{ packagetype: "bdist_wheel", filename: "reqeusts-1.0.0-py3-none-any.whl", url: "https://files.example/r.whl", upload_time_iso_8601: new Date(NOW - 90 * DAY).toISOString() }] } })
      .pypiDownloads("reqeusts", 40);
    const r = await makeGuard(net).checkPackage("reqeusts", "pypi");
    expect(r.verdict).toBe("block");
    expect(r.findings.find((f) => f.check === "look-alike")!.evidence!.lookalikeOf).toBe("requests");
  });

  it("blocks a wrong scope copy", async () => {
    const net = new FakeNet().packument(makePackument("@typescript_eslint/parser", [{ version: "8.0.0", ago: 60 * DAY }])).downloads("@typescript_eslint/parser", 30);
    const r = await makeGuard(net).checkPackage("@typescript_eslint/parser");
    expect(r.verdict).toBe("block");
    expect(r.findings.find((f) => f.check === "look-alike")!.evidence!.lookalikeOf).toBe("@typescript-eslint/parser");
  });

  it("does not flag the real popular package", async () => {
    const net = new FakeNet().packument(establishedPackage("lodash")).downloads("lodash", 50_000_000);
    expect((await makeGuard(net).checkPackage("lodash")).verdict).toBe("allow");
  });

  it("only warns for an old look alike that people really use a bit", async () => {
    const net = new FakeNet().packument(establishedPackage("lodahs")).downloads("lodahs", 900);
    const r = await makeGuard(net).checkPackage("lodahs");
    expect(r.verdict).toBe("warn");
  });
});

describe("4 and 5. new packages and new versions", () => {
  it("warns for a package first published 3 days ago", async () => {
    const net = new FakeNet().packument(makePackument("fresh-thing", [{ version: "1.0.0", ago: 3 * DAY }]));
    const r = await makeGuard(net).checkPackage("fresh-thing");
    expect(r.verdict).toBe("warn");
    expect(checks(r)).toContain("new-package");
  });

  it("does not warn for one from 2 years ago", async () => {
    const net = new FakeNet().packument(makePackument("old-thing", [{ version: "1.0.0", ago: 2 * 365 * DAY }]));
    const r = await makeGuard(net).checkPackage("old-thing");
    expect(checks(r)).not.toContain("new-package");
    expect(r.verdict).toBe("allow");
  });

  it("warns for a version published 5 hours ago", async () => {
    const net = new FakeNet().packument(establishedPackage("steady-lib", 5 * HOUR));
    const r = await makeGuard(net).checkPackage("steady-lib");
    expect(r.verdict).toBe("warn");
    expect(checks(r)).toContain("new-version");
  });

  it("uses stricter windows for npx", async () => {
    const net = new FakeNet().packument(makePackument("runner-tool", [{ version: "1.0.0", ago: 45 * DAY }]));
    const g = makeGuard(net);
    expect((await g.checkPackage("runner-tool")).verdict).toBe("allow");
    expect((await g.checkCommand("npx runner-tool")).verdict).toBe("warn");
  });
});

describe("6. publisher changes", () => {
  it("warns when a new publisher shows up", async () => {
    const p = makePackument("quiet-lib", [
      { version: "1.0.0", ago: OLD, publisher: "alice" },
      { version: "1.1.0", ago: 300 * DAY, publisher: "alice" },
      { version: "1.2.0", ago: 10 * DAY, publisher: "mallory" },
    ]);
    const r = await makeGuard(new FakeNet().packument(p)).checkPackage("quiet-lib");
    expect(r.verdict).toBe("warn");
    expect(checks(r)).toContain("publisher-change");
    expect(r.facts.publisher).toBe("mallory");
  });

  it("warns when CI publishing stops and a person publishes instead", async () => {
    const p = makePackument("ci-lib", [
      { version: "1.0.0", ago: OLD, trusted: true, provenance: true },
      { version: "1.1.0", ago: 200 * DAY, trusted: true, provenance: true },
      { version: "1.2.0", ago: 100 * DAY, trusted: true, provenance: true },
      { version: "1.3.0", ago: 20 * DAY, publisher: "someone" },
    ]);
    const r = await makeGuard(new FakeNet().packument(p)).checkPackage("ci-lib");
    expect(checks(r)).toEqual(expect.arrayContaining(["publisher-change", "provenance-dropped"]));
  });

  it("treats a move to trusted publishing as fine", async () => {
    const p = makePackument("moving-lib", [
      { version: "1.0.0", ago: OLD, publisher: "alice" },
      { version: "1.1.0", ago: 10 * DAY, trusted: true, provenance: true },
    ]);
    expect((await makeGuard(new FakeNet().packument(p)).checkPackage("moving-lib")).verdict).toBe("allow");
  });
});

describe("7. install scripts", () => {
  it("warns for a postinstall script", async () => {
    const p = establishedPackage("hooky", 200 * DAY, { version: "2.0.0", ago: 200 * DAY, scripts: { postinstall: "node install.js" } });
    const net = new FakeNet().packument(p).file(p.versions["2.0.0"]!.dist!.tarball!, makeTgz({ "package.json": JSON.stringify({ name: "hooky", scripts: { postinstall: "node install.js" } }), "install.js": attackFixture("clean-install.js") }));
    const r = await makeGuard(net).checkPackage("hooky");
    expect(r.verdict).toBe("warn");
    expect(checks(r)).toEqual(["install-scripts"]);
  });

  it("allows esbuild and core-js from their known publishers (recorded registry data)", async () => {
    const net = new FakeNet().recorded("esbuild").recorded("core-js");
    const g = makeGuard(net, { now: () => Date.parse("2027-02-01T00:00:00Z") });
    for (const name of ["esbuild", "core-js"]) {
      const r = await g.checkPackage(name);
      expect(r.facts.installScripts, name).toBeDefined();
      expect(r.verdict, name).toBe("allow");
      expect(r.findings.find((f) => f.check === "install-scripts")!.severity).toBe("info");
    }
  });

  it("allows sharp from its CI trusted publisher", async () => {
    const p = makePackument("sharp", [
      { version: "0.34.0", ago: OLD, trusted: true, provenance: true, scripts: { install: "node install/check.js" } },
      { version: "0.34.1", ago: 300 * DAY, trusted: true, provenance: true, scripts: { install: "node install/check.js" } },
    ]);
    const r = await makeGuard(new FakeNet().packument(p)).checkPackage("sharp");
    expect(r.verdict).toBe("allow");
  });

  it("does not trust the built in list when a new publisher ships the script", async () => {
    const p = makePackument("esbuild", [
      { version: "0.1.0", ago: OLD, publisher: "evanw" },
      { version: "0.2.0", ago: 300 * DAY, publisher: "stranger", scripts: { postinstall: "node install.js" } },
    ]);
    const net = new FakeNet().packument(p).file(p.versions["0.2.0"]!.dist!.tarball!, makeTgz({ "install.js": attackFixture("clean-install.js") }));
    const r = await makeGuard(net).checkPackage("esbuild");
    expect(r.findings.find((f) => f.check === "install-scripts")!.severity).toBe("warn");
  });
});

describe("9. trust signals", () => {
  it("provenance lowers the score", async () => {
    const base = { version: "2.0.0", ago: 20 * DAY, publisher: "carol" };
    const a = makePackument("plain-a", [{ version: "1.0.0", ago: OLD }, base]);
    const b = makePackument("plain-b", [{ version: "1.0.0", ago: OLD }, { ...base, provenance: true }]);
    const g = makeGuard(new FakeNet().packument(a).packument(b));
    const ra = await g.checkPackage("plain-a");
    const rb = await g.checkPackage("plain-b");
    expect(rb.score).toBeLessThan(ra.score);
    expect(rb.findings.some((f) => f.check === "trust-provenance")).toBe(true);
  });

  it("a fresh version built by CI with provenance from the same publisher is not a warning", async () => {
    const p = makePackument("ci-fresh", [
      { version: "1.0.0", ago: OLD, trusted: true, provenance: true },
      { version: "1.1.0", ago: 5 * HOUR, trusted: true, provenance: true },
    ]);
    expect((await makeGuard(new FakeNet().packument(p)).checkPackage("ci-fresh")).verdict).toBe("allow");
  });
});

describe("13. private names stay private", () => {
  it("never sends a private scope to OSV or the downloads API", async () => {
    const net = new FakeNet().packument(makePackument("@acme/billing-core", [{ version: "3.0.0", ago: 400 * DAY }]));
    const g = makeGuard(net, { policy: { privateScopes: ["@acme"] } });
    const r = await g.checkPackage("@acme/billing-core");
    expect(r.verdict).toBe("allow");
    expect(net.calls.filter((c) => c.url.includes("osv.dev"))).toHaveLength(0);
    expect(net.calls.filter((c) => c.url.includes("api.npmjs.org"))).toHaveLength(0);
    expect(net.urlsCalled().join("\n")).not.toMatch(/osv/);
  });

  it("treats a scope on a private registry in .npmrc as private", async () => {
    const reg = "https://npm.acme.internal/";
    const net = new FakeNet().packument(makePackument("@corp/ui", [{ version: "1.0.0", ago: 400 * DAY }]), reg);
    const g = makeGuard(net, { registry: { defaultRegistry: "https://registry.npmjs.org/", scoped: { "@corp": reg }, extraIndexes: [] } });
    const r = await g.checkPackage("@corp/ui");
    expect(r.facts.registry).toBe(reg);
    expect(net.calls.some((c) => c.url.includes("osv.dev"))).toBe(false);
  });

  it("asks a private registry and warns when it needs a sign in", async () => {
    const reg = "https://npm.acme.internal/";
    const net = new FakeNet().status(`${reg}@corp%2Fsecret`, 401);
    const g = makeGuard(net, { registry: { defaultRegistry: "https://registry.npmjs.org/", scoped: { "@corp": reg }, extraIndexes: [] } });
    const r = await g.checkPackage("@corp/secret");
    expect(r.verdict).toBe("warn");
    expect(checks(r)).toContain("could-not-check");
  });
});

describe("14. offline", () => {
  it("uses cached verdicts and warns with could not check for the rest", async () => {
    const net = new FakeNet().packument(establishedPackage("cached-lib"));
    const cacheDir = (await import("../helpers/net.js")).tempDir("ig-cache-");
    const online = makeGuard(net, { cacheDir });
    expect((await online.checkPackage("cached-lib")).verdict).toBe("allow");
    net.down = true;
    const offline = makeGuard(net, { cacheDir, offline: true });
    const cached = await offline.checkPackage("cached-lib");
    expect(cached.verdict).toBe("allow");
    expect(cached.fromCache).toBe(true);
    const unknown = await offline.checkPackage("never-seen-lib");
    expect(unknown.verdict).toBe("warn");
    expect(unknown.findings[0]!.message).toMatch(/could not check/i);
  });

  it("falls back to a stale cached verdict when the network drops", async () => {
    const net = new FakeNet().packument(establishedPackage("drop-lib"));
    const cacheDir = (await import("../helpers/net.js")).tempDir("ig-cache-");
    await makeGuard(net, { cacheDir }).checkPackage("drop-lib");
    net.down = true;
    const later = makeGuard(net, { cacheDir, now: () => NOW + 3 * DAY });
    const r = await later.checkPackage("drop-lib");
    expect(r.verdict).toBe("allow");
    expect(r.fromCache || r.findings.some((f) => /cache/i.test(f.message))).toBe(true);
  });

  it("says which source failed when OSV is down", async () => {
    const net = new FakeNet().packument(establishedPackage("osv-down-lib"));
    net.osvDown = true;
    const r = await makeGuard(net).checkPackage("osv-down-lib");
    expect(r.verdict).toBe("warn");
    expect(r.findings.find((f) => f.check === "could-not-check")!.message).toMatch(/OSV\.dev/);
  });

  it("can be set to block when a check cannot run", async () => {
    const net = new FakeNet();
    net.down = true;
    const r = await makeGuard(net, { policy: { whenCheckCannotRun: "block" } }).checkPackage("anything");
    expect(r.verdict).toBe("block");
  });
});

describe("15. size caps", () => {
  it("stops the scan of a tarball over the cap and warns", async () => {
    const p = establishedPackage("huge-pkg", 200 * DAY, { version: "2.0.0", ago: 200 * DAY, scripts: { postinstall: "node install.js" } });
    const big = Buffer.alloc(3 * 1024 * 1024, 7);
    const net = new FakeNet().packument(p).file(p.versions["2.0.0"]!.dist!.tarball!, big);
    const r = await makeGuard(net, { policy: { maxTarballBytes: 1024 * 1024 } }).checkPackage("huge-pkg");
    expect(r.verdict).toBe("warn");
    expect(r.findings.find((f) => f.check === "too-large")!.message).toMatch(/cap/);
  });

  it("stops before downloading when the registry says it unpacks too big", async () => {
    const p = establishedPackage("bomb-pkg", 200 * DAY, { version: "2.0.0", ago: 200 * DAY, scripts: { postinstall: "node x.js" }, unpackedSize: 5 * 1024 * 1024 * 1024 });
    const net = new FakeNet().packument(p);
    const r = await makeGuard(net).checkPackage("bomb-pkg");
    expect(checks(r)).toContain("too-large");
    expect(net.calls.some((c) => c.url.endsWith(".tgz"))).toBe(false);
  });

  it("stops on a zip bomb that unpacks past the cap", async () => {
    const p = establishedPackage("zipbomb", 200 * DAY, { version: "2.0.0", ago: 200 * DAY, scripts: { postinstall: "node install.js" } });
    const net = new FakeNet().packument(p).file(p.versions["2.0.0"]!.dist!.tarball!, makeTgz({ "install.js": "x", "pad.bin": Buffer.alloc(260 * 1024 * 1024) }));
    const r = await makeGuard(net).checkPackage("zipbomb");
    expect(checks(r)).toContain("too-large");
  });
});

describe("policy file", () => {
  it("lets a person allow a warned package", async () => {
    const net = new FakeNet().packument(makePackument("fresh-thing", [{ version: "1.0.0", ago: 3 * DAY }]));
    const r = await makeGuard(net, { policy: { allow: [{ package: "fresh-thing", reason: "our own" }] } }).checkPackage("fresh-thing");
    expect(r.verdict).toBe("allow");
  });

  it("never allows known malware, even when listed", async () => {
    const net = new FakeNet().packument(establishedPackage("bad-kit")).osv("npm", "bad-kit", [{ id: "MAL-2026-9", affected: [{ package: { ecosystem: "npm", name: "bad-kit" } }] }]);
    const r = await makeGuard(net, { policy: { allow: [{ package: "bad-kit" }] } }).checkPackage("bad-kit");
    expect(r.verdict).toBe("block");
  });

  it("blocks names on the block list", async () => {
    const net = new FakeNet().packument(establishedPackage("left-pad"));
    expect((await makeGuard(net, { policy: { block: ["left-pad"] } }).checkPackage("left-pad")).verdict).toBe("block");
  });
});
