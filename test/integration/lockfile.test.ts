import { describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { FakeNet, makeGuard, makePackument, tempDir, DAY } from "../helpers/net.js";
import { lock, sampleRepo } from "../helpers/repo.js";
import { parseLockfile, diffLock } from "../../src/lockfile/index.js";
import type { Runner } from "../../src/util/run.js";

const OLD = 900 * DAY;
const pk = (name: string, version: string) => makePackument(name, [{ version, ago: OLD }]);

describe("18. lockfile diff", () => {
  it("reports a risky package added in a sample repo (git base)", async () => {
    const dir = sampleRepo(lock({ express: "4.19.0", "express/node_modules/qs": "6.11.0" }));
    writeFileSync(join(dir, "package-lock.json"), lock({ express: "4.19.0", "express/node_modules/qs": "6.11.0", lodahs: "1.0.0" }));
    const net = new FakeNet().packument(pk("lodahs", "1.0.0")).downloads("lodahs", 5);
    const r = await makeGuard(net, { cwd: dir }).checkLockfileDiff({});
    expect(r.changes.map((c) => c.name)).toEqual(["lodahs"]);
    expect(r.verdict).toBe("block");
    expect(r.packages[0]!.findings.some((f) => f.check === "look-alike")).toBe(true);
  });

  it("finds deep new packages through --package-lock-only --ignore-scripts for a plain npm install", async () => {
    const dir = sampleRepo(lock({ express: "4.19.0" }));
    let seenArgs: string[] = [];
    const runner: Runner = async (cmd, args, o) => {
      if (cmd === "npm") {
        seenArgs = args;
        expect(existsSync(join(o.cwd, "package.json"))).toBe(true);
        expect(o.cwd).not.toBe(dir);
        writeFileSync(join(o.cwd, "package-lock.json"), lock({ express: "4.19.0", "express/node_modules/body-parserr": "1.0.0" }));
        return { code: 0, stdout: "", stderr: "" };
      }
      return { code: 1, stdout: "", stderr: "" };
    };
    const net = new FakeNet().missingPackage("body-parserr");
    const r = await makeGuard(net, { cwd: dir, runner }).checkCommand("npm install");
    expect(seenArgs).toEqual(expect.arrayContaining(["install", "--package-lock-only", "--ignore-scripts"]));
    expect(r.packages.map((p) => `${p.name}:${p.verdict}`)).toEqual(["body-parserr:block"]);
    expect(readFileSync(join(dir, "package-lock.json"), "utf8")).not.toContain("body-parserr");
  });

  it("npm ci checks what changed since the last checked state", async () => {
    const dir = sampleRepo(lock({ express: "4.19.0" }));
    writeFileSync(join(dir, "package-lock.json"), lock({ express: "4.19.1" }));
    const net = new FakeNet().packument(makePackument("express", [{ version: "4.19.0", ago: OLD }, { version: "4.19.1", ago: 300 * DAY }]));
    const cacheDir = tempDir("ig-cache-");
    const g = makeGuard(net, { cwd: dir, cacheDir, runner: async (c, a, o) => ({ code: 0, stdout: execFileSync(c, a, { cwd: o.cwd }).toString(), stderr: "" }) });
    const first = await g.checkCommand("npm ci");
    expect(first.packages.map((p) => `${p.name}@${p.version}`)).toEqual(["express@4.19.1"]);
    const again = await makeGuard(net, { cwd: dir, cacheDir }).checkCommand("npm ci");
    expect(again.packages).toHaveLength(0);
  });

  it("an agent editing package.json by hand is caught by the lockfile diff", async () => {
    const before = lock({ react: "19.0.0" });
    const after = lock({ react: "19.0.0", "totally-new-pkg": "0.0.1" });
    const net = new FakeNet().packument(makePackument("totally-new-pkg", [{ version: "0.0.1", ago: 1 * DAY }]));
    const r = await makeGuard(net).checkLockfileDiff({ before, after, kind: "package-lock" });
    expect(r.verdict).toBe("warn");
  });

  it("reads pnpm, yarn, bun, uv, poetry and requirements lockfiles", () => {
    const pnpm = "lockfileVersion: '9.0'\n\npackages:\n\n  '@babel/core@7.24.0':\n    resolution: {integrity: x}\n\n  lodash@4.17.21:\n    resolution: {integrity: y}\n\nsnapshots:\n\n  lodash@4.17.21: {}\n";
    expect(parseLockfile("pnpm-lock", pnpm).map((e) => `${e.name}@${e.version}`)).toEqual(["@babel/core@7.24.0", "lodash@4.17.21"]);
    const yarn = '# yarn lockfile v1\n\n"@types/node@^20", "@types/node@^20.1":\n  version "20.11.0"\n\nlodash@^4.17.0:\n  version "4.17.21"\n';
    expect(parseLockfile("yarn-lock", yarn).map((e) => `${e.name}@${e.version}`)).toEqual(["@types/node@20.11.0", "lodash@4.17.21"]);
    const bun = '{\n  "lockfileVersion": 1,\n  "packages": {\n    "zod": ["zod@3.23.8", "", {}, "sha512-x"],\n    "app": ["app@workspace:packages/app"],\n  },\n}\n';
    expect(parseLockfile("bun-lock", bun).filter((e) => !e.local).map((e) => `${e.name}@${e.version}`)).toEqual(["zod@3.23.8"]);
    const uv = '[[package]]\nname = "Requests"\nversion = "2.32.3"\nsource = { registry = "https://pypi.org/simple" }\n\n[[package]]\nname = "myapp"\nversion = "0.1.0"\nsource = { editable = "." }\n';
    expect(parseLockfile("uv-lock", uv)).toEqual([{ ecosystem: "pypi", name: "requests", version: "2.32.3" }, { ecosystem: "pypi", name: "myapp", version: "0.1.0", local: true }]);
    expect(parseLockfile("requirements", "flask==3.0.0 \\\n    --hash=sha256:x\nDjango===5.0\n").map((e) => e.name)).toEqual(["flask", "django"]);
    const d = diffLock(parseLockfile("requirements", "flask==2.0\n"), parseLockfile("requirements", "flask==3.0.0\nrich==13.0\n"));
    expect(d.map((c) => `${c.name}:${c.change}`)).toEqual(["flask:changed", "rich:added"]);
  });

  it("skips the team's own workspace packages", async () => {
    const dir = tempDir("ig-ws-");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", workspaces: ["packages/*"] }));
    const { mkdirSync } = await import("node:fs");
    mkdirSync(join(dir, "packages", "ui"), { recursive: true });
    writeFileSync(join(dir, "packages", "ui", "package.json"), JSON.stringify({ name: "@mine/ui" }));
    const net = new FakeNet();
    const r = await makeGuard(net, { cwd: dir }).checkCommand("npm i @mine/ui");
    expect(r.verdict).toBe("allow");
    expect(net.calls).toHaveLength(0);
  });
});
