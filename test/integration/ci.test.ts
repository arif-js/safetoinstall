import { execFileSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { mkdirSync, readFileSync, renameSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { FakeNet, makePackument, tempDir, DAY } from "../helpers/net.js";
import { cli } from "../helpers/cli.js";
import { lock, sampleRepo } from "../helpers/repo.js";

describe("19. GitHub Action and guard ci", () => {
  it("fails a pull request that adds a blocked package and names the reason", async () => {
    const dir = sampleRepo(lock({ express: "4.19.0" }));
    writeFileSync(join(dir, "package-lock.json"), lock({ express: "4.19.0", "express/node_modules/plain-crypto-kit": "4.2.1" }));
    const summary = join(tempDir(), "summary.md");
    writeFileSync(summary, "");
    const net = new FakeNet()
      .packument(makePackument("plain-crypto-kit", [{ version: "4.2.1", ago: 700 * DAY }]))
      .osv("npm", "plain-crypto-kit", [{ id: "MAL-2026-0042", summary: "Malicious code in plain-crypto-kit (npm)", affected: [{ package: { ecosystem: "npm", name: "plain-crypto-kit" } }] }]);
    const r = await cli(["ci", "--base", "HEAD"], net, { cwd: dir, env: { GITHUB_ACTIONS: "true", GITHUB_STEP_SUMMARY: summary } });
    expect(r.code).toBe(1);
    expect(r.stdout).toMatch(/::error file=package-lock\.json,title=safetoinstall block plain-crypto-kit@4\.2\.1::.*MAL-2026-0042/);
    expect(readFileSync(summary, "utf8")).toMatch(/MAL-2026-0042/);
  });

  const risky = () =>
    new FakeNet()
      .packument(makePackument("plain-crypto-kit", [{ version: "4.2.1", ago: 700 * DAY }]))
      .osv("npm", "plain-crypto-kit", [{ id: "MAL-2026-0042", summary: "Malicious code in plain-crypto-kit (npm)", affected: [{ package: { ecosystem: "npm", name: "plain-crypto-kit" } }] }]);

  it("still blocks when the repo is opened through a link", async () => {
    const dir = sampleRepo(lock({ express: "4.19.0" }));
    writeFileSync(join(dir, "package-lock.json"), lock({ express: "4.19.0", "plain-crypto-kit": "4.2.1" }));
    const link = join(tempDir(), "linked repo");
    symlinkSync(dir, link);
    expect((await cli(["ci"], risky(), { cwd: link })).code).toBe(1);
  });

  it("still blocks in a subfolder, also one with special letters in its name", async () => {
    const dir = sampleRepo(lock({ express: "4.19.0" }));
    const app = join(dir, "apps", "caf\u00e9");
    mkdirSync(app, { recursive: true });
    renameSync(join(dir, "package-lock.json"), join(app, "package-lock.json"));
    const git = (...a: string[]) => execFileSync("git", ["-c", "user.email=t@example.invalid", "-c", "user.name=test", ...a], { cwd: dir, stdio: "pipe" });
    git("add", "-A");
    git("commit", "-qm", "move");
    writeFileSync(join(app, "package-lock.json"), lock({ express: "4.19.0", "plain-crypto-kit": "4.2.1" }));
    for (const cwd of [dir, app]) {
      const r = await cli(["ci", "--json"], risky(), { cwd });
      expect(r.code).toBe(1);
      const { results } = JSON.parse(r.stdout) as { results: { changes: { name: string }[] }[] };
      expect(results.map((x) => x.changes.map((c) => c.name))).toEqual([["plain-crypto-kit"]]);
    }
  });

  it("passes when nothing risky changed", async () => {
    const dir = sampleRepo(lock({ express: "4.19.0" }));
    const net = new FakeNet();
    const r = await cli(["ci"], net, { cwd: dir });
    expect(r.code).toBe(0);
    expect(r.stdout).toMatch(/No lockfile changes/);
  });

  it("can fail on warnings too", async () => {
    const dir = sampleRepo(lock({ express: "4.19.0" }));
    writeFileSync(join(dir, "package-lock.json"), lock({ express: "4.19.0", "brand-new-thing": "0.0.1" }));
    const net = new FakeNet().packument(makePackument("brand-new-thing", [{ version: "0.0.1", ago: DAY }]));
    expect((await cli(["ci"], net, { cwd: dir })).code).toBe(0);
    expect((await cli(["ci", "--fail-on", "warn"], net, { cwd: dir })).code).toBe(1);
  });

  it("ships an action that runs guard ci", () => {
    const action = readFileSync(new URL("../../action/action.yml", import.meta.url), "utf8");
    expect(action).toMatch(/using:\s*["']?composite/);
    expect(action).toMatch(/cli\/main\.js["']?\s+ci\b/);
    expect(action).toMatch(/fail-on/);
  });
});
