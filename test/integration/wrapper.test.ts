import { describe, expect, it } from "vitest";
import { FakeNet, makePackument, DAY } from "../helpers/net.js";
import { cli } from "../helpers/cli.js";

const good = makePackument("zod-like", [{ version: "1.0.0", ago: 900 * DAY }, { version: "1.1.0", ago: 400 * DAY }]);

describe("17. guard npm install", () => {
  it("installs on allow", async () => {
    const calls: string[][] = [];
    const net = new FakeNet().packument(good);
    const r = await cli(["npm", "install", "zod-like"], net, { spawner: async (cmd, args) => (calls.push([cmd, ...args]), 0) });
    expect(r.code).toBe(0);
    expect(calls).toEqual([["npm", "install", "zod-like"]]);
  });

  it("stops on block and never runs npm", async () => {
    const calls: string[][] = [];
    const net = new FakeNet().packument(good).missingPackage("zod-likee");
    const r = await cli(["npm", "i", "zod-like", "zod-likee"], net, { spawner: async (cmd, args) => (calls.push([cmd, ...args]), 0) });
    expect(r.code).toBe(1);
    expect(calls).toEqual([]);
    expect(r.stderr).toMatch(/BLOCK\s+zod-likee/);
    expect(r.stderr).toMatch(/not run/);
  });

  it("stops on warn without a person, and goes ahead with --yes", async () => {
    const fresh = makePackument("brand-new", [{ version: "0.1.0", ago: 2 * DAY }]);
    const calls: string[][] = [];
    const spawner = async (cmd: string, args: string[]) => (calls.push([cmd, ...args]), 0);
    const net = new FakeNet().packument(fresh);
    expect((await cli(["pnpm", "add", "brand-new"], net, { spawner })).code).toBe(1);
    expect(calls).toEqual([]);
    expect((await cli(["--yes", "pnpm", "add", "brand-new"], net, { spawner })).code).toBe(0);
    expect(calls).toEqual([["pnpm", "add", "brand-new"]]);
  });

  it("asks a person on a terminal", async () => {
    const fresh = makePackument("brand-new", [{ version: "0.1.0", ago: 2 * DAY }]);
    const calls: string[][] = [];
    const r = await cli(["npm", "i", "brand-new"], new FakeNet().packument(fresh), { isTTY: true, confirm: async () => true, spawner: async (c, a) => (calls.push([c, ...a]), 0) });
    expect(r.code).toBe(0);
    expect(calls).toHaveLength(1);
  });

  it("passes the package manager's exit code through", async () => {
    const r = await cli(["npm", "i", "zod-like"], new FakeNet().packument(good), { spawner: async () => 3 });
    expect(r.code).toBe(3);
  });

  it("guard check and guard command use exit codes", async () => {
    const net = new FakeNet().packument(good).missingPackage("nope-not-real-pkg");
    expect((await cli(["check", "zod-like"], net)).code).toBe(0);
    expect((await cli(["check", "nope-not-real-pkg"], net)).code).toBe(1);
    const j = await cli(["command", "--json", "npm i zod-like"], net);
    expect(JSON.parse(j.stdout).verdict).toBe("allow");
  });
});
