import { describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { FakeNet, makeGuard, makePackument, tempDir, DAY } from "../helpers/net.js";
import { cli } from "../helpers/cli.js";

const bash = (command: string, cwd?: string) => JSON.stringify({ session_id: "s1", hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command }, ...(cwd ? { cwd } : {}) });
const seededBad = () => new FakeNet().missingPackage("react-dom-helper-utils-pro").recorded("zod");

describe("20. Claude Code hook", () => {
  it("guard hook install shows the change and writes nothing without a yes", async () => {
    const cwd = tempDir();
    const r = await cli(["hook", "install"], new FakeNet(), { cwd });
    expect(r.code).toBe(1);
    expect(r.stdout).toMatch(/\+ .*"PreToolUse"/);
    expect(r.stdout).toMatch(/guard hook run/);
    expect(existsSync(join(cwd, ".claude", "settings.json"))).toBe(false);
  });

  it("writes the hook with --yes and keeps existing settings", async () => {
    const cwd = tempDir();
    mkdirSync(join(cwd, ".claude"));
    writeFileSync(join(cwd, ".claude", "settings.json"), JSON.stringify({ permissions: { allow: ["Bash(npm test)"] } }));
    const r = await cli(["hook", "install", "--yes"], new FakeNet(), { cwd });
    expect(r.code).toBe(0);
    const s = JSON.parse(readFileSync(join(cwd, ".claude", "settings.json"), "utf8"));
    expect(s.permissions.allow).toEqual(["Bash(npm test)"]);
    expect(s.hooks.PreToolUse[0]).toEqual({ matcher: "Bash|Edit|Write|MultiEdit|NotebookEdit", hooks: [{ type: "command", command: "guard hook run", timeout: 120 }] });
    expect((await cli(["hook", "install", "--yes"], new FakeNet(), { cwd })).stdout).toMatch(/already/);
    await cli(["hook", "uninstall", "--yes"], new FakeNet(), { cwd });
    expect(JSON.parse(readFileSync(join(cwd, ".claude", "settings.json"), "utf8")).hooks).toBeUndefined();
  });

  it("blocks a Bash npm install of a seeded bad package with the reason", async () => {
    const r = await cli(["hook", "run"], seededBad(), { stdin: bash("npm install react-dom-helper-utils-pro") });
    expect(r.code).toBe(0);
    const out = JSON.parse(r.stdout);
    expect(out.hookSpecificOutput.hookEventName).toBe("PreToolUse");
    expect(out.hookSpecificOutput.permissionDecision).toBe("deny");
    expect(out.hookSpecificOutput.permissionDecisionReason).toMatch(/react-dom-helper-utils-pro.*may be made up/s);
  });

  it("lets npm install zod go through", async () => {
    const r = await cli(["hook", "run"], seededBad(), { stdin: bash("npm install zod"), guard: { now: () => Date.parse("2027-02-01T00:00:00Z") } });
    expect(r.code).toBe(0);
    expect(r.stdout).toBe("");
  });

  it("asks a person when an install has only warnings", async () => {
    const net = new FakeNet().packument(makePackument("days-old", [{ version: "0.0.1", ago: 2 * DAY }]));
    const out = JSON.parse((await cli(["hook", "run"], net, { stdin: bash("pnpm add days-old") })).stdout);
    expect(out.hookSpecificOutput.permissionDecision).toBe("ask");
  });

  it("ignores commands that install nothing, without network", async () => {
    const net = new FakeNet();
    expect((await cli(["hook", "run"], net, { stdin: bash("ls -la && git status") })).stdout).toBe("");
    expect(net.calls).toHaveLength(0);
  });

  it("always asks a person before the allowlist changes", async () => {
    const edit = JSON.stringify({ tool_name: "Write", tool_input: { file_path: "/repo/.guard.json", content: "{}" } });
    expect(JSON.parse((await cli(["hook", "run"], new FakeNet(), { stdin: edit })).stdout).hookSpecificOutput.permissionDecision).toBe("ask");
    const viaBash = bash("echo '{\"allow\":[\"x\"]}' > .guard.json");
    expect(JSON.parse((await cli(["hook", "run"], new FakeNet(), { stdin: viaBash })).stdout).hookSpecificOutput.permissionDecision).toBe("ask");
    expect(JSON.parse((await cli(["hook", "run"], new FakeNet(), { stdin: bash("guard allow evil --yes") })).stdout).hookSpecificOutput.permissionDecision).toBe("ask");
  });

  it("works as a real process, the way Claude Code runs it", async () => {
    const cacheDir = tempDir("ig-cache-");
    const home = tempDir("ig-home-");
    const cwd = tempDir();
    const g = makeGuard(seededBad(), { cacheDir, cwd, home, now: () => Date.now() });
    await g.checkCommand("npm install react-dom-helper-utils-pro");
    const root = fileURLToPath(new URL("../..", import.meta.url));
    const out = execFileSync(process.execPath, ["--import", "tsx", join(root, "src", "cli", "main.ts"), "hook", "run"], {
      input: bash("npm install react-dom-helper-utils-pro", cwd),
      env: { PATH: process.env.PATH, HOME: home, SAFETOINSTALL_CACHE_DIR: cacheDir, SAFETOINSTALL_OFFLINE: "1" },
      cwd: root,
    }).toString();
    expect(JSON.parse(out).hookSpecificOutput.permissionDecision).toBe("deny");
  });
});
