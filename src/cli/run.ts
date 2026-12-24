import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { Guard, summarize, type GuardOptions, type LockfileDiffResult } from "../guard.js";
import { formatCommand, formatDiff, formatPackage, reasonsOf } from "../format.js";
import { LOCKFILES, lockKindOf } from "../lockfile/index.js";
import { PolicyError } from "../engine/policy.js";
import { defaultRunner, defaultSpawner, type Runner, type Spawner } from "../util/run.js";
import { VERSION } from "../version.js";
import type { Verdict } from "../types.js";
import { decideHook, hookOutput, lineDiff, planHookInstall, planHookUninstall, settingsPath, writeSettings, type HookInput } from "./hook.js";

export interface Io {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  readStdin?: () => Promise<string>;
  cwd: string;
  env: NodeJS.ProcessEnv;
  isTTY: boolean;
  confirm?: (question: string) => Promise<boolean>;
  spawner?: Spawner;
  runner?: Runner;
  guard?: Partial<GuardOptions>;
  home?: string;
}

const WRAPPED = new Set(["npm", "pnpm", "yarn", "bun", "npx", "bunx", "pnpx", "pip", "pip3", "uv", "uvx", "pipx", "poetry", "pdm"]);

const HELP = `safetoinstall ${VERSION}: checks npm and PyPI packages before they are installed.

Usage:
  guard check <package...>          allow, warn or block for each package (zod, zod@4, pypi:requests==2.32)
  guard explain <package>           the full evidence behind a verdict
  guard compare <a> <b> [...]       side by side facts
  guard command "<shell command>"   check every package a command would install
  guard npm install <pkg>           check first, then run npm only on allow (also pnpm, yarn, bun, npx, pip, uv, uvx, pipx)
  guard diff [--lockfile f] [--base ref]   check what changed in a lockfile since a git ref (default HEAD)
  guard ci [--base ref] [--head ref] [--fail-on block|warn]   check lockfile changes for a pull request
  guard hook install [--user] [--yes]   add the Claude Code hook (shows the change first)
  guard hook uninstall [--user] [--yes]
  guard allow <package> [--reason text] [--yes]   add an allowlist entry to .guard.json (people only)
  guard propose-allowlist <package> [--reason text]   print the .guard.json change, write nothing
  guard mcp                         start the MCP server on stdio
  guard cache clear

Options: --pypi  --json  --deep  --offline  --yes  --cwd <dir>  --verbose
`;

interface Flags {
  json: boolean;
  pypi: boolean;
  deep: boolean;
  offline: boolean;
  yes: boolean;
  verbose: boolean;
  user: boolean;
  values: Map<string, string>;
  rest: string[];
}

function parseFlags(args: string[], valueFlags: string[] = []): Flags {
  const fl: Flags = { json: false, pypi: false, deep: false, offline: false, yes: false, verbose: false, user: false, values: new Map(), rest: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--json") fl.json = true;
    else if (a === "--pypi") fl.pypi = true;
    else if (a === "--deep") fl.deep = true;
    else if (a === "--offline") fl.offline = true;
    else if (a === "--yes" || a === "-y") fl.yes = true;
    else if (a === "--verbose" || a === "-v") fl.verbose = true;
    else if (a === "--user") fl.user = true;
    else if (a.startsWith("--") && a.includes("=")) fl.values.set(a.slice(2, a.indexOf("=")), a.slice(a.indexOf("=") + 1));
    else if (a.startsWith("--") && valueFlags.includes(a.slice(2)) && i + 1 < args.length) fl.values.set(a.slice(2), args[++i]!);
    else fl.rest.push(a);
  }
  return fl;
}

const exitFor = (v: Verdict, failOn: "block" | "warn" = "block") => (v === "block" || (failOn === "warn" && v === "warn") ? 1 : 0);

async function defaultConfirm(question: string): Promise<boolean> {
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    const a = await rl.question(`${question} [y/N] `);
    return /^y(es)?$/i.test(a.trim());
  } finally {
    rl.close();
  }
}

export async function run(argv: string[], io: Io): Promise<number> {
  const out = (s: string) => io.stdout(s.endsWith("\n") ? s : s + "\n");
  const err = (s: string) => io.stderr(s.endsWith("\n") ? s : s + "\n");
  // global options before the command
  let i = 0;
  const pre: string[] = [];
  while (i < argv.length && argv[i]!.startsWith("-")) {
    pre.push(argv[i]!);
    if (argv[i] === "--cwd" && i + 1 < argv.length) pre.push(argv[++i]!);
    i++;
  }
  const command = argv[i];
  const args = argv.slice(i + 1);
  const g = parseFlags(pre, ["cwd"]);
  const cwd = resolve(io.cwd, g.values.get("cwd") ?? ".");
  if (!command || command === "help" || command === "--help" || g.rest.includes("--help") || g.rest.includes("-h")) {
    out(HELP);
    return command ? 0 : 1;
  }
  if (command === "version" || command === "--version") {
    out(VERSION);
    return 0;
  }
  const makeGuard = (fl: Flags) => new Guard({ cwd, env: io.env, home: io.home, runner: io.runner, ...io.guard, deep: fl.deep || g.deep, offline: fl.offline || g.offline || io.guard?.offline });
  const confirm = io.confirm ?? (io.isTTY ? defaultConfirm : async () => false);
  try {
    if (WRAPPED.has(command)) return await wrapper(command, args, makeGuard(g), g, io, out, err, confirm);
    switch (command) {
      case "check": {
        const fl = parseFlags(args);
        if (!fl.rest.length) throw new UsageError("guard check needs a package name");
        const guard = makeGuard(fl);
        const results = await guard.engine.checkAll(fl.rest.map((s) => guard.ref(s, fl.pypi ? "pypi" : undefined)));
        if (fl.json || g.json) out(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
        else for (const r of results) out(formatPackage(r, fl.verbose));
        return exitFor(worstOf(results.map((r) => r.verdict)));
      }
      case "explain": {
        const fl = parseFlags(args);
        if (!fl.rest[0]) throw new UsageError("guard explain needs a package name");
        const r = await makeGuard(fl).explain(fl.rest[0], fl.pypi ? "pypi" : undefined);
        if (fl.json || g.json) out(JSON.stringify(r, null, 2));
        else {
          out(formatPackage(r, true));
          const facts = Object.entries(r.facts).filter(([, v]) => v !== undefined && !(Array.isArray(v) && !v.length));
          if (facts.length) out("\nFacts:\n" + facts.map(([k, v]) => `  ${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`).join("\n"));
        }
        return exitFor(r.verdict);
      }
      case "compare": {
        const fl = parseFlags(args);
        if (fl.rest.length < 2) throw new UsageError("guard compare needs two or more packages");
        const rows = await makeGuard(fl).compare(fl.rest, fl.pypi ? "pypi" : undefined);
        if (fl.json || g.json) out(JSON.stringify(rows, null, 2));
        else {
          const cols = ["name", "version", "verdict", "score", "created", "weeklyDownloads", "installScripts", "provenance", "advisories"] as const;
          out(cols.join("\t"));
          for (const r of rows) out(cols.map((c) => String(r[c] ?? "")).join("\t"));
        }
        return 0;
      }
      case "command":
      case "check-command": {
        const fl = parseFlags(args);
        const text = fl.rest.join(" ");
        if (!text) throw new UsageError('guard command needs a command, for example: guard command "npm i zod"');
        const r = await makeGuard(fl).checkCommand(text);
        out(fl.json || g.json ? JSON.stringify(r, null, 2) : formatCommand(r));
        return exitFor(r.verdict);
      }
      case "diff": {
        const fl = parseFlags(args, ["lockfile", "base", "head"]);
        const r = await makeGuard(fl).checkLockfileDiff({ lockfile: fl.values.get("lockfile"), base: fl.values.get("base"), head: fl.values.get("head") });
        out(fl.json || g.json ? JSON.stringify(r, null, 2) : formatDiff(r));
        return exitFor(r.verdict);
      }
      case "ci":
        return await ci(args, makeGuard, io, out);
      case "hook":
        return await hook(args, cwd, io, out, err, confirm);
      case "propose-allowlist": {
        const fl = parseFlags(args, ["reason"]);
        if (!fl.rest[0]) throw new UsageError("guard propose-allowlist needs a package");
        const p = makeGuard(fl).proposeAllowlist(fl.rest[0], fl.values.get("reason"), fl.pypi ? "pypi" : undefined);
        if (fl.json || g.json) out(JSON.stringify(p, null, 2));
        else out(`${p.exists ? "Change to" : "New file"} ${p.file} (not written):\n\n${lineDiff(p.before, p.after)}\n\n${p.note}`);
        return 0;
      }
      case "allow": {
        const fl = parseFlags(args, ["reason"]);
        if (!fl.rest[0]) throw new UsageError("guard allow needs a package");
        const p = makeGuard(fl).proposeAllowlist(fl.rest[0], fl.values.get("reason"), fl.pypi ? "pypi" : undefined);
        out(`${p.exists ? "Change to" : "New file"} ${p.file}:\n\n${lineDiff(p.before, p.after)}`);
        const ok = fl.yes || g.yes || (await confirm("Write this change?"));
        if (!ok) {
          err("Nothing was written.");
          return 1;
        }
        writeFileSync(p.file, p.after);
        out(`Wrote ${p.file}. Commit it so your team shares the rule.`);
        return 0;
      }
      case "mcp": {
        const { createServer } = await import("../mcp/server.js");
        const { StdioServerTransport } = await import("@modelcontextprotocol/sdk/server/stdio.js");
        await createServer({ cwd, env: io.env, ...io.guard }).connect(new StdioServerTransport());
        return await new Promise<number>((done) => process.stdin.once("end", () => done(0)));
      }
      case "cache": {
        if (args[0] !== "clear") throw new UsageError("guard cache clear");
        makeGuard(g).http.cache.clear();
        out("Cache cleared.");
        return 0;
      }
      default:
        throw new UsageError(`Unknown command "${command}". Run guard help.`);
    }
  } catch (e) {
    if (e instanceof UsageError) {
      err(e.message);
      return 2;
    }
    if (e instanceof PolicyError) {
      err(`safetoinstall: ${e.message}`);
      return 2;
    }
    err(`safetoinstall: ${e instanceof Error ? e.message : String(e)}`);
    return 2;
  }
}

class UsageError extends Error {}

function worstOf(v: Verdict[]): Verdict {
  return v.includes("block") ? "block" : v.includes("warn") ? "warn" : "allow";
}

function shellQuote(a: string): string {
  return /^[\w@%+=:,./^~<>*-]+$/.test(a) ? a : `'${a.replace(/'/g, `'\\''`)}'`;
}

async function wrapper(tool: string, args: string[], guard: Guard, g: Flags, io: Io, out: (s: string) => void, err: (s: string) => void, confirm: (q: string) => Promise<boolean>): Promise<number> {
  const text = [tool, ...args].map(shellQuote).join(" ");
  const r = await guard.checkCommand(text);
  if (r.packages.length || r.findings.length) err(formatCommand(r));
  if (r.verdict === "block") {
    err(`Stopped: ${tool} was not run.`);
    return 1;
  }
  if (r.verdict === "warn") {
    const ok = g.yes || io.env.SAFETOINSTALL_ALLOW_WARN === "1" || (await confirm("Warning signs found. Run it anyway?"));
    if (!ok) {
      err(`Stopped: ${tool} was not run. Use guard --yes ${tool} ... to go ahead after reading the warnings.`);
      return 1;
    }
  }
  const spawner = io.spawner ?? defaultSpawner;
  void out;
  return spawner(tool, args, { cwd: guard.cwd, env: io.env });
}

async function ci(args: string[], makeGuard: (fl: Flags) => Guard, io: Io, out: (s: string) => void): Promise<number> {
  const fl = parseFlags(args, ["base", "head", "fail-on", "lockfile"]);
  const guard = makeGuard(fl);
  const runner = io.runner ?? defaultRunner;
  const base = fl.values.get("base") ?? io.env.SAFETOINSTALL_BASE ?? (io.env.GITHUB_BASE_REF ? `origin/${io.env.GITHUB_BASE_REF}` : "HEAD");
  const head = fl.values.get("head");
  const failOn = (fl.values.get("fail-on") as "block" | "warn" | undefined) ?? guard.policy.failOn;
  let lockfiles: string[];
  if (fl.values.get("lockfile")) lockfiles = [fl.values.get("lockfile")!];
  else {
    const range = head ? [`${base}...${head}`] : [base];
    // --relative gives paths from this folder, also when it was opened through a link; -z keeps names with special letters as they are.
    const diff = await runner("git", ["diff", "--name-only", "--relative", "-z", ...range], { cwd: guard.cwd });
    lockfiles = diff.code === 0 ? diff.stdout.split("\0").filter((p) => p && lockKindOf(p)) : [];
    if (diff.code !== 0) lockfiles = LOCKFILES.map(([n]) => n).filter((n) => existsSync(join(guard.cwd, n)));
  }
  const results: LockfileDiffResult[] = [];
  for (const lf of lockfiles) results.push(await guard.checkLockfileDiff({ lockfile: lf, base, head }));
  const verdict = worstOf(results.map((r) => r.verdict));
  if (fl.json) out(JSON.stringify({ verdict, base, head: head ?? "working tree", results }, null, 2));
  else {
    if (!results.length) out("No lockfile changes found.");
    for (const r of results) out(formatDiff(r));
  }
  if (io.env.GITHUB_ACTIONS === "true") {
    for (const r of results) {
      for (const p of r.packages) {
        if (p.verdict === "allow") continue;
        const level = p.verdict === "block" ? "error" : "warning";
        const msg = reasonsOf(p.findings, p.verdict).map((x) => x.message).join("; ").replace(/\r?\n/g, " ").replace(/%/g, "%25");
        out(`::${level} file=${r.lockfile},title=safetoinstall ${p.verdict} ${p.name}@${p.version ?? "?"}::${msg}`);
      }
    }
    if (io.env.GITHUB_STEP_SUMMARY) {
      const rows = results.flatMap((r) => r.packages.filter((p) => p.verdict !== "allow").map((p) => `| ${p.verdict} | ${p.name}@${p.version ?? "?"} | ${r.lockfile} | ${reasonsOf(p.findings, p.verdict).map((x) => x.message.replace(/\|/g, "/")).join("<br>")} |`));
      const md = [`## safetoinstall: ${verdict}`, "", rows.length ? "| Verdict | Package | Lockfile | Reasons |\n| --- | --- | --- | --- |\n" + rows.join("\n") : `Checked ${results.reduce((n, r) => n + r.changes.length, 0)} new or changed packages. Nothing flagged.`, ""].join("\n");
      try {
        appendFileSync(io.env.GITHUB_STEP_SUMMARY, md + "\n");
      } catch {
        // the summary is a nice to have
      }
    }
  }
  return exitFor(verdict, failOn);
}

async function hook(args: string[], cwd: string, io: Io, out: (s: string) => void, err: (s: string) => void, confirm: (q: string) => Promise<boolean>): Promise<number> {
  const fl = parseFlags(args, ["command"]);
  const sub = fl.rest[0];
  if (sub === "run") {
    const raw = io.readStdin ? await io.readStdin() : "";
    let input: HookInput;
    try {
      input = raw.trim() ? (JSON.parse(raw) as HookInput) : {};
    } catch {
      out(hookOutput({ decision: "ask", reason: "safetoinstall could not read the hook input; please confirm this step yourself." })!);
      return 0;
    }
    const d = await decideHook(input, { env: io.env, home: io.home, runner: io.runner, ...io.guard, cwd: input.cwd ?? cwd });
    const text = hookOutput(d);
    if (text) out(text);
    return 0;
  }
  if (sub === "install" || sub === "uninstall" || sub === "show") {
    const file = settingsPath({ user: fl.user, cwd, home: io.home });
    if (sub === "uninstall") {
      const plan = planHookUninstall(file);
      if (!plan.present) {
        out(`The safetoinstall hook is not in ${file}.`);
        return 0;
      }
      out(`Change to ${file}:\n\n${lineDiff(plan.before, plan.after)}`);
      if (!(fl.yes || (await confirm("Remove the hook?")))) {
        err("Nothing was written.");
        return 1;
      }
      writeSettings(file, plan.after);
      out("Hook removed.");
      return 0;
    }
    const plan = planHookInstall(file, fl.values.get("command"));
    if (plan.already) {
      out(`The safetoinstall hook is already in ${file}.`);
      return 0;
    }
    out(`${plan.before === null ? "New file" : "Change to"} ${file}:\n\n${lineDiff(plan.before, plan.after)}\n\nThe hook runs "guard hook run" before each Bash, Edit and Write call in Claude Code. Blocked installs are denied with the reason; warnings ask you first; edits to .guard.json always ask you.`);
    if (sub === "show") return 0;
    if (!(fl.yes || (await confirm("Add the hook?")))) {
      err("Nothing was written. Run guard hook install --yes to add it.");
      return 1;
    }
    writeSettings(file, plan.after);
    out(`Hook added. Restart Claude Code or run /hooks to load it. "guard" must be on your PATH (npm i -g safetoinstall), or pass --command "npx safetoinstall hook run".`);
    return 0;
  }
  err("guard hook install | uninstall | show | run");
  return 2;
}

export function readAll(stream: NodeJS.ReadableStream): Promise<string> {
  return new Promise((resolveText) => {
    let data = "";
    stream.setEncoding("utf8");
    stream.on("data", (c) => (data += c));
    stream.on("end", () => resolveText(data));
    stream.on("error", () => resolveText(data));
  });
}

export { summarize, readFileSync };
