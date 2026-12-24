import { existsSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import type { Finding, PackageRef } from "../types.js";
import { parseShell, type SimpleCommand } from "./shell.js";
import { parseNpmSpec, parsePySpec } from "./specs.js";

export { parseNpmSpec, parsePySpec, isValidNpmName } from "./specs.js";

export type LockfileAction = { manager: "npm" | "pnpm" | "yarn" | "bun"; kind: "install" | "ci" } | { manager: "uv" | "poetry" | "pip"; kind: "sync" };

export interface ParsedCommand {
  refs: PackageRef[];
  findings: Finding[];
  lockfileActions: LockfileAction[];
  extraIndexes: string[];
  customIndex?: string;
}

export interface ParseOptions {
  cwd?: string;
  /** Reads requirement files. Tests pass a fake. */
  readFile?: (path: string) => string | undefined;
  maxDepth?: number;
}

const NPM_VALUE_OPTS = new Set([
  "--registry", "--prefix", "-C", "--workspace", "-w", "--tag", "--omit", "--include", "--install-strategy", "--save-prefix", "--cache",
  "--userconfig", "--globalconfig", "--loglevel", "--otp", "--before", "--cpu", "--os", "--libc", "--location", "--scope",
  "--filter", "-F", "--dir", "--reporter", "--cwd", "--modules-folder", "--config", "--network-concurrency", "--child-concurrency",
  "--store-dir", "--virtual-store-dir", "--lockfile-dir", "--backend", "--cache-dir", "--frozen-lockfile-dir",
]);

const PIP_VALUE_OPTS = new Set([
  "-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root",
  "--python", "-p", "--platform", "--python-version", "--implementation", "--abi", "--only-binary", "--no-binary", "-e", "--editable", "--src", "--upgrade-strategy",
  "--log", "--proxy", "--retries", "--timeout", "--exists-action", "--trusted-host", "--cert", "--client-cert", "--cache-dir", "--index", "--default-index",
  "--with", "--with-requirements", "--from", "--spec", "--group", "--optional", "--extra", "--directory", "--project", "--python-preference", "--resolution", "--prerelease",
]);

const NPM_INSTALL = new Set(["install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add"]);
const NPM_UPDATE = new Set(["update", "up", "upgrade", "udpate"]);
const KNOWN_SUBCOMMANDS = new Set(["install", "i", "add", "remove", "rm", "uninstall", "un", "update", "up", "upgrade", "ci", "exec", "x", "dlx", "create", "init", "test", "t", "publish", "pack", "link", "unlink", "list", "ls", "outdated", "audit", "why", "info", "view", "config", "store", "prune", "rebuild", "import", "patch", "patch-commit", "dedupe", "global", "cache", "login", "logout", "whoami", "version", "help", "set", "plugin", "workspace", "workspaces", "start", "build", "pm", "bin", "env", "root", "fetch", "deploy", "licenses", "setup", "self-update", "doctor", "node", "explain", "constraints", "dedupe", "npm", "upgrade-interactive", "-v", "--version"]);
const WRAPPERS = new Set(["sudo", "doas", "time", "nohup", "command", "exec", "nice", "ionice", "stdbuf", "caffeinate", "timeout", "xargs", "corepack"]);
const SHELLS = /^(\/usr\/bin\/|\/bin\/)?(ba|z|da|k)?sh$/;

function f(check: Finding["check"], severity: Finding["severity"], message: string): Finding {
  return { check, severity, points: severity === "warn" ? 30 : 0, message };
}

function base(cmd: string): string {
  return cmd.split("/").pop() ?? cmd;
}

function positionals(args: string[], valueOpts: Set<string>): { pos: string[]; opts: Map<string, string[]> } {
  const pos: string[] = [];
  const opts = new Map<string, string[]>();
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--") {
      pos.push(...args.slice(i + 1));
      break;
    }
    if (a.startsWith("-") && a.length > 1) {
      const eq = a.indexOf("=");
      if (eq > 0) {
        const k = a.slice(0, eq);
        opts.set(k, [...(opts.get(k) ?? []), a.slice(eq + 1)]);
        continue;
      }
      if (valueOpts.has(a) && i + 1 < args.length) {
        opts.set(a, [...(opts.get(a) ?? []), args[i + 1]!]);
        i++;
        continue;
      }
      opts.set(a, [...(opts.get(a) ?? []), ""]);
      continue;
    }
    pos.push(a);
  }
  return { pos, opts };
}

function createName(initializer: string): string {
  // npm init foo -> create-foo; @scope -> @scope/create; @scope/foo -> @scope/create-foo
  const at = initializer.indexOf("@", initializer.startsWith("@") ? 1 : 0);
  const name = at > 0 ? initializer.slice(0, at) : initializer;
  const ver = at > 0 ? initializer.slice(at) : "";
  if (name.startsWith("@")) {
    const [scope, rest] = name.split("/");
    return (rest ? `${scope}/create-${rest}` : `${scope}/create`) + ver;
  }
  return `create-${name}${ver}`;
}

export class CommandParser {
  private readonly cwd: string;
  private readonly readFile: (p: string) => string | undefined;
  private readonly maxDepth: number;
  readonly out: ParsedCommand = { refs: [], findings: [], lockfileActions: [], extraIndexes: [] };

  constructor(opts: ParseOptions = {}) {
    this.cwd = opts.cwd ?? process.cwd();
    this.readFile = opts.readFile ?? ((p) => (existsSync(p) ? readFileSync(p, "utf8") : undefined));
    this.maxDepth = opts.maxDepth ?? 4;
  }

  private npm(raw: string, runNow = false): void {
    const ref = parseNpmSpec(raw, runNow);
    if (ref) this.out.refs.push(ref);
    else this.out.findings.push(f("unparsed-command", "warn", `Could not read "${raw}" as an npm package`));
  }

  private py(raw: string, runNow = false): void {
    const ref = parsePySpec(raw, runNow);
    if (ref) this.out.refs.push(ref);
    else this.out.findings.push(f("unparsed-command", "warn", `Could not read "${raw}" as a Python requirement`));
  }

  private requirements(file: string, depth: number, seen: Set<string>): void {
    const path = isAbsolute(file) ? file : join(this.cwd, file);
    if (seen.has(path) || depth > 5) return;
    seen.add(path);
    const text = this.readFile(path);
    if (text === undefined) {
      this.out.findings.push(f("unparsed-command", "warn", `Could not read the requirements file ${file}`));
      return;
    }
    for (const line0 of text.split(/\r?\n/)) {
      const line = line0.replace(/\s+#.*$/, "").replace(/^#.*$/, "").trim();
      if (!line) continue;
      const m = /^(-r|--requirement|-c|--constraint)\s*=?\s*(\S+)/.exec(line);
      if (m) {
        if (m[1] === "-r" || m[1] === "--requirement") this.requirements(join(dirname(path), m[2]!), depth + 1, seen);
        continue;
      }
      const idx = /^(-i|--index-url|--extra-index-url)\s*=?\s*(\S+)/.exec(line);
      if (idx) {
        if (idx[1] === "--extra-index-url") this.out.extraIndexes.push(idx[2]!);
        else this.out.customIndex = idx[2]!;
        continue;
      }
      const ed = /^(-e|--editable)\s*=?\s*(\S+)/.exec(line);
      if (ed) {
        this.py(ed[2]!);
        continue;
      }
      if (line.startsWith("-")) continue;
      this.py(line);
    }
  }

  private pipInstall(args: string[]): void {
    const { pos, opts } = positionals(args, PIP_VALUE_OPTS);
    for (const r of [...(opts.get("-r") ?? []), ...(opts.get("--requirement") ?? []), ...(opts.get("--with-requirements") ?? [])]) this.requirements(r, 0, new Set());
    for (const e of [...(opts.get("-e") ?? []), ...(opts.get("--editable") ?? [])]) this.py(e);
    for (const x of opts.get("--extra-index-url") ?? []) this.out.extraIndexes.push(x);
    const idx = opts.get("-i")?.[0] ?? opts.get("--index-url")?.[0] ?? opts.get("--default-index")?.[0] ?? opts.get("--index")?.[0];
    if (idx) this.out.customIndex = idx;
    for (const p of pos) this.py(p);
  }

  private npmLike(manager: "npm" | "pnpm" | "yarn" | "bun", args: string[]): void {
    const { pos, opts } = positionals(args, NPM_VALUE_OPTS);
    const sub = pos[0];
    const rest = pos.slice(1);
    const pkgOpts = [...(opts.get("--package") ?? []), ...(opts.get("-p") ?? [])].filter(Boolean);
    if (manager === "yarn" && (sub === undefined || sub === "install")) {
      if (sub === undefined && pos.length === 0) this.out.lockfileActions.push({ manager, kind: "install" });
      else if (sub === "install") this.out.lockfileActions.push({ manager, kind: "install" });
      return;
    }
    if (manager === "yarn" && sub === "global" && rest[0] === "add") {
      for (const p of rest.slice(1)) this.npm(p);
      return;
    }
    if (sub === undefined) return;
    const scriptName = sub === "run" || sub === "run-script" || sub === "rum" || sub === "urn" ? rest[0] : manager !== "npm" && !KNOWN_SUBCOMMANDS.has(sub) ? sub : undefined;
    if (scriptName) return this.packageScript(scriptName);
    if (NPM_INSTALL.has(sub) || (manager !== "npm" && sub === "add")) {
      if (rest.length === 0) {
        this.out.lockfileActions.push({ manager, kind: "install" });
        return;
      }
      for (const p of rest) this.npm(p);
      return;
    }
    if (sub === "ci" || sub === "clean-install" || sub === "install-clean" || sub === "isntall-clean" || sub === "ic") {
      this.out.lockfileActions.push({ manager, kind: "ci" });
      return;
    }
    if (NPM_UPDATE.has(sub)) {
      if (rest.length === 0) this.out.lockfileActions.push({ manager, kind: "install" });
      for (const p of rest) this.npm(p);
      return;
    }
    if ((manager === "npm" && (sub === "exec" || sub === "x")) || (manager === "pnpm" && sub === "dlx") || (manager === "yarn" && sub === "dlx") || (manager === "bun" && sub === "x")) {
      if (pkgOpts.length) for (const p of pkgOpts) this.npm(p, true);
      else if (rest[0]) this.npm(rest[0], true);
      return;
    }
    if (sub === "init" || sub === "create" || sub === "innit") {
      if (rest[0] && !(manager === "npm" && rest[0].startsWith("-"))) this.npm(createName(rest[0]), true);
      return;
    }
  }

  /** npm run x: reads the script from package.json and checks what it would run. */
  private packageScript(name: string): void {
    if (this.scriptDepth > 3) return;
    const text = this.readFile(join(this.cwd, "package.json"));
    if (text === undefined) return;
    let scripts: Record<string, string>;
    try {
      scripts = (JSON.parse(text) as { scripts?: Record<string, string> }).scripts ?? {};
    } catch {
      return;
    }
    const script = scripts[name];
    if (!script) return;
    this.scriptDepth++;
    for (const hook of [scripts[`pre${name}`], script, scripts[`post${name}`]]) if (hook) this.parse(hook, 1);
    this.scriptDepth--;
  }

  private scriptDepth = 0;

  private npx(args: string[], runNow = true): void {
    const valueOpts = new Set(["-p", "--package", "-c", "--call", "--node-arg", "-n", "--shell", "--userconfig", "--registry", "--cache"]);
    const { opts, pos } = positionalsFirstOnly(args, valueOpts);
    const pkgs = [...(opts.get("-p") ?? []), ...(opts.get("--package") ?? [])].filter(Boolean);
    if (pkgs.length) {
      for (const p of pkgs) this.npm(p, runNow);
      return;
    }
    if (pos) this.npm(pos, runNow);
  }

  private uv(args: string[]): void {
    const { pos, opts } = positionals(args, PIP_VALUE_OPTS);
    const [sub, sub2] = pos;
    if (sub === "pip" && sub2 === "install") return this.pipInstall(args.slice(args.indexOf("install") + 1));
    if (sub === "pip" && sub2 === "sync") return this.pipInstall(["-r", pos[2] ?? "requirements.txt"]);
    if (sub === "add") {
      for (const r of opts.get("-r") ?? []) this.requirements(r, 0, new Set());
      for (const p of pos.slice(1)) this.py(p);
      return;
    }
    if (sub === "sync" || sub === "lock") return void this.out.lockfileActions.push({ manager: "uv", kind: "sync" });
    if (sub === "tool" && (sub2 === "install" || sub2 === "upgrade")) {
      for (const p of pos.slice(2)) this.py(p);
      for (const w of opts.get("--with") ?? []) this.py(w);
      return;
    }
    if (sub === "tool" && sub2 === "run") return this.uvx(args.slice(args.indexOf("run") + 1));
    if (sub === "run") for (const w of opts.get("--with") ?? []) this.py(w, true);
  }

  private uvx(args: string[]): void {
    const { pos, opts } = positionalsFirstOnly(args, PIP_VALUE_OPTS);
    const from = opts.get("--from")?.[0];
    for (const w of opts.get("--with") ?? []) this.py(w, true);
    if (from) return this.py(from, true);
    if (pos) this.py(pos, true);
  }

  private pipx(args: string[]): void {
    const { pos, opts } = positionals(args, new Set(["--spec", "--python", "--pip-args", "--index-url", "--suffix"]));
    const [sub, ...rest] = pos;
    if (sub === "install" || sub === "inject" || sub === "upgrade") {
      for (const p of sub === "inject" ? rest.slice(1) : rest) this.py(p);
      return;
    }
    if (sub === "run") {
      const spec = opts.get("--spec")?.[0];
      if (spec) this.py(spec, true);
      else if (rest[0]) this.py(rest[0], true);
    }
  }

  private one(cmd: SimpleCommand, depth: number): void {
    const argv = [...cmd.argv];
    while (argv.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(argv[0]!)) argv.shift();
    while (argv.length) {
      const b = base(argv[0]!);
      if (b === "env") {
        argv.shift();
        while (argv.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(argv[0]!) || argv[0]!.startsWith("-"))) argv.shift();
        continue;
      }
      if (WRAPPERS.has(b)) {
        argv.shift();
        while (argv.length && argv[0]!.startsWith("-")) argv.shift();
        if (b === "timeout" && argv.length && /^\d/.test(argv[0]!)) argv.shift();
        continue;
      }
      break;
    }
    if (!argv.length) return;
    const cmd0 = base(argv[0]!);
    const args = argv.slice(1);
    for (const inner of cmd.procSubst) {
      if (/\b(curl|wget)\b/.test(inner) && SHELLS.test(cmd0)) this.out.findings.push(f("script-install", "warn", "Runs a script downloaded with curl or wget; the guard cannot check what it installs (unknown script install)"));
      else this.nested(inner, depth);
    }
    if (SHELLS.test(cmd0) || cmd0 === "eval") {
      const ci = args.findIndex((a) => a === "-c" || /^-[a-z]*c$/.test(a));
      if (cmd0 === "eval") return this.nested(args.join(" "), depth);
      if (ci >= 0 && args[ci + 1] !== undefined) return this.nested(args[ci + 1]!, depth);
      return;
    }
    if (cmd.hasSubstitution) {
      const joined = argv.join(" ");
      const inner = [...joined.matchAll(/\$\(([^)]*)\)|`([^`]*)`/g)].map((m) => m[1] ?? m[2] ?? "");
      for (const i of inner) this.nested(i, depth);
      if (/\b(npm|pnpm|yarn|bun|npx|pip3?|uv|uvx|pipx)\b/.test(cmd0) && inner.length) {
        this.out.findings.push(f("unparsed-command", "warn", `Part of "${joined.slice(0, 80)}" is built at run time, so the packages it installs cannot be read`));
      }
    }
    switch (cmd0) {
      case "npm":
      case "pnpm":
      case "yarn":
      case "bun":
        return this.npmLike(cmd0, args);
      case "npx":
      case "bunx":
      case "pnpx":
        return this.npx(args);
      case "pip":
      case "pip3":
        if (args.find((a) => !a.startsWith("-")) === "install") this.pipInstall(args.slice(args.indexOf("install") + 1));
        return;
      case "python":
      case "python3":
      case "py": {
        const mi = args.indexOf("-m");
        if (mi >= 0 && /^pip3?$/.test(args[mi + 1] ?? "") && args[mi + 2] === "install") this.pipInstall(args.slice(mi + 3));
        else if (mi >= 0 && args[mi + 1] === "uv") this.uv(args.slice(mi + 2));
        return;
      }
      case "uv":
        return this.uv(args);
      case "uvx":
        return this.uvx(args);
      case "pipx":
        return this.pipx(args);
      case "poetry":
      case "pdm":
      case "rye": {
        const { pos } = positionals(args, new Set(["--group", "-G", "--source", "--python"]));
        if (pos[0] === "add") for (const p of pos.slice(1)) this.py(p);
        else if (pos[0] === "install" || pos[0] === "sync") this.out.lockfileActions.push({ manager: cmd0 === "poetry" ? "poetry" : "uv", kind: "sync" });
        return;
      }
    }
  }

  nested(text: string, depth: number): void {
    if (depth >= this.maxDepth) {
      this.out.findings.push(f("unparsed-command", "warn", "The command nests shells too deeply to read"));
      return;
    }
    this.parse(text, depth + 1);
  }

  parse(text: string, depth = 0): ParsedCommand {
    const parsed = parseShell(text);
    if (parsed.error) this.out.findings.push(f("unparsed-command", "warn", `The command could not be fully read (${parsed.error}); anything after that point is not checked`));
    const cmds = parsed.commands;
    for (let i = 0; i < cmds.length; i++) {
      const c = cmds[i]!;
      const prev = cmds[i - 1];
      if (prev?.op === "|" && c.argv.length && (SHELLS.test(base(c.argv[0]!)) || /^(python3?|node|perl|ruby)$/.test(base(c.argv[0]!))) && /\b(curl|wget|fetch|iwr|Invoke-WebRequest)\b/.test(base(prev.argv[0] ?? ""))) {
        this.out.findings.push(f("script-install", "warn", `Pipes a script downloaded with ${base(prev.argv[0]!)} into ${base(c.argv[0]!)}; the guard cannot check what it installs (unknown script install)`));
        continue;
      }
      this.one(c, depth);
    }
    return this.out;
  }
}

function positionalsFirstOnly(args: string[], valueOpts: Set<string>): { pos: string | undefined; opts: Map<string, string[]> } {
  const opts = new Map<string, string[]>();
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--") return { pos: args[i + 1], opts };
    if (a.startsWith("-") && a.length > 1) {
      const eq = a.indexOf("=");
      if (eq > 0) {
        opts.set(a.slice(0, eq), [...(opts.get(a.slice(0, eq)) ?? []), a.slice(eq + 1)]);
        continue;
      }
      if (valueOpts.has(a) && i + 1 < args.length) {
        opts.set(a, [...(opts.get(a) ?? []), args[i + 1]!]);
        i++;
      } else opts.set(a, [...(opts.get(a) ?? []), ""]);
      continue;
    }
    return { pos: a, opts };
  }
  return { pos: undefined, opts };
}

export function parseCommand(text: string, opts: ParseOptions = {}): ParsedCommand {
  const p = new CommandParser(opts);
  return p.parse(text);
}
