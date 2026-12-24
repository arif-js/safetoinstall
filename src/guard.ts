import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import type { CommandResult, Ecosystem, Finding, PackageRef, PackageResult, Verdict } from "./types.js";
import { DiskCache, Http, defaultCacheDir, type Fetcher } from "./sources/http.js";
import { Engine, worst } from "./engine/engine.js";
import { loadPolicy, POLICY_FILE, findPolicyFile, type Policy, DEFAULT_POLICY, PolicySchema } from "./engine/policy.js";
import { loadRegistryConfig, workspacePackageNames, type RegistryConfig } from "./engine/config.js";
import { parseCommand, parseNpmSpec, parsePySpec, type LockfileAction } from "./command-parser/index.js";
import { diffLock, LOCKFILES, lockKindOf, parseLockfile, type LockChange, type LockKind } from "./lockfile/index.js";
import { defaultRunner, type Runner } from "./util/run.js";

export interface GuardOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  fetcher?: Fetcher;
  offline?: boolean;
  /** null keeps nothing on disk. */
  cacheDir?: string | null;
  deep?: boolean;
  now?: () => number;
  runner?: Runner;
  policy?: Policy;
  registry?: RegistryConfig;
  home?: string;
  retries?: number;
}

export interface LockfileDiffResult {
  verdict: Verdict;
  lockfile: string;
  changes: LockChange[];
  packages: PackageResult[];
  findings: Finding[];
}

export interface CompareRow {
  name: string;
  ecosystem: Ecosystem;
  version?: string;
  verdict: Verdict;
  score: number;
  created?: string;
  versionPublished?: string;
  weeklyDownloads?: number;
  installScripts: boolean;
  provenance?: boolean;
  advisories: number;
  maintainers?: number;
  repository?: string;
  reasons: string[];
}

function f(check: Finding["check"], severity: Finding["severity"], message: string): Finding {
  return { check, severity, points: severity === "warn" ? 30 : severity === "block" ? 100 : 0, message };
}

const MAX_LOCKFILE_CHECKS = 300;

export class Guard {
  readonly engine: Engine;
  readonly http: Http;
  readonly cwd: string;
  readonly policy: Policy;
  private readonly runner: Runner;
  private readonly env: NodeJS.ProcessEnv;

  constructor(opts: GuardOptions = {}) {
    this.cwd = resolve(opts.cwd ?? process.cwd());
    this.env = opts.env ?? process.env;
    const cacheDir = opts.cacheDir === undefined ? defaultCacheDir(this.env) : opts.cacheDir;
    const offline = opts.offline ?? this.env.SAFETOINSTALL_OFFLINE === "1";
    this.http = new Http({ fetcher: opts.fetcher, cache: new DiskCache(cacheDir, opts.now), offline, retries: opts.retries, ...(opts.fetcher ? { sleep: async () => {} } : {}) });
    this.policy = opts.policy ?? loadPolicy(this.cwd);
    this.runner = opts.runner ?? defaultRunner;
    this.engine = new Engine({
      http: this.http,
      policy: this.policy,
      registry: opts.registry ?? loadRegistryConfig(this.cwd, this.env, opts.home),
      workspaces: workspacePackageNames(this.cwd),
      now: opts.now,
      deep: opts.deep,
    });
  }

  /** Reads "name", "name@1.2", "pypi:requests==2.31" or "requests==2" with ecosystem pypi. */
  ref(spec: string, ecosystem?: Ecosystem, version?: string): PackageRef {
    let eco: Ecosystem = ecosystem ?? "npm";
    let text = spec.trim();
    if (text.startsWith("pypi:")) {
      eco = "pypi";
      text = text.slice(5);
    } else if (text.startsWith("npm:") && !ecosystem) text = text.slice(4);
    if (version) text = eco === "npm" ? `${text}@${version}` : `${text}==${version.replace(/^==/, "")}`;
    const ref = eco === "npm" ? parseNpmSpec(text) : parsePySpec(text);
    if (!ref) throw new Error(`"${spec}" is not a package name the guard can read`);
    return ref;
  }

  async checkPackage(spec: string, ecosystem?: Ecosystem, version?: string): Promise<PackageResult> {
    return this.engine.check(this.ref(spec, ecosystem, version));
  }

  async checkCommand(command: string): Promise<CommandResult> {
    const parsed = parseCommand(command, { cwd: this.cwd });
    const findings = [...parsed.findings];
    if (parsed.extraIndexes.length) findings.push(f("extra-index", "warn", `Uses an extra package index (${parsed.extraIndexes.join(", ")}); pip may take a same named public package over your private one (dependency confusion)`));
    let refs = parsed.refs;
    if (parsed.customIndex && !/^https:\/\/pypi\.org\//.test(parsed.customIndex)) {
      refs = refs.filter((r) => r.ecosystem !== "pypi");
      const pyCount = parsed.refs.length - refs.length;
      if (pyCount) findings.push(f("could-not-check", "warn", `${pyCount} Python package(s) come from the custom index ${parsed.customIndex}, which is not checked against public data`));
    }
    const packages = await this.engine.checkAll(refs);
    for (const action of parsed.lockfileActions) {
      const r = await this.lockfileAction(action);
      packages.push(...r.packages);
      findings.push(...r.findings);
    }
    const verdict = worst([...packages.map((p) => p.verdict), ...findings.map((x) => (x.severity === "block" ? "block" : x.severity === "warn" ? "warn" : "allow") as Verdict)]);
    return { verdict, command, packages, findings };
  }

  private async git(args: string[]): Promise<string | undefined> {
    const r = await this.runner("git", args, { cwd: this.cwd, timeoutMs: 30_000 });
    return r.code === 0 ? r.stdout : undefined;
  }

  private stateKey(file: string): string {
    return `lockstate:${createHash("sha256").update(resolve(this.cwd, file)).digest("hex")}`;
  }

  private findLockfile(ecosystem: "npm" | "pypi", prefer?: LockKind[]): string | undefined {
    const kinds = prefer ?? LOCKFILES.filter(([, k]) => (ecosystem === "npm" ? ["package-lock", "pnpm-lock", "yarn-lock", "bun-lock"] : ["uv-lock", "poetry-lock", "requirements"]).includes(k)).map(([, k]) => k);
    for (const [file, kind] of LOCKFILES) if (kinds.includes(kind) && existsSync(join(this.cwd, file))) return file;
    return undefined;
  }

  /** Plain installs with no names: work out what the lockfile would add, then check that. */
  private async lockfileAction(action: LockfileAction): Promise<{ packages: PackageResult[]; findings: Finding[] }> {
    const findings: Finding[] = [];
    const npmish = action.manager === "npm" || action.manager === "pnpm" || action.manager === "yarn" || action.manager === "bun";
    const preferred: Record<string, LockKind[]> = { npm: ["package-lock"], pnpm: ["pnpm-lock"], yarn: ["yarn-lock"], bun: ["bun-lock"], uv: ["uv-lock"], poetry: ["poetry-lock"], pip: ["requirements"] };
    const lockfile = this.findLockfile(npmish ? "npm" : "pypi", preferred[action.manager]);
    if ((action.manager === "npm" || action.manager === "pnpm") && action.kind === "install") {
      const resolved = await this.resolveTree(action.manager, lockfile);
      if (!resolved.after) {
        findings.push(f("could-not-check", "warn", `Could not work out which packages "${action.manager} install" would add (${resolved.error})`));
        return { packages: [], findings };
      }
      const before = lockfile ? readFileSync(join(this.cwd, lockfile), "utf8") : null;
      const kind: LockKind = action.manager === "npm" ? "package-lock" : "pnpm-lock";
      const result = await this.checkChanges(kind, before, resolved.after, lockfile ?? (action.manager === "npm" ? "package-lock.json" : "pnpm-lock.yaml"));
      return { packages: result.packages, findings: result.findings };
    }
    if (!lockfile) {
      findings.push(f("could-not-check", "warn", `No lockfile found for "${action.manager}", so the packages it installs cannot be read`));
      return { packages: [], findings };
    }
    const kind = lockKindOf(lockfile)!;
    const current = readFileSync(join(this.cwd, lockfile), "utf8");
    const state = this.http.cache.get<string>(this.stateKey(lockfile))?.value;
    const before = state ?? (await this.git(["show", `HEAD:./${relative(this.cwd, join(this.cwd, lockfile)).split("\\").join("/")}`])) ?? null;
    const result = await this.checkChanges(kind, before, current, lockfile);
    if (result.verdict === "allow") this.http.cache.set(this.stateKey(lockfile), current);
    return { packages: result.packages, findings: result.findings };
  }

  /** Resolves the full tree in a temp folder with --package-lock-only --ignore-scripts. Nothing is installed. */
  async resolveTree(manager: "npm" | "pnpm", lockfile: string | undefined): Promise<{ after?: string; error?: string }> {
    if (!existsSync(join(this.cwd, "package.json"))) return { error: "no package.json here" };
    const tmp = mkdtempSync(join(tmpdir(), "safetoinstall-"));
    try {
      for (const file of ["package.json", ".npmrc", "pnpm-workspace.yaml", lockfile].filter((x): x is string => Boolean(x))) {
        if (existsSync(join(this.cwd, file))) cpSync(join(this.cwd, file), join(tmp, file));
      }
      const args = manager === "npm" ? ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"] : ["install", "--lockfile-only", "--ignore-scripts"];
      const r = await this.runner(manager, args, { cwd: tmp, env: { ...this.env, npm_config_update_notifier: "false" }, timeoutMs: 300_000 });
      const out = join(tmp, manager === "npm" ? "package-lock.json" : "pnpm-lock.yaml");
      if (r.code !== 0 || !existsSync(out)) return { error: (r.stderr || r.stdout).trim().split("\n").slice(-2).join(" ").slice(0, 200) || `exit code ${r.code}` };
      return { after: readFileSync(out, "utf8") };
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  async checkChanges(kind: LockKind, before: string | null, after: string, lockfile: string): Promise<LockfileDiffResult> {
    const findings: Finding[] = [];
    let changes: LockChange[];
    try {
      changes = diffLock(before ? parseLockfile(kind, before) : [], parseLockfile(kind, after));
    } catch (err) {
      findings.push(f("could-not-check", "warn", `Could not read ${lockfile}: ${(err as Error).message}`));
      return { verdict: "warn", lockfile, changes: [], packages: [], findings };
    }
    let toCheck = changes;
    if (changes.length > MAX_LOCKFILE_CHECKS) {
      findings.push(f("could-not-check", "warn", `${changes.length} packages changed; the first ${MAX_LOCKFILE_CHECKS} were checked`));
      toCheck = changes.slice(0, MAX_LOCKFILE_CHECKS);
    }
    const refs: PackageRef[] = toCheck.map((c) => ({ ecosystem: c.ecosystem, name: c.name, spec: c.ecosystem === "npm" ? c.version : `==${c.version}`, source: "registry", raw: `${c.name}@${c.version}` }));
    const packages = await this.engine.checkAll(refs);
    const verdict = worst([...packages.map((p) => p.verdict), ...findings.map((x) => (x.severity === "warn" ? "warn" : "allow") as Verdict)]);
    return { verdict, lockfile, changes, packages, findings };
  }

  /** Compares a lockfile with its version at a git ref (default HEAD), or two given texts. */
  async checkLockfileDiff(input: { lockfile?: string; before?: string | null; after?: string; base?: string; head?: string; kind?: LockKind }): Promise<LockfileDiffResult> {
    const lockfile = input.lockfile ?? this.findLockfile("npm") ?? this.findLockfile("pypi");
    if (!lockfile && input.after === undefined) {
      return { verdict: "warn", lockfile: "", changes: [], packages: [], findings: [f("could-not-check", "warn", "No lockfile found")] };
    }
    const kind = input.kind ?? lockKindOf(lockfile ?? "package-lock.json");
    if (!kind) throw new Error(`Not a lockfile the guard can read: ${lockfile}`);
    const rel = lockfile ? relative(this.cwd, resolve(this.cwd, lockfile)).split("\\").join("/") : "";
    let after = input.after;
    if (after === undefined) after = input.head ? ((await this.git(["show", `${input.head}:./${rel}`])) ?? "") : readFileSync(resolve(this.cwd, lockfile!), "utf8");
    let before = input.before;
    if (before === undefined) before = (await this.git(["show", `${input.base ?? "HEAD"}:./${rel}`])) ?? null;
    return this.checkChanges(kind, before, after, lockfile ?? "(given text)");
  }

  async explain(spec: string, ecosystem?: Ecosystem, version?: string): Promise<PackageResult & { summary: string }> {
    const r = await this.checkPackage(spec, ecosystem, version);
    return { ...r, summary: summarize(r) };
  }

  async compare(specs: string[], ecosystem?: Ecosystem): Promise<CompareRow[]> {
    const results = await this.engine.checkAll(specs.map((s) => this.ref(s, ecosystem)));
    return results.map((r) => ({
      name: r.name,
      ecosystem: r.ecosystem,
      version: r.version,
      verdict: r.verdict,
      score: r.score,
      created: r.facts.created,
      versionPublished: r.facts.versionPublished,
      weeklyDownloads: r.facts.weeklyDownloads,
      installScripts: Boolean(r.facts.installScripts && Object.keys(r.facts.installScripts).length),
      provenance: r.facts.provenance,
      advisories: r.facts.advisories?.length ?? 0,
      maintainers: r.facts.maintainers?.length,
      repository: r.facts.repository,
      reasons: r.findings.filter((x) => x.severity === "block" || x.severity === "warn").map((x) => x.message),
    }));
  }

  /** The exact .guard.json change that would allow a package. Writes nothing. */
  proposeAllowlist(spec: string, reason?: string, ecosystem?: Ecosystem): { file: string; exists: boolean; before: string | null; after: string; entry: unknown; note: string } {
    const ref = this.ref(spec, ecosystem);
    const file = findPolicyFile(this.cwd) ?? join(this.cwd, POLICY_FILE);
    const exists = existsSync(file);
    const before = exists ? readFileSync(file, "utf8") : null;
    let data: Record<string, unknown> = {};
    if (before) {
      try {
        data = JSON.parse(before);
      } catch {
        data = {};
      }
    }
    const name = (ref.ecosystem === "pypi" ? "pypi:" : "") + ref.name + (ref.spec ? (ref.ecosystem === "npm" ? `@${ref.spec}` : ref.spec.replace(/^==/, "@")) : "");
    const entry = reason ? { package: name, reason } : name;
    const allow = Array.isArray(data.allow) ? [...(data.allow as unknown[])] : [];
    allow.push(entry);
    const next = { ...data, allow };
    PolicySchema.parse(next);
    return {
      file,
      exists,
      before,
      after: JSON.stringify(next, null, 2) + "\n",
      entry,
      note: "Nothing was written. Only a person should apply this change, for example with `guard allow` or by editing the file and committing it.",
    };
  }
}

export function summarize(r: PackageResult): string {
  const label = `${r.alias ? `${r.alias} (alias of ${r.name})` : r.name}${r.version ? `@${r.version}` : ""}`;
  const reasons = r.findings.filter((x) => x.severity === r.verdict || (r.verdict === "allow" && x.check === "policy"));
  if (r.verdict === "allow") return `${label}: allow${reasons.length ? ` (${reasons.map((x) => x.message).join("; ")})` : ""}`;
  return `${label}: ${r.verdict}: ${reasons.map((x) => x.message).join("; ")}`;
}

export { DEFAULT_POLICY };
