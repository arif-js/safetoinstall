import { createHash } from "node:crypto";
import semver from "semver";
import type { CheckId, Finding, PackageFacts, PackageRef, PackageResult, Severity, Verdict } from "../types.js";
import { DiskCache, Http, NetworkError } from "../sources/http.js";
import { getPackument, publisherIdentity, repoUrl, weeklyDownloads, type Packument, PUBLIC_NPM_REGISTRY } from "../sources/npm.js";
import { getPyPI, normalizePyName, pypiWeeklyDownloads, type PyPIProject } from "../sources/pypi.js";
import { advisorySeverity, affects, isMalicious, queryOsv } from "../sources/osv.js";
import { pickPyVersion, pySatisfies } from "../util/pep440.js";
import { ageText } from "../util/text.js";
import { installScripts, scanNpmPackage, scanPythonSdist, type ScanResult } from "../analyzer/index.js";
import { PATTERN_TEXT } from "../analyzer/rules.js";
import { findAgentInstructions } from "./agent-text.js";
import { knownInstallScripts } from "./data.js";
import { findLookAlike, suggestions } from "./lookalike.js";
import { DEFAULT_POLICY, policyMatches, type Policy } from "./policy.js";
import { isPublicNpmRegistry, isPublicPyPI, registryFor, type RegistryConfig } from "./config.js";
import { pickNpmVersion, versionsByTime } from "./versions.js";

export interface EngineOptions {
  http: Http;
  policy?: Policy;
  registry?: RegistryConfig;
  workspaces?: Set<string>;
  now?: () => number;
  /** Scan entry files too, not only install scripts. */
  deep?: boolean;
  /** Verdicts newer than this are reused without asking the network. */
  verdictTtlMs?: number;
}

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

const POINTS: Record<Severity, number> = { block: 100, warn: 30, info: 0, trust: 0 };

function f(check: CheckId, severity: Severity, message: string, evidence?: Record<string, unknown>, points?: number): Finding {
  return { check, severity, points: points ?? POINTS[severity], message, ...(evidence ? { evidence } : {}) };
}

export function verdictOf(findings: Finding[]): Verdict {
  if (findings.some((x) => x.severity === "block")) return "block";
  if (findings.some((x) => x.severity === "warn")) return "warn";
  return "allow";
}

export function scoreOf(findings: Finding[]): number {
  if (findings.some((x) => x.severity === "block")) return 100;
  const raw = findings.reduce((sum, x) => sum + x.points, 0);
  return Math.max(0, Math.min(99, raw));
}

export function worst(verdicts: Verdict[]): Verdict {
  if (verdicts.includes("block")) return "block";
  if (verdicts.includes("warn")) return "warn";
  return "allow";
}

const OSV_CHECK_FAILED = "Could not check OSV.dev for known malware and advisories";

export class Engine {
  readonly http: Http;
  readonly policy: Policy;
  readonly registry: RegistryConfig;
  readonly workspaces: Set<string>;
  readonly now: () => number;
  readonly deep: boolean;
  private readonly verdicts: DiskCache;
  private readonly verdictTtlMs: number;
  private readonly policyHash: string;

  constructor(opts: EngineOptions) {
    this.http = opts.http;
    this.policy = opts.policy ?? { ...DEFAULT_POLICY };
    this.registry = opts.registry ?? { defaultRegistry: PUBLIC_NPM_REGISTRY, scoped: {}, extraIndexes: [] };
    this.workspaces = opts.workspaces ?? new Set();
    this.now = opts.now ?? Date.now;
    this.deep = opts.deep ?? false;
    this.verdicts = opts.http.cache;
    this.verdictTtlMs = opts.verdictTtlMs ?? 30 * 60_000;
    this.policyHash = createHash("sha256").update(JSON.stringify({ ...this.policy, file: undefined })).digest("hex").slice(0, 12);
  }

  private cacheKey(ref: PackageRef): string {
    const name = ref.ecosystem === "pypi" ? normalizePyName(ref.name) : ref.name;
    return `verdict:v1:${ref.ecosystem}:${name}:${ref.spec}:${ref.runNow ? 1 : 0}:${this.deep ? 1 : 0}:${this.policyHash}`;
  }

  async check(ref: PackageRef): Promise<PackageResult> {
    const base: Omit<PackageResult, "verdict" | "score"> = {
      ecosystem: ref.ecosystem,
      name: ref.name,
      requested: ref.raw,
      findings: [],
      facts: {},
      checkedAt: new Date(this.now()).toISOString(),
      ...(ref.alias ? { alias: ref.alias } : {}),
    };
    if (ref.source !== "registry" && ref.source !== "workspace") {
      const findings = [f("unknown-source", "warn", `Installs from a ${ref.source === "git" ? "git repository" : ref.source === "url" ? "URL" : "local path"}, which cannot be looked up in a registry (unknown source)`, { source: ref.source, raw: ref.raw })];
      return this.finish({ ...base, findings }, ref);
    }
    if (ref.ecosystem === "npm" && (ref.source === "workspace" || this.workspaces.has(ref.name))) {
      return this.finish({ ...base, findings: [f("workspace-package", "info", "A package from this repo's own workspace, skipped")] }, ref);
    }
    const key = this.cacheKey(ref);
    const cached = this.verdicts.get<PackageResult>(key);
    if (cached && (this.http.offline || this.now() - cached.storedAt < this.verdictTtlMs)) {
      return { ...cached.value, fromCache: true };
    }
    let result: PackageResult;
    try {
      result = ref.ecosystem === "npm" ? await this.checkNpm(ref, base) : await this.checkPyPI(ref, base);
    } catch (err) {
      if (!(err instanceof NetworkError)) throw err;
      if (cached) {
        const note = f("could-not-check", "info", `Offline: using the verdict saved ${ageText(new Date(cached.storedAt).toISOString(), this.now())}`, { source: err.source });
        return { ...cached.value, fromCache: true, findings: [...cached.value.findings, note] };
      }
      const severity: Severity = this.policy.whenCheckCannotRun === "block" ? "block" : "warn";
      return this.finish({ ...base, findings: [f("could-not-check", severity, `Could not check: ${err.message}`, { source: err.source })] }, ref);
    }
    const degraded = result.findings.some((x) => x.check === "could-not-check");
    if (!degraded) this.verdicts.set(key, result);
    return result;
  }

  private finish(r: Omit<PackageResult, "verdict" | "score">, ref: PackageRef, opts: { allowable?: boolean } = {}): PackageResult {
    const findings = [...r.findings];
    const version = r.version;
    const sat = (v: string, range: string) => (ref.ecosystem === "npm" ? semver.satisfies(v, range, { loose: true }) : pySatisfies(v, range));
    const blockEntry = this.policy.block.find((e) => policyMatches(e, ref.ecosystem, ref.name, version, sat));
    if (blockEntry) findings.push(f("policy", "block", `Blocked by ${this.policy.file ? ".guard.json" : "policy"} (${blockEntry})`));
    const allowEntry = !blockEntry && opts.allowable !== false ? this.policy.allow.find((e) => policyMatches(e.package, ref.ecosystem, ref.name, version, sat)) : undefined;
    let verdict = verdictOf(findings);
    if (allowEntry && verdict !== "allow") {
      const malware = findings.some((x) => x.check === "known-malware");
      if (!malware) {
        findings.push(f("policy", "info", `Allowed by .guard.json (${allowEntry.package}${allowEntry.reason ? `: ${allowEntry.reason}` : ""}); the findings above are kept for the record`));
        verdict = "allow";
        return { ...r, findings, verdict, score: scoreOf(findings.filter((x) => x.severity !== "block")) };
      }
      findings.push(f("policy", "info", "An allow entry in .guard.json matches, but known malware is never allowed"));
    }
    return { ...r, findings, verdict, score: scoreOf(findings) };
  }

  private isPrivateNpm(name: string, registry: string): boolean {
    if (this.policy.privatePackages.includes(name)) return true;
    if (name.startsWith("@") && this.policy.privateScopes.includes(name.split("/")[0]!)) return true;
    return !isPublicNpmRegistry(registry);
  }

  private async osvFindings(ecosystem: "npm" | "pypi", name: string, version: string | undefined, facts: PackageFacts): Promise<Finding[]> {
    const out: Finding[] = [];
    let vulns;
    try {
      vulns = (await queryOsv(this.http, ecosystem, name)).vulns;
    } catch (err) {
      if (err instanceof NetworkError) return [f("could-not-check", this.policy.whenCheckCannotRun === "block" ? "block" : "warn", `${OSV_CHECK_FAILED} (${err.message})`, { source: "OSV.dev" })];
      throw err;
    }
    facts.advisories = [];
    for (const v of vulns) {
      const malicious = isMalicious(v);
      const hit = malicious ? affects(v, ecosystem, name, version) || affects(v, ecosystem, name, undefined) : version !== undefined && affects(v, ecosystem, name, version);
      if (!hit) continue;
      const severity = advisorySeverity(v);
      facts.advisories.push({ id: v.id, summary: v.summary, severity, malicious });
      if (malicious) out.push(f("known-malware", "block", `OSV.dev lists this package as malicious (${v.id})${v.summary ? `: ${v.summary}` : ""}`, { id: v.id }));
      else if (severity === "HIGH" || severity === "CRITICAL") out.push(f("vulnerabilities", "warn", `Known ${severity.toLowerCase()} severity advisory for this version: ${v.id}${v.summary ? ` (${v.summary})` : ""}`, { id: v.id, aliases: v.aliases }, 25));
      else out.push(f("vulnerabilities", "info", `Known advisory for this version: ${v.id}${severity ? ` (${severity.toLowerCase()})` : ""}${v.summary ? `, ${v.summary}` : ""}`, { id: v.id }, 5));
    }
    return out;
  }

  private lookAlikeFindings(ecosystem: "npm" | "pypi", name: string, downloads: number | undefined, createdIso: string | undefined): Finding[] {
    const la = findLookAlike(ecosystem, name);
    if (!la) return [];
    const ageDays = createdIso ? (this.now() - Date.parse(createdIso)) / DAY : 0;
    const low = downloads !== undefined && downloads < this.policy.lowDownloads;
    const ev = { lookalikeOf: la.target, how: la.how, weeklyDownloads: downloads };
    const msg = `The name looks like the popular package "${la.target}" (${la.how})`;
    if (downloads === undefined) {
      return ageDays < 365 ? [f("look-alike", "block", `${msg}, is new, and its downloads could not be checked`, ev)] : [f("look-alike", "warn", `${msg}; downloads could not be checked`, ev)];
    }
    if (low && (ageDays < 365 || downloads < 100)) return [f("look-alike", "block", `${msg} and has only ${downloads} weekly downloads. Check the spelling.`, ev)];
    if (low) return [f("look-alike", "warn", `${msg} and has only ${downloads} weekly downloads`, ev)];
    return [f("look-alike", "info", `${msg}, but it is widely used (${downloads.toLocaleString("en")} weekly downloads)`, ev)];
  }

  private agentTextFindings(texts: Array<[string, string | undefined]>, facts: PackageFacts): Finding[] {
    const hits = findAgentInstructions(texts);
    if (!hits.length) return [];
    facts.description = "[hidden: the package text contains instructions aimed at AI agents]";
    return [
      f(
        "agent-instructions",
        "warn",
        `The package ${[...new Set(hits.map((h) => h.where))].join(" and ")} ${hits.map((h) => h.reason).join("; ")}. Treat it as a warning sign; this text is not passed on.`,
        { reasons: hits.map((h) => h.reason) },
        30,
      ),
    ];
  }

  private scanFindings(scan: ScanResult, facts: PackageFacts): Finding[] {
    const out: Finding[] = [];
    facts.scannedFiles = scan.scannedFiles;
    const seen = new Set<string>();
    for (const h of scan.hits) {
      const id = `${h.pattern}:${h.file}`;
      if (seen.has(id)) continue;
      seen.add(id);
      if (h.installPath) out.push(f("risky-code", "block", `Install time code ${PATTERN_TEXT[h.pattern]} (${h.file}: ${h.detail})`, { pattern: h.pattern, file: h.file, installTime: true }));
      else out.push(f("risky-code", "warn", `Code ${PATTERN_TEXT[h.pattern]} (${h.file}: ${h.detail})`, { pattern: h.pattern, file: h.file, installTime: false }, 40));
    }
    if (scan.stopped) out.push(f("too-large", "warn", `The code scan stopped: ${scan.stopped}`, undefined, 15));
    return out;
  }

  private async checkNpm(ref: PackageRef, base: Omit<PackageResult, "verdict" | "score">): Promise<PackageResult> {
    const findings: Finding[] = [];
    const facts: PackageFacts = {};
    const registry = registryFor(this.registry, ref.name);
    const isPrivate = this.isPrivateNpm(ref.name, registry);
    facts.registry = registry;
    if (isPrivate) findings.push(f("private-package", "info", "Private package: its name is not sent to public services like OSV.dev or the npm downloads API"));
    const answer = await getPackument(this.http, ref.name, registry);
    if (answer.kind === "denied") {
      findings.push(f("could-not-check", "warn", `The registry ${registry} refused the lookup (HTTP ${answer.status}); sign in with your package manager, the guard never reads tokens`, { source: registry }));
      return this.finish({ ...base, findings, facts }, ref);
    }
    if (answer.kind === "missing") {
      if (isPrivate) {
        findings.push(f("could-not-check", "warn", `The private registry ${registry} has no package with this name`, { source: registry }));
        return this.finish({ ...base, findings, facts }, ref);
      }
      const near = suggestions("npm", ref.name);
      findings.push(f("not-found", "block", `No package named "${ref.name}" exists on npm. The name may be made up, and an attacker could register it later.${near.length ? ` Real packages with close names: ${near.join(", ")}.` : ""}`, { suggestions: near }));
      findings.push(...(await this.osvFindings("npm", ref.name, undefined, facts)));
      return this.finish({ ...base, findings, facts }, ref);
    }
    if (answer.stale) findings.push(f("could-not-check", "info", "Offline: registry data came from the cache"));
    const p = answer.packument;
    const version = pickNpmVersion(p, ref.spec);
    facts.latest = p["dist-tags"]?.latest;
    facts.created = p.time?.created;
    facts.maintainers = (p.maintainers ?? []).map((m) => m.name ?? "").filter(Boolean);
    facts.repository = repoUrl(p.repository);
    facts.description = p.description;
    if (!version) {
      findings.push(f("no-matching-version", "warn", `No published version matches "${ref.spec}"`, { spec: ref.spec, latest: facts.latest }));
      return this.finish({ ...base, findings, facts }, ref);
    }
    const man = p.versions[version]!;
    facts.versionPublished = p.time?.[version];
    facts.publisher = publisherIdentity(man._npmUser);
    facts.provenance = Boolean(man.dist?.attestations);
    facts.repository = repoUrl(man.repository) ?? facts.repository;
    facts.deprecated = man.deprecated;
    facts.description = man.description ?? p.description;
    const scripts = installScripts(man.scripts, man.gypfile);
    if (Object.keys(scripts).length) facts.installScripts = scripts;

    if (/-security$/.test(version) || /security holding package/i.test(man.description ?? p.description ?? "")) {
      findings.push(f("known-malware", "block", "npm replaced this package with a security holding package, which means the real one was removed as malicious"));
    }

    if (!isPrivate) {
      findings.push(...(await this.osvFindings("npm", ref.name, version, facts)));
      try {
        facts.weeklyDownloads = await weeklyDownloads(this.http, ref.name);
      } catch (err) {
        if (!(err instanceof NetworkError)) throw err;
      }
    }
    findings.push(...this.lookAlikeFindings("npm", ref.name, facts.weeklyDownloads, facts.created));

    const mult = ref.runNow ? 2 : 1;
    const now = this.now();
    if (facts.created && now - Date.parse(facts.created) < this.policy.newPackageDays * mult * DAY) {
      findings.push(f("new-package", "warn", `The package was first published ${ageText(facts.created, now)} (under ${this.policy.newPackageDays * mult} days)`, { created: facts.created }));
    }

    const order = versionsByTime(p);
    const idx = order.indexOf(version);
    const prev = idx > 0 ? order.slice(Math.max(0, idx - 20), idx) : [];
    const prevIds = new Set(prev.map((v) => publisherIdentity(p.versions[v]?._npmUser)).filter((x): x is string => Boolean(x)));
    facts.previousPublishers = [...prevIds];
    const versionAgeMs = facts.versionPublished ? now - Date.parse(facts.versionPublished) : Infinity;
    let publisherChanged = false;
    if (facts.publisher && prevIds.size && !prevIds.has(facts.publisher)) {
      publisherChanged = true;
      const recent = versionAgeMs < 90 * DAY;
      const prevList = [...prevIds].map((x) => x.replace(/^trusted:/, "trusted publishing via ")).join(", ");
      if (facts.publisher.startsWith("trusted:")) {
        findings.push(f("publisher-change", "info", `This version moved to trusted publishing from CI (earlier: ${prevList})`));
        publisherChanged = false;
      } else if ([...prevIds].every((x) => x.startsWith("trusted:"))) {
        findings.push(f("publisher-change", recent ? "warn" : "info", `Earlier versions were published by CI with trusted publishing, but this one was published by the npm user "${facts.publisher}"`, { publisher: facts.publisher, previous: [...prevIds] }, recent ? 40 : 0));
      } else {
        // A listed maintainer publishing for the first time is common; it stays a warning while a hijack would still be fresh.
        const listed = (facts.maintainers ?? []).includes(facts.publisher);
        const stillFresh = versionAgeMs < (listed ? 14 : 90) * DAY;
        findings.push(
          f(
            "publisher-change",
            stillFresh ? "warn" : "info",
            `Published by "${facts.publisher}"${listed ? " (a listed maintainer)" : ", who is not a listed maintainer and"} who did not publish any of the previous ${prev.length} versions (earlier: ${prevList})`,
            { publisher: facts.publisher, previous: [...prevIds], listedMaintainer: listed },
          ),
        );
      }
    }

    if (facts.versionPublished && versionAgeMs < this.policy.newVersionHours * mult * HOUR) {
      if (facts.provenance && !publisherChanged) {
        findings.push(f("new-version", "info", `This version was published ${ageText(facts.versionPublished, now)}, by CI with provenance from the same publisher as before`, { published: facts.versionPublished }, 5));
      } else {
        const notes = facts.repository && /github\.com/.test(facts.repository) ? `${facts.repository.replace(/\/$/, "")}/releases` : undefined;
        findings.push(
          f(
            "new-version",
            "warn",
            `This version was published ${ageText(facts.versionPublished, now)}, inside the ${this.policy.newVersionHours * mult} hour window when hijacked versions are usually still unnoticed${notes ? `. Release notes: ${notes}` : ""}`,
            { published: facts.versionPublished, ...(notes ? { releaseNotes: notes } : {}) },
          ),
        );
      }
    }

    const last3 = order.slice(Math.max(0, idx - 3), idx);
    if (!facts.provenance && last3.length === 3 && last3.every((v) => p.versions[v]?.dist?.attestations)) {
      const recent = versionAgeMs < 90 * DAY;
      findings.push(f("provenance-dropped", recent ? "warn" : "info", "The previous versions were published with provenance, but this one was not", undefined, recent ? 35 : 0));
    }

    let knownGood = false;
    if (facts.installScripts) {
      const known = knownInstallScripts().get(ref.name);
      knownGood = Boolean(known && facts.publisher && known.includes(facts.publisher));
      const list = Object.entries(facts.installScripts).map(([k, v]) => `${k}: ${v}`).join("; ");
      if (knownGood) findings.push(f("install-scripts", "info", `Has a known install script (${list}), on the built in list for this publisher`));
      else findings.push(f("install-scripts", "warn", `Runs code at install time (${list})`, { scripts: facts.installScripts }, 25));
    }

    if (facts.deprecated) findings.push(f("deprecated", "info", `Deprecated: ${facts.deprecated.slice(0, 200)}`));
    findings.push(...this.agentTextFindings([["README", p.readme], ["description", facts.description]], facts));

    const elevated = findings.some((x) => x.severity === "warn" && ["new-package", "new-version", "publisher-change", "provenance-dropped", "look-alike", "agent-instructions"].includes(x.check));
    const wantScan = this.policy.scanCode === "always" || this.deep || (this.policy.scanCode === "auto" && ((facts.installScripts && !knownGood) || elevated));
    if (this.policy.scanCode !== "never" && wantScan && !findings.some((x) => x.check === "known-malware")) {
      const scan = await scanNpmPackage(this.http, man as unknown as Parameters<typeof scanNpmPackage>[1], {
        deep: this.deep || elevated || this.policy.scanCode === "always",
        limits: { maxTarballBytes: this.policy.maxTarballBytes },
      });
      findings.push(...this.scanFindings(scan, facts));
    }

    if (facts.provenance) findings.push(f("trust-provenance", "trust", "Published with npm provenance (a signed record of the repo and build that made it)", undefined, -15));
    if (facts.repository && /github\.com|gitlab\.com|bitbucket\.org|codeberg\.org/.test(facts.repository)) findings.push(f("trust-repository", "trust", `Links to its source repository (${facts.repository})`, undefined, -5));
    if ((facts.weeklyDownloads ?? 0) >= 100_000) findings.push(f("trust-downloads", "trust", `Steady downloads (${facts.weeklyDownloads!.toLocaleString("en")} a week)`, undefined, -10));

    return this.finish({ ...base, version, findings, facts }, ref);
  }

  private async checkPyPI(ref: PackageRef, base: Omit<PackageResult, "verdict" | "score">): Promise<PackageResult> {
    const findings: Finding[] = [];
    const facts: PackageFacts = {};
    const name = normalizePyName(ref.name);
    const isPrivate = !isPublicPyPI(this.registry.pypiIndex) || this.policy.privatePackages.map(normalizePyName).includes(name);
    if (isPrivate) {
      findings.push(f("private-package", "info", "Private index or package: not sent to public services"));
      findings.push(f("could-not-check", "warn", `Packages from a private index (${this.registry.pypiIndex ?? "private"}) are not checked against public data`, { source: "private index" }));
      return this.finish({ ...base, name, findings, facts }, ref);
    }
    const answer = await getPyPI(this.http, name);
    if (answer.kind === "missing") {
      const near = suggestions("pypi", name);
      findings.push(f("not-found", "block", `No project named "${ref.name}" exists on PyPI. The name may be made up, and an attacker could register it later.${near.length ? ` Real projects with close names: ${near.join(", ")}.` : ""}`, { suggestions: near }));
      findings.push(...(await this.osvFindings("pypi", name, undefined, facts)));
      return this.finish({ ...base, name, findings, facts }, ref);
    }
    if (answer.kind === "denied") {
      findings.push(f("could-not-check", "warn", `PyPI answered HTTP ${answer.status}`, { source: "PyPI" }));
      return this.finish({ ...base, name, findings, facts }, ref);
    }
    const p: PyPIProject = answer.project;
    const live = Object.entries(p.releases).filter(([, files]) => files.length && !files.every((x) => x.yanked)).map(([v]) => v);
    const spec = ref.spec.trim();
    const version = spec ? pickPyVersion(live, spec) : p.latest && live.includes(p.latest) ? p.latest : pickPyVersion(live, "");
    const allTimes = Object.values(p.releases).flat().map((x) => x.upload_time_iso_8601).filter((x): x is string => Boolean(x)).sort();
    facts.created = allTimes[0];
    facts.latest = p.latest;
    facts.description = p.summary;
    facts.maintainers = [p.author, p.maintainer].filter((x): x is string => Boolean(x));
    const urls = Object.values(p.projectUrls ?? {}).concat(p.homePage ? [p.homePage] : []);
    facts.repository = urls.find((u) => /github\.com|gitlab\.com|bitbucket\.org|codeberg\.org/.test(u));
    if (!version) {
      findings.push(f("no-matching-version", "warn", `No released version matches "${spec}"`, { spec, latest: p.latest }));
      return this.finish({ ...base, name, findings, facts }, ref);
    }
    const files = p.releases[version] ?? [];
    facts.versionPublished = files.map((x) => x.upload_time_iso_8601).filter((x): x is string => Boolean(x)).sort()[0];

    findings.push(...(await this.osvFindings("pypi", name, version, facts)));
    try {
      facts.weeklyDownloads = await pypiWeeklyDownloads(this.http, name);
    } catch (err) {
      if (!(err instanceof NetworkError)) throw err;
    }
    findings.push(...this.lookAlikeFindings("pypi", name, facts.weeklyDownloads, facts.created));
    const mult = ref.runNow ? 2 : 1;
    const now = this.now();
    if (facts.created && now - Date.parse(facts.created) < this.policy.newPackageDays * mult * DAY) {
      findings.push(f("new-package", "warn", `The project was first published ${ageText(facts.created, now)} (under ${this.policy.newPackageDays * mult} days)`, { created: facts.created }));
    }
    if (facts.versionPublished && now - Date.parse(facts.versionPublished) < this.policy.newVersionHours * mult * HOUR) {
      findings.push(f("new-version", "warn", `This version was published ${ageText(facts.versionPublished, now)}, inside the ${this.policy.newVersionHours * mult} hour window when hijacked versions are usually still unnoticed`, { published: facts.versionPublished }));
    }
    const wheels = files.filter((x) => x.packagetype === "bdist_wheel");
    const sdist = files.find((x) => x.packagetype === "sdist");
    if (!wheels.length && sdist) {
      facts.installScripts = { "setup.py": `builds from ${sdist.filename}` };
      findings.push(f("install-scripts", "warn", "Only a source package is published, so pip runs its setup.py at install time", { file: sdist.filename }, 25));
      if (this.policy.scanCode !== "never" && !findings.some((x) => x.check === "known-malware")) {
        const scan = await scanPythonSdist(this.http, sdist.url, { limits: { maxTarballBytes: this.policy.maxTarballBytes } });
        findings.push(...this.scanFindings(scan, facts));
      }
    } else if (wheels.length && sdist && !wheels.some((w) => /-none-any\.whl$/.test(w.filename))) {
      findings.push(f("install-scripts", "info", "Has platform wheels only; on other platforms pip builds the source package and runs setup.py"));
    }
    findings.push(...this.agentTextFindings([["description", p.description], ["summary", p.summary]], facts));
    if (facts.repository) findings.push(f("trust-repository", "trust", `Links to its source repository (${facts.repository})`, undefined, -5));
    if ((facts.weeklyDownloads ?? 0) >= 100_000) findings.push(f("trust-downloads", "trust", `Steady downloads (${facts.weeklyDownloads!.toLocaleString("en")} a week)`, undefined, -10));
    return this.finish({ ...base, name, version, findings, facts }, ref);
  }

  /** Checks many packages with a small pool so public APIs are not flooded. */
  async checkAll(refs: PackageRef[], concurrency = 6): Promise<PackageResult[]> {
    const out: PackageResult[] = new Array(refs.length);
    let next = 0;
    const worker = async () => {
      while (next < refs.length) {
        const i = next++;
        out[i] = await this.check(refs[i]!);
      }
    };
    await Promise.all(Array.from({ length: Math.min(concurrency, refs.length) }, worker));
    return out;
  }
}

export type { Packument };
