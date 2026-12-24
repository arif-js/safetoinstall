import { gzipSync } from "node:zlib";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Fetcher, HttpRequest, HttpResponse } from "../../src/sources/http.js";
import { packumentUrl, PUBLIC_NPM_REGISTRY, type Packument } from "../../src/sources/npm.js";
import type { OsvVuln } from "../../src/sources/osv.js";
import { normalizePyName } from "../../src/sources/pypi.js";
import { Guard, type GuardOptions } from "../../src/guard.js";
import { DEFAULT_POLICY, type Policy } from "../../src/engine/policy.js";

export const NOW = Date.parse("2026-12-24T06:00:00Z");
export const iso = (msAgo: number) => new Date(NOW - msAgo).toISOString();
export const HOUR = 3_600_000;
export const DAY = 24 * HOUR;

const HERE = fileURLToPath(new URL(".", import.meta.url));
const json = (status: number, body: unknown): HttpResponse => ({ status, headers: { "content-type": "application/json" }, body: Buffer.from(JSON.stringify(body)) });

/** A fake network with recorded and hand made answers. Unknown URLs fail like a dropped connection. */
export class FakeNet {
  private readonly routes = new Map<string, () => HttpResponse>();
  private readonly osvAnswers = new Map<string, OsvVuln[]>();
  readonly calls: HttpRequest[] = [];
  readonly missing: string[] = [];
  /** When true, every request fails, like having no internet. */
  down = false;
  osvDown = false;

  packument(p: Packument, registry = PUBLIC_NPM_REGISTRY): this {
    this.routes.set(packumentUrl(p.name, registry), () => json(200, p));
    return this;
  }

  recorded(name: string): this {
    const p = JSON.parse(readFileSync(join(HERE, "..", "fixtures", "registry", `${name.replace("/", "__")}.json`), "utf8")) as Packument;
    return this.packument(p);
  }

  missingPackage(name: string, registry = PUBLIC_NPM_REGISTRY): this {
    this.routes.set(packumentUrl(name, registry), () => json(404, { error: "Not found" }));
    return this;
  }

  status(url: string, status: number): this {
    this.routes.set(url, () => json(status, { error: "status" }));
    return this;
  }

  osv(ecosystem: "npm" | "PyPI", name: string, vulns: OsvVuln[]): this {
    this.osvAnswers.set(`${ecosystem}:${name}`, vulns);
    return this;
  }

  downloads(name: string, weekly: number): this {
    this.routes.set(`https://api.npmjs.org/downloads/point/last-week/${name}`, () => json(200, { downloads: weekly, package: name }));
    return this;
  }

  pypiDownloads(name: string, weekly: number): this {
    this.routes.set(`https://pypistats.org/api/packages/${normalizePyName(name)}/recent`, () => json(200, { data: { last_week: weekly } }));
    return this;
  }

  pypi(raw: { info: Record<string, unknown>; releases: Record<string, unknown[]> }): this {
    this.routes.set(`https://pypi.org/pypi/${normalizePyName(String(raw.info.name))}/json`, () => json(200, raw));
    return this;
  }

  missingPyPI(name: string): this {
    this.routes.set(`https://pypi.org/pypi/${normalizePyName(name)}/json`, () => json(404, { message: "Not Found" }));
    return this;
  }

  file(url: string, body: Buffer): this {
    this.routes.set(url, () => ({ status: 200, headers: { "content-length": String(body.length) }, body }));
    return this;
  }

  readonly fetcher: Fetcher = async (req) => {
    this.calls.push(req);
    if (this.down) throw new Error("getaddrinfo ENOTFOUND (no internet)");
    if (req.url === "https://api.osv.dev/v1/query") {
      if (this.osvDown) throw new Error("connect ECONNREFUSED");
      const q = JSON.parse(req.body ?? "{}") as { package?: { name?: string; ecosystem?: string } };
      return json(200, { vulns: this.osvAnswers.get(`${q.package?.ecosystem}:${q.package?.name}`) ?? [] });
    }
    const route = this.routes.get(req.url);
    if (route) {
      const res = route();
      if (req.maxBytes && res.body.length > req.maxBytes) {
        const { TooLargeError } = await import("../../src/sources/http.js");
        throw new TooLargeError("over cap", req.maxBytes);
      }
      return res;
    }
    this.missing.push(req.url);
    if (/api\.npmjs\.org|pypistats\.org/.test(req.url)) return json(503, { error: "unavailable in tests" });
    throw new Error(`no fixture for ${req.url}`);
  };

  urlsCalled(): string[] {
    return this.calls.map((c) => `${c.method ?? "GET"} ${c.url}${c.body ? ` ${c.body}` : ""}`);
  }
}

export function tempDir(prefix = "ig-test-"): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

export function makeGuard(net: FakeNet, opts: Omit<Partial<GuardOptions>, "policy"> & { policy?: Partial<Policy> } = {}): Guard {
  const { policy, ...rest } = opts;
  return new Guard({
    cwd: rest.cwd ?? tempDir(),
    env: {},
    home: tempDir("ig-home-"),
    fetcher: net.fetcher,
    cacheDir: rest.cacheDir === undefined ? tempDir("ig-cache-") : rest.cacheDir,
    now: () => NOW,
    retries: 0,
    policy: { ...DEFAULT_POLICY, ...policy },
    ...rest,
  });
}

export interface VersionSpec {
  version: string;
  ago: number;
  publisher?: string;
  trusted?: boolean;
  provenance?: boolean;
  scripts?: Record<string, string>;
  deprecated?: string;
  main?: string;
  unpackedSize?: number;
  fileCount?: number;
}

/** Builds a packument in the registry's own shape. */
export function makePackument(name: string, versions: VersionSpec[], extra: Partial<Packument> & { createdAgo?: number; latest?: string; tags?: Record<string, string> } = {}): Packument {
  const time: Record<string, string> = {};
  const vs: Packument["versions"] = {};
  for (const v of versions) {
    time[v.version] = iso(v.ago);
    vs[v.version] = {
      name,
      version: v.version,
      description: extra.description ?? `${name} package`,
      ...(v.scripts ? { scripts: v.scripts } : {}),
      ...(v.deprecated ? { deprecated: v.deprecated } : {}),
      main: v.main ?? "index.js",
      repository: { url: `git+https://github.com/example/${name.replace("@", "").replace("/", "-")}.git` },
      _npmUser: v.trusted ? { name: "GitHub Actions", email: "npm-oidc-no-reply@github.com", trustedPublisher: { id: "github", oidcConfigId: "oidc:1" } } : { name: v.publisher ?? "alice", email: "a@example.com" },
      dist: {
        tarball: `https://registry.npmjs.org/${name}/-/${name.split("/").pop()}-${v.version}.tgz`,
        unpackedSize: v.unpackedSize ?? 12_000,
        fileCount: v.fileCount ?? 5,
        ...(v.provenance ? { attestations: { url: `https://registry.npmjs.org/-/npm/v1/attestations/${name}@${v.version}`, provenance: { predicateType: "https://slsa.dev/provenance/v1" } } } : {}),
      },
    };
  }
  const sorted = [...versions].sort((a, b) => b.ago - a.ago);
  time.created = iso(extra.createdAgo ?? sorted[0]!.ago);
  time.modified = iso(0);
  const latest = extra.latest ?? [...versions].sort((a, b) => a.ago - b.ago)[0]!.version;
  const { createdAgo: _c, latest: _l, tags, ...rest } = extra;
  return { name, "dist-tags": { latest, ...(tags ?? {}) }, time, versions: vs, maintainers: [{ name: "alice" }], description: `${name} package`, readme: `# ${name}\n\nA package.`, repository: { url: `git+https://github.com/example/${name}.git` }, ...rest };
}

/** Writes a tar.gz in memory. Files are never written to disk or run. */
export function makeTgz(files: Record<string, string | Buffer>, root = "package"): Buffer {
  const blocks: Buffer[] = [];
  for (const [path, content] of Object.entries(files)) {
    const body = Buffer.isBuffer(content) ? content : Buffer.from(content);
    const header = Buffer.alloc(512);
    header.write(`${root}/${path}`.slice(0, 99), 0);
    header.write("0000644\0", 100);
    header.write("0000000\0", 108);
    header.write("0000000\0", 116);
    header.write(body.length.toString(8).padStart(11, "0") + "\0", 124);
    header.write("00000000000\0", 136);
    header.write("        ", 148);
    header.write("0", 156);
    header.write("ustar\0", 257);
    header.write("00", 263);
    let sum = 0;
    for (const b of header) sum += b;
    header.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
    blocks.push(header, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

export function attackFixture(name: string): string {
  return readFileSync(join(HERE, "..", "fixtures", "attacks", name), "utf8");
}

export function recordedNames(): string[] {
  return readdirSync(join(HERE, "..", "fixtures", "registry")).filter((f) => f.endsWith(".json") && !f.startsWith("_")).map((f) => f.replace(".json", "").replace("__", "/"));
}
