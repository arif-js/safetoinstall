import semver from "semver";
import type { Ecosystem } from "../types.js";
import { Http } from "./http.js";
import { comparePy } from "../util/pep440.js";

interface OsvEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

export interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  database_specific?: { severity?: string };
  affected?: Array<{
    package?: { name?: string; ecosystem?: string };
    versions?: string[];
    ranges?: Array<{ type: string; events: OsvEvent[] }>;
  }>;
}

export function osvEcosystem(eco: Ecosystem): string {
  return eco === "npm" ? "npm" : "PyPI";
}

export async function queryOsv(http: Http, eco: Ecosystem, name: string): Promise<{ vulns: OsvVuln[]; stale?: boolean }> {
  const vulns: OsvVuln[] = [];
  let pageToken: string | undefined;
  let stale = false;
  for (let page = 0; page < 5; page++) {
    const body = JSON.stringify({ package: { name, ecosystem: osvEcosystem(eco) }, ...(pageToken ? { page_token: pageToken } : {}) });
    const res = await http.json<{ vulns?: OsvVuln[]; next_page_token?: string }>(
      { url: "https://api.osv.dev/v1/query", method: "POST", body, headers: { "content-type": "application/json" } },
      "OSV.dev",
      6 * 3_600_000,
    );
    if (res.stale) stale = true;
    vulns.push(...(res.data?.vulns ?? []));
    pageToken = res.data?.next_page_token;
    if (!pageToken) break;
  }
  return { vulns, stale };
}

export function isMalicious(v: OsvVuln): boolean {
  return v.id.startsWith("MAL-");
}

function cmp(eco: Ecosystem, a: string, b: string): number {
  if (eco === "npm") {
    const ca = semver.coerce(a, { includePrerelease: true })?.version ?? a;
    const cb = semver.coerce(b, { includePrerelease: true })?.version ?? b;
    if (semver.valid(a) && semver.valid(b)) return semver.compare(a, b);
    return semver.compare(ca, cb);
  }
  return comparePy(a, b);
}

/** True when the advisory covers this version. With no version, true when it covers every version. */
export function affects(v: OsvVuln, eco: Ecosystem, name: string, version: string | undefined): boolean {
  const want = name.toLowerCase();
  for (const a of v.affected ?? []) {
    if (a.package?.name && a.package.name.toLowerCase() !== want && !(eco === "pypi" && a.package.name.replace(/[-_.]+/g, "-").toLowerCase() === want.replace(/[-_.]+/g, "-"))) continue;
    const ranges = a.ranges ?? [];
    const allVersions = (!a.versions || a.versions.length === 0) && ranges.length === 0;
    if (allVersions) return true;
    if (version === undefined) {
      if (ranges.some((r) => r.events.some((e) => e.introduced === "0") && !r.events.some((e) => e.fixed || e.last_affected || e.limit))) return true;
      continue;
    }
    if (a.versions?.includes(version)) return true;
    for (const r of ranges) {
      if (r.type === "GIT") continue;
      let inRange = false;
      const events = [...r.events];
      for (const e of events) {
        if (e.introduced !== undefined) {
          if (e.introduced === "0" || cmp(eco, version, e.introduced) >= 0) inRange = true;
        } else if (e.fixed !== undefined) {
          if (cmp(eco, version, e.fixed) >= 0) inRange = false;
        } else if (e.last_affected !== undefined) {
          if (cmp(eco, version, e.last_affected) > 0) inRange = false;
        } else if (e.limit !== undefined) {
          if (cmp(eco, version, e.limit) >= 0) inRange = false;
        }
      }
      if (inRange) return true;
    }
  }
  return false;
}

export function advisorySeverity(v: OsvVuln): string | undefined {
  return v.database_specific?.severity?.toUpperCase();
}
