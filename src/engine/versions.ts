import semver from "semver";
import type { Packument } from "../sources/npm.js";

/** Picks the version npm would install for a spec: dist tag, exact version, or range. */
export function pickNpmVersion(p: Packument, spec: string): string | undefined {
  const tags = p["dist-tags"] ?? {};
  const versions = Object.keys(p.versions ?? {});
  const s = spec.trim();
  if (!s || s === "*" || s === "x" || s === "latest") return tags.latest ?? semver.maxSatisfying(versions, "*") ?? undefined;
  if (tags[s]) return tags[s];
  const exact = semver.valid(s, { loose: true });
  if (exact) return versions.includes(exact) ? exact : versions.includes(s) ? s : undefined;
  const range = semver.validRange(s, { loose: true });
  if (!range) return undefined;
  const latest = tags.latest;
  if (latest && semver.satisfies(latest, range, { loose: true })) return latest;
  const live = versions.filter((v) => !p.versions[v]?.deprecated);
  return semver.maxSatisfying(live, range, { loose: true }) ?? semver.maxSatisfying(versions, range, { loose: true }) ?? undefined;
}

/** Versions in publish order. */
export function versionsByTime(p: Packument): string[] {
  return Object.keys(p.versions)
    .filter((v) => p.time?.[v])
    .sort((a, b) => Date.parse(p.time[a]!) - Date.parse(p.time[b]!));
}
