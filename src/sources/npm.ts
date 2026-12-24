import { Http } from "./http.js";

export const PUBLIC_NPM_REGISTRY = "https://registry.npmjs.org/";

export interface NpmUser {
  name?: string;
  email?: string;
  trustedPublisher?: { id?: string; oidcConfigId?: string };
}

export interface NpmVersion {
  name: string;
  version: string;
  description?: string;
  scripts?: Record<string, string>;
  gypfile?: boolean;
  main?: string;
  bin?: string | Record<string, string>;
  exports?: unknown;
  deprecated?: string;
  repository?: string | { url?: string };
  _npmUser?: NpmUser;
  dist?: { tarball?: string; unpackedSize?: number; fileCount?: number; attestations?: { url?: string; provenance?: unknown } };
}

export interface Packument {
  name: string;
  "dist-tags": Record<string, string>;
  time: Record<string, string>;
  versions: Record<string, NpmVersion>;
  maintainers?: Array<{ name?: string }>;
  description?: string;
  readme?: string;
  repository?: string | { url?: string };
}

const KEEP_VERSION_FIELDS = ["name", "version", "description", "scripts", "gypfile", "main", "bin", "exports", "deprecated", "repository", "_npmUser"] as const;

/** Keeps only what the checks read, so the disk cache stays small. */
export function trimPackument(raw: unknown): Packument {
  const d = (raw ?? {}) as Record<string, unknown>;
  const versionsIn = (d.versions ?? {}) as Record<string, Record<string, unknown>>;
  const versions: Record<string, NpmVersion> = {};
  for (const [v, m] of Object.entries(versionsIn)) {
    const out: Record<string, unknown> = {};
    for (const k of KEEP_VERSION_FIELDS) if (m[k] !== undefined) out[k] = m[k];
    const dist = (m.dist ?? {}) as Record<string, unknown>;
    out.dist = { tarball: dist.tarball, unpackedSize: dist.unpackedSize, fileCount: dist.fileCount, attestations: dist.attestations };
    versions[v] = out as unknown as NpmVersion;
  }
  const readme = typeof d.readme === "string" ? d.readme.slice(0, 40_000) : undefined;
  return {
    name: String(d.name ?? ""),
    "dist-tags": (d["dist-tags"] ?? {}) as Record<string, string>,
    time: (d.time ?? {}) as Record<string, string>,
    versions,
    maintainers: Array.isArray(d.maintainers) ? (d.maintainers as Array<{ name?: string }>).map((m) => ({ name: m.name })) : undefined,
    description: typeof d.description === "string" ? d.description : undefined,
    readme,
    repository: d.repository as Packument["repository"],
  };
}

export function packumentUrl(name: string, registry: string): string {
  const base = registry.endsWith("/") ? registry : registry + "/";
  return base + (name.startsWith("@") ? "@" + encodeURIComponent(name.slice(1)) : encodeURIComponent(name));
}

export type PackumentAnswer = { kind: "found"; packument: Packument; stale?: boolean } | { kind: "missing" } | { kind: "denied"; status: number };

export async function getPackument(http: Http, name: string, registry = PUBLIC_NPM_REGISTRY): Promise<PackumentAnswer> {
  const res = await http.json<Packument>({ url: packumentUrl(name, registry) }, registry === PUBLIC_NPM_REGISTRY ? "the npm registry" : `the registry ${registry}`, 10 * 60_000, trimPackument);
  if (res.status === 404) return { kind: "missing" };
  if (res.status === 401 || res.status === 403) return { kind: "denied", status: res.status };
  if (!res.data) return { kind: "denied", status: res.status };
  return { kind: "found", packument: res.data, stale: res.stale };
}

export function publisherIdentity(user: NpmUser | undefined): string | undefined {
  if (!user) return undefined;
  if (user.trustedPublisher?.id) return `trusted:${user.trustedPublisher.id}`;
  return user.name;
}

export function repoUrl(repo: string | { url?: string } | undefined): string | undefined {
  const raw = typeof repo === "string" ? repo : repo?.url;
  if (!raw) return undefined;
  return raw.replace(/^git\+/, "").replace(/\.git$/, "").replace(/^git:\/\//, "https://").replace(/^ssh:\/\/git@/, "https://");
}

export async function weeklyDownloads(http: Http, name: string): Promise<number | undefined> {
  const res = await http.json<{ downloads?: number }>({ url: `https://api.npmjs.org/downloads/point/last-week/${name}` }, "the npm downloads API", 12 * 3_600_000);
  if (res.status === 404) return 0;
  return typeof res.data?.downloads === "number" ? res.data.downloads : undefined;
}
