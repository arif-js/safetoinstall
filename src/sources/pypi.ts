import { Http } from "./http.js";

export interface PyPIFile {
  packagetype: string;
  filename: string;
  url: string;
  size?: number;
  upload_time_iso_8601?: string;
  yanked?: boolean;
}

export interface PyPIProject {
  name: string;
  latest: string;
  summary?: string;
  description?: string;
  author?: string;
  maintainer?: string;
  projectUrls?: Record<string, string>;
  homePage?: string;
  releases: Record<string, PyPIFile[]>;
}

/** PEP 503 name normalization: my_pkg, my-pkg and My.Pkg are one name. */
export function normalizePyName(name: string): string {
  return name.replace(/[-_.]+/g, "-").toLowerCase();
}

export function trimPyPI(raw: unknown): PyPIProject {
  const d = (raw ?? {}) as { info?: Record<string, unknown>; releases?: Record<string, Array<Record<string, unknown>>> };
  const info = d.info ?? {};
  const releases: Record<string, PyPIFile[]> = {};
  for (const [v, files] of Object.entries(d.releases ?? {})) {
    releases[v] = (files ?? []).map((f) => ({
      packagetype: String(f.packagetype ?? ""),
      filename: String(f.filename ?? ""),
      url: String(f.url ?? ""),
      size: typeof f.size === "number" ? f.size : undefined,
      upload_time_iso_8601: typeof f.upload_time_iso_8601 === "string" ? f.upload_time_iso_8601 : undefined,
      yanked: Boolean(f.yanked),
    }));
  }
  return {
    name: String(info.name ?? ""),
    latest: String(info.version ?? ""),
    summary: typeof info.summary === "string" ? info.summary : undefined,
    description: typeof info.description === "string" ? info.description.slice(0, 40_000) : undefined,
    author: typeof info.author === "string" ? info.author : undefined,
    maintainer: typeof info.maintainer === "string" ? info.maintainer : undefined,
    projectUrls: (info.project_urls ?? undefined) as Record<string, string> | undefined,
    homePage: typeof info.home_page === "string" ? info.home_page : undefined,
    releases,
  };
}

export type PyPIAnswer = { kind: "found"; project: PyPIProject; stale?: boolean } | { kind: "missing" } | { kind: "denied"; status: number };

export async function getPyPI(http: Http, name: string, index = "https://pypi.org/"): Promise<PyPIAnswer> {
  const base = index.endsWith("/") ? index : index + "/";
  const res = await http.json<PyPIProject>({ url: `${base}pypi/${encodeURIComponent(normalizePyName(name))}/json` }, "PyPI", 10 * 60_000, trimPyPI);
  if (res.status === 404) return { kind: "missing" };
  if (!res.data) return { kind: "denied", status: res.status };
  return { kind: "found", project: res.data, stale: res.stale };
}

export async function pypiWeeklyDownloads(http: Http, name: string): Promise<number | undefined> {
  const res = await http.json<{ data?: { last_week?: number } }>({ url: `https://pypistats.org/api/packages/${normalizePyName(name)}/recent` }, "pypistats", 12 * 3_600_000);
  if (res.status === 404) return 0;
  return typeof res.data?.data?.last_week === "number" ? res.data.data.last_week : undefined;
}
