import type { Ecosystem } from "../types.js";
import { normalizePyName } from "../sources/pypi.js";

export interface LockEntry {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  /** Not from a registry (workspace link, git, file). */
  local?: boolean;
  dev?: boolean;
}

export type LockKind = "package-lock" | "pnpm-lock" | "yarn-lock" | "bun-lock" | "requirements" | "uv-lock" | "poetry-lock";

export const LOCKFILES: Array<[string, LockKind]> = [
  ["package-lock.json", "package-lock"],
  ["npm-shrinkwrap.json", "package-lock"],
  ["pnpm-lock.yaml", "pnpm-lock"],
  ["yarn.lock", "yarn-lock"],
  ["bun.lock", "bun-lock"],
  ["uv.lock", "uv-lock"],
  ["poetry.lock", "poetry-lock"],
  ["requirements.txt", "requirements"],
];

export function lockKindOf(path: string): LockKind | undefined {
  const file = path.split(/[\\/]/).pop() ?? path;
  const hit = LOCKFILES.find(([n]) => n === file);
  if (hit) return hit[1];
  if (/requirements.*\.txt$/.test(file)) return "requirements";
  return undefined;
}

function key(e: LockEntry): string {
  return `${e.ecosystem}:${e.name}`;
}

function parsePackageLock(text: string): LockEntry[] {
  const j = JSON.parse(text) as { packages?: Record<string, { version?: string; link?: boolean; resolved?: string; dev?: boolean; name?: string }>; dependencies?: Record<string, unknown> };
  const out: LockEntry[] = [];
  if (j.packages) {
    for (const [path, info] of Object.entries(j.packages)) {
      if (!path) continue;
      const idx = path.lastIndexOf("node_modules/");
      if (idx < 0) continue;
      const name = info.name ?? path.slice(idx + "node_modules/".length);
      if (!info.version) continue;
      const local = Boolean(info.link) || (info.resolved !== undefined && !/^https?:\/\//.test(info.resolved));
      out.push({ ecosystem: "npm", name, version: info.version, ...(local ? { local } : {}), ...(info.dev ? { dev: true } : {}) });
    }
    return out;
  }
  const walk = (deps: Record<string, unknown> | undefined) => {
    for (const [name, raw] of Object.entries(deps ?? {})) {
      const d = raw as { version?: string; dependencies?: Record<string, unknown>; dev?: boolean };
      if (d.version) out.push({ ecosystem: "npm", name, version: d.version.replace(/^npm:.*@/, ""), ...(/^(file:|git|link:)/.test(d.version) ? { local: true } : {}) });
      walk(d.dependencies);
    }
  };
  walk(j.dependencies);
  return out;
}

function parsePnpmLock(text: string): LockEntry[] {
  const out: LockEntry[] = [];
  let section = "";
  for (const line of text.split(/\r?\n/)) {
    const top = /^([a-zA-Z]+):\s*$/.exec(line);
    if (top) {
      section = top[1]!;
      continue;
    }
    if (section !== "packages") continue;
    const m = /^ {2}['"]?\/?((?:@[^/@'"]+\/)?[^@/'"(\s]+)[@/]([^'"(:\s]+)(?:\([^:]*\))?['"]?:\s*$/.exec(line);
    if (m) out.push({ ecosystem: "npm", name: m[1]!, version: m[2]! });
  }
  return out;
}

function parseYarnLock(text: string): LockEntry[] {
  const out: LockEntry[] = [];
  let names: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (/^\S.*:\s*$/.test(line) && !line.startsWith("#") && !line.startsWith("__metadata")) {
      names = line
        .replace(/:\s*$/, "")
        .split(/,\s*/)
        .map((s) => s.replace(/^"|"$/g, ""))
        .map((s) => {
          const at = s.indexOf("@", s.startsWith("@") ? 1 : 0);
          return at > 0 ? s.slice(0, at) : s;
        });
      continue;
    }
    const v = /^ {2}version:?\s+"?([^"\s]+)"?/.exec(line);
    if (v && names.length) {
      const res = names[0]!;
      out.push({ ecosystem: "npm", name: res, version: v[1]! });
      names = [];
    }
    const r = /^ {2}resolution:?\s+"?([^"\s]+)"?/.exec(line);
    if (r && /@(workspace|link|portal|file|patch):/.test(r[1]!)) {
      const last = out[out.length - 1];
      if (last) last.local = true;
    }
  }
  return out;
}

function parseBunLock(text: string): LockEntry[] {
  // bun.lock is JSON with trailing commas
  const j = JSON.parse(text.replace(/,(\s*[}\]])/g, "$1")) as { packages?: Record<string, unknown[]> };
  const out: LockEntry[] = [];
  for (const val of Object.values(j.packages ?? {})) {
    const id = Array.isArray(val) ? String(val[0] ?? "") : "";
    const at = id.lastIndexOf("@");
    if (at <= 0) continue;
    const name = id.slice(0, at);
    const version = id.slice(at + 1);
    out.push({ ecosystem: "npm", name, version, ...(/^(workspace|file|link|git|github):/.test(version) ? { local: true } : {}) });
  }
  return out;
}

function parseRequirements(text: string): LockEntry[] {
  const out: LockEntry[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, "").replace(/\\$/, "").trim();
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s;,]+)/.exec(line);
    if (m) out.push({ ecosystem: "pypi", name: normalizePyName(m[1]!), version: m[3]! });
  }
  return out;
}

function parseTomlPackages(text: string): LockEntry[] {
  const out: LockEntry[] = [];
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = /^name\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    if (!name || !version) continue;
    const local = /^source\s*=\s*\{\s*(editable|virtual|path|directory|git)\s*=/m.test(block) || /^\[package\.source\][\s\S]*?type\s*=\s*"(directory|git|file)"/m.test(block);
    out.push({ ecosystem: "pypi", name: normalizePyName(name), version, ...(local ? { local } : {}) });
  }
  return out;
}

export function parseLockfile(kind: LockKind, text: string): LockEntry[] {
  switch (kind) {
    case "package-lock":
      return parsePackageLock(text);
    case "pnpm-lock":
      return parsePnpmLock(text);
    case "yarn-lock":
      return parseYarnLock(text);
    case "bun-lock":
      return parseBunLock(text);
    case "requirements":
      return parseRequirements(text);
    case "uv-lock":
    case "poetry-lock":
      return parseTomlPackages(text);
  }
}

export interface LockChange {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  previous?: string;
  change: "added" | "changed";
}

/** Packages that are new, or at a new version, in `after` compared to `before`. Local links are skipped. */
export function diffLock(before: LockEntry[], after: LockEntry[]): LockChange[] {
  const old = new Map<string, Set<string>>();
  for (const e of before) {
    const k = key(e);
    if (!old.has(k)) old.set(k, new Set());
    old.get(k)!.add(e.version);
  }
  const out = new Map<string, LockChange>();
  for (const e of after) {
    if (e.local) continue;
    const prev = old.get(key(e));
    if (prev?.has(e.version)) continue;
    const id = `${key(e)}@${e.version}`;
    if (out.has(id)) continue;
    out.set(id, { ecosystem: e.ecosystem, name: e.name, version: e.version, ...(prev ? { previous: [...prev].join(", ") } : {}), change: prev ? "changed" : "added" });
  }
  return [...out.values()];
}
