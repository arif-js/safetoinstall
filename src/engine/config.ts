import { existsSync, readFileSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { PUBLIC_NPM_REGISTRY } from "../sources/npm.js";

export interface RegistryConfig {
  defaultRegistry: string;
  scoped: Record<string, string>;
  pypiIndex?: string;
  extraIndexes: string[];
}

function parseIni(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith("#") || t.startsWith(";") || t.startsWith("[")) continue;
    const eq = t.indexOf("=");
    if (eq < 0) continue;
    out[t.slice(0, eq).trim()] = t.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
  }
  return out;
}

function withSlash(u: string): string {
  return u.endsWith("/") ? u : u + "/";
}

/** Reads registry settings only. Auth tokens stay with the package manager and are never read. */
export function loadRegistryConfig(cwd: string, env: NodeJS.ProcessEnv = process.env, home = homedir()): RegistryConfig {
  const cfg: RegistryConfig = { defaultRegistry: PUBLIC_NPM_REGISTRY, scoped: {}, extraIndexes: [] };
  const npmrcs = [join(home, ".npmrc")];
  let dir = resolve(cwd);
  const chain: string[] = [];
  for (let i = 0; i < 40; i++) {
    chain.push(join(dir, ".npmrc"));
    if (existsSync(join(dir, ".git"))) break;
    const up = dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  npmrcs.push(...chain.reverse());
  for (const file of npmrcs) {
    if (!existsSync(file)) continue;
    const kv = parseIni(readFileSync(file, "utf8"));
    for (const [k, v] of Object.entries(kv)) {
      if (k === "registry") cfg.defaultRegistry = withSlash(v);
      const m = /^(@[^:]+):registry$/.exec(k);
      if (m) cfg.scoped[m[1]!] = withSlash(v);
    }
  }
  if (env.npm_config_registry) cfg.defaultRegistry = withSlash(env.npm_config_registry);
  const pipConfs = [join(home, ".config", "pip", "pip.conf"), join(home, ".pip", "pip.conf"), join(cwd, "pip.conf")];
  for (const file of pipConfs) {
    if (!existsSync(file)) continue;
    const kv = parseIni(readFileSync(file, "utf8"));
    if (kv["index-url"]) cfg.pypiIndex = kv["index-url"];
    if (kv["extra-index-url"]) cfg.extraIndexes.push(...kv["extra-index-url"].split(/\s+/).filter(Boolean));
  }
  if (env.PIP_INDEX_URL) cfg.pypiIndex = env.PIP_INDEX_URL;
  if (env.UV_INDEX_URL) cfg.pypiIndex = env.UV_INDEX_URL;
  if (env.PIP_EXTRA_INDEX_URL) cfg.extraIndexes.push(...env.PIP_EXTRA_INDEX_URL.split(/\s+/).filter(Boolean));
  return cfg;
}

export function registryFor(cfg: RegistryConfig, name: string): string {
  if (name.startsWith("@")) {
    const scope = name.split("/")[0]!;
    if (cfg.scoped[scope]) return cfg.scoped[scope]!;
  }
  return cfg.defaultRegistry;
}

export function isPublicNpmRegistry(url: string): boolean {
  return /^https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\/?$/.test(url) || url === "https://registry.npmmirror.com/";
}

export function isPublicPyPI(url: string | undefined): boolean {
  return !url || /^https:\/\/pypi\.org\/(simple|pypi)?\/?$/.test(url) || url === "https://pypi.python.org/simple/";
}

/** Names of the workspace packages in the repo at cwd (npm, yarn, pnpm and bun workspaces). */
export function workspacePackageNames(cwd: string): Set<string> {
  const names = new Set<string>();
  let root = resolve(cwd);
  for (let i = 0; i < 40; i++) {
    if (existsSync(join(root, "package.json")) || existsSync(join(root, "pnpm-workspace.yaml"))) {
      try {
        const pkg = existsSync(join(root, "package.json")) ? JSON.parse(readFileSync(join(root, "package.json"), "utf8")) : {};
        const ws: string[] = Array.isArray(pkg.workspaces) ? pkg.workspaces : Array.isArray(pkg.workspaces?.packages) ? pkg.workspaces.packages : [];
        if (existsSync(join(root, "pnpm-workspace.yaml"))) {
          const y = readFileSync(join(root, "pnpm-workspace.yaml"), "utf8");
          for (const m of y.matchAll(/^\s*-\s*['"]?([^'"\n]+)['"]?\s*$/gm)) ws.push(m[1]!);
        }
        if (ws.length) {
          if (pkg.name) names.add(pkg.name);
          for (const pattern of ws) collectWorkspace(root, pattern, names);
          return names;
        }
      } catch {
        // unreadable package.json: no workspaces
      }
    }
    if (existsSync(join(root, ".git"))) break;
    const up = dirname(root);
    if (up === root) break;
    root = up;
  }
  return names;
}

function collectWorkspace(root: string, pattern: string, names: Set<string>): void {
  if (pattern.startsWith("!")) return;
  const clean = pattern.replace(/\/\*\*?$/, "");
  const base = join(root, clean);
  const dirs: string[] = [];
  if (pattern.endsWith("*")) {
    try {
      for (const entry of readdirSafe(base)) dirs.push(join(base, entry));
    } catch {
      return;
    }
  } else dirs.push(base);
  for (const d of dirs) {
    try {
      const p = JSON.parse(readFileSync(join(d, "package.json"), "utf8"));
      if (typeof p.name === "string") names.add(p.name);
    } catch {
      // not a package folder
    }
  }
}

function readdirSafe(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name);
}
