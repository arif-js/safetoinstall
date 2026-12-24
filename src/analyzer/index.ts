import { posix } from "node:path";
import { Http, TooLargeError } from "../sources/http.js";
import { readTgz, ArchiveLimitError, type TarFile } from "./tar.js";
import { scanJs, scanPython, scanShell, type PatternHit } from "./rules.js";

export interface ScanLimits {
  maxTarballBytes: number;
  maxUnpackedBytes: number;
  maxFiles: number;
}

export const DEFAULT_SCAN_LIMITS: ScanLimits = {
  maxTarballBytes: 25 * 1024 * 1024,
  maxUnpackedBytes: 200 * 1024 * 1024,
  maxFiles: 20_000,
};

export interface ScanResult {
  hits: PatternHit[];
  scannedFiles: string[];
  /** Set when the scan stopped early. */
  stopped?: string;
}

const LIFECYCLE = ["preinstall", "install", "postinstall"] as const;
const TEXT_FILE = /\.(c?js|mjs|sh|py|json)$|(^|\/)[^./]+$/;

export function installScripts(scripts: Record<string, string> | undefined, gypfile?: boolean): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of LIFECYCLE) if (scripts?.[k]) out[k] = scripts[k]!;
  if (gypfile && !out.install && !out.preinstall) out.install = "node-gyp rebuild";
  return out;
}

class Pkg {
  readonly byPath = new Map<string, TarFile>();
  constructor(
    files: TarFile[],
    readonly root: string,
  ) {
    for (const f of files) this.byPath.set(f.path, f);
  }

  get(rel: string): TarFile | undefined {
    const clean = posix.normalize(rel).replace(/^\.\//, "").replace(/^\/+/, "");
    if (clean.startsWith("..")) return undefined;
    const base = `${this.root}/${clean}`.replace(/\/+$/, "");
    for (const cand of [base, `${base}.js`, `${base}.cjs`, `${base}.mjs`, `${base}/index.js`, `${base}/index.cjs`, `${base}/index.mjs`]) {
      const f = this.byPath.get(cand);
      if (f) return f;
    }
    return undefined;
  }
}

function splitCommand(cmd: string): string[] {
  return cmd.split(/\s*(?:&&|\|\||;)\s*/).map((s) => s.trim()).filter(Boolean);
}

function unquote(s: string): string {
  return s.replace(/^['"]|['"]$/g, "");
}

function inlineNodeCode(segment: string): string | undefined {
  const m = /\bnode\s+(?:-e|--eval|-p|--print)\s+(["'])([\s\S]*)\1/.exec(segment);
  return m?.[2]?.replace(/\\"/g, '"').replace(/\\'/g, "'");
}

function relativeRequires(code: string): string[] {
  const out: string[] = [];
  for (const m of code.matchAll(/(?:require\(|import\(|from\s+|import\s+)\s*['"](\.{1,2}\/[^'"]+)['"]/g)) out.push(m[1]!);
  return out;
}

function scanJsFile(pkg: Pkg, file: TarFile, installPath: boolean, seen: Set<string>, depth: number, out: ScanResult): void {
  if (seen.has(file.path)) return;
  seen.add(file.path);
  const code = file.data.toString("utf8");
  const rel = file.path.slice(pkg.root.length + 1);
  out.scannedFiles.push(rel);
  if (/^#!.*\b(ba|z|da)?sh\b/.test(code) || rel.endsWith(".sh")) {
    out.hits.push(...scanShell(code, rel, { installPath }).map((h) => ({ ...h, installPath })));
    return;
  }
  out.hits.push(...scanJs(code, rel, { installPath }).map((h) => ({ ...h, installPath })));
  if (depth <= 0) return;
  const dir = posix.dirname(rel);
  for (const r of relativeRequires(code)) {
    const f = pkg.get(posix.join(dir, r));
    if (f) scanJsFile(pkg, f, installPath, seen, depth - 1, out);
  }
}

function scanInstallCommand(pkg: Pkg, label: string, cmd: string, seen: Set<string>, out: ScanResult): void {
  out.hits.push(...scanShell(cmd, `scripts.${label}`, { installPath: true }).map((h) => ({ ...h, installPath: true })));
  for (const segment of splitCommand(cmd)) {
    const inline = inlineNodeCode(segment);
    if (inline !== undefined) {
      out.hits.push(...scanJs(inline, `scripts.${label}`, { installPath: true }).map((h) => ({ ...h, installPath: true })));
      for (const r of relativeRequires(inline)) {
        const f = pkg.get(r);
        if (f) scanJsFile(pkg, f, true, seen, 2, out);
      }
      continue;
    }
    const words = segment.split(/\s+/).map(unquote);
    const runner = words[0] ?? "";
    let target: string | undefined;
    if (/(^|\/)node$|\$npm_node_execpath|^tsx$|^ts-node$/.test(runner)) target = words.slice(1).find((w) => !w.startsWith("-"));
    else if (/^(ba|z|da)?sh$/.test(runner)) target = words.slice(1).find((w) => !w.startsWith("-"));
    else if (/^\.\/|\.(c?js|mjs|sh)$/.test(runner)) target = runner;
    else if (/^python3?$/.test(runner)) target = words.slice(1).find((w) => !w.startsWith("-"));
    if (!target) continue;
    const f = pkg.get(target);
    if (!f) continue;
    if (f.path.endsWith(".py")) {
      seen.add(f.path);
      out.scannedFiles.push(f.path.slice(pkg.root.length + 1));
      out.hits.push(...scanPython(f.data.toString("utf8"), f.path.slice(pkg.root.length + 1), { installPath: true }).map((h) => ({ ...h, installPath: true })));
    } else scanJsFile(pkg, f, true, seen, 2, out);
  }
}

function entryFiles(manifest: Record<string, unknown>): string[] {
  const out: string[] = [];
  if (typeof manifest.main === "string") out.push(manifest.main);
  else out.push("index.js");
  const bin = manifest.bin;
  if (typeof bin === "string") out.push(bin);
  else if (bin && typeof bin === "object") out.push(...Object.values(bin as Record<string, string>).filter((v) => typeof v === "string"));
  const exp = manifest.exports;
  const first = (v: unknown): string | undefined => {
    if (typeof v === "string") return v;
    if (v && typeof v === "object") {
      const o = v as Record<string, unknown>;
      for (const k of [".", "node", "require", "import", "default"]) if (k in o) return first(o[k]);
    }
    return undefined;
  };
  const e = first(exp);
  if (e) out.push(e);
  return [...new Set(out)];
}

async function download(http: Http, url: string, limits: ScanLimits, source: string): Promise<{ gz?: Buffer; stopped?: string }> {
  try {
    const res = await http.bytes(url, source, limits.maxTarballBytes);
    if (res.status !== 200) return { stopped: `the package file could not be downloaded (HTTP ${res.status})` };
    return { gz: res.body };
  } catch (err) {
    if (err instanceof TooLargeError) return { stopped: `the package file is over the ${Math.round(limits.maxTarballBytes / 1024 / 1024)} MB scan cap` };
    return { stopped: `the package file could not be downloaded (${(err as Error).message})` };
  }
}

/** Downloads an npm tarball into memory and scans install scripts, and entry files when deep. */
export async function scanNpmPackage(
  http: Http,
  manifest: { scripts?: Record<string, string>; gypfile?: boolean; dist?: { tarball?: string; unpackedSize?: number; fileCount?: number } } & Record<string, unknown>,
  opts: { deep: boolean; limits?: Partial<ScanLimits> },
): Promise<ScanResult> {
  const limits = { ...DEFAULT_SCAN_LIMITS, ...opts.limits };
  const out: ScanResult = { hits: [], scannedFiles: [] };
  const url = manifest.dist?.tarball;
  if (!url) return { ...out, stopped: "the registry lists no package file" };
  if ((manifest.dist?.unpackedSize ?? 0) > limits.maxUnpackedBytes) return { ...out, stopped: `the package unpacks to ${Math.round((manifest.dist!.unpackedSize ?? 0) / 1024 / 1024)} MB, over the scan cap` };
  if ((manifest.dist?.fileCount ?? 0) > limits.maxFiles) return { ...out, stopped: `the package has ${manifest.dist!.fileCount} files, over the ${limits.maxFiles} file cap` };
  const { gz, stopped } = await download(http, url, limits, "the npm package file");
  if (!gz) return { ...out, stopped };
  let files: TarFile[];
  try {
    files = readTgz(gz, { maxUnpackedBytes: limits.maxUnpackedBytes, maxFiles: limits.maxFiles }, (p) => TEXT_FILE.test(p)).files.filter((f) => f.data.length <= 5_000_000);
  } catch (err) {
    if (err instanceof ArchiveLimitError) return { ...out, stopped: `the package ${err.message}` };
    throw err;
  }
  const root = files[0]?.path.split("/")[0] ?? "package";
  const pkg = new Pkg(files, root);
  let tarManifest: Record<string, unknown> = {};
  try {
    const pj = pkg.byPath.get(`${root}/package.json`);
    if (pj) tarManifest = JSON.parse(pj.data.toString("utf8"));
  } catch {
    // a broken package.json in the tarball: fall back to the registry manifest
  }
  const hasGyp = [...pkg.byPath.keys()].some((p) => p === `${root}/binding.gyp`);
  const scripts = { ...installScripts(manifest.scripts, manifest.gypfile || hasGyp), ...installScripts(tarManifest.scripts as Record<string, string> | undefined) };
  const seen = new Set<string>();
  for (const [label, cmd] of Object.entries(scripts)) scanInstallCommand(pkg, label, cmd, seen, out);
  if (opts.deep) {
    for (const e of entryFiles({ ...manifest, ...tarManifest })) {
      const f = pkg.get(e);
      if (f) scanJsFile(pkg, f, false, seen, 1, out);
    }
  }
  return out;
}

/** Scans setup.py in a Python source package. Wheels run no code at install time. */
export async function scanPythonSdist(http: Http, url: string, opts: { limits?: Partial<ScanLimits> }): Promise<ScanResult> {
  const limits = { ...DEFAULT_SCAN_LIMITS, ...opts.limits };
  const out: ScanResult = { hits: [], scannedFiles: [] };
  if (!/\.(tar\.gz|tgz)$/.test(url)) return { ...out, stopped: "only .tar.gz source packages can be scanned" };
  const { gz, stopped } = await download(http, url, limits, "the PyPI package file");
  if (!gz) return { ...out, stopped };
  let files: TarFile[];
  try {
    files = readTgz(gz, { maxUnpackedBytes: limits.maxUnpackedBytes, maxFiles: limits.maxFiles }, (p) => /^[^/]+\/setup\.py$/.test(p)).files;
  } catch (err) {
    if (err instanceof ArchiveLimitError) return { ...out, stopped: `the package ${err.message}` };
    throw err;
  }
  for (const f of files) {
    out.scannedFiles.push("setup.py");
    out.hits.push(...scanPython(f.data.toString("utf8"), "setup.py", { installPath: true }).map((h) => ({ ...h, installPath: true })));
  }
  return out;
}
