import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { z } from "zod";

export const POLICY_FILE = ".guard.json";

const Thresholds = z
  .object({
    newPackageDays: z.number().min(0).max(3650).optional(),
    newVersionHours: z.number().min(0).max(24 * 365).optional(),
    lowDownloads: z.number().min(0).optional(),
    maxTarballMB: z.number().min(1).max(1024).optional(),
  })
  .strict();

const AllowEntry = z.union([
  z.string().min(1),
  z.object({ package: z.string().min(1), reason: z.string().optional(), approvedBy: z.string().optional(), ecosystem: z.enum(["npm", "pypi"]).optional() }).strict(),
]);

export const PolicySchema = z
  .object({
    $schema: z.string().optional(),
    allow: z.array(AllowEntry).optional(),
    block: z.array(z.string().min(1)).optional(),
    privateScopes: z.array(z.string().regex(/^@[^/]+$/, "a scope like @acme")).optional(),
    privatePackages: z.array(z.string()).optional(),
    thresholds: Thresholds.optional(),
    failOn: z.enum(["block", "warn"]).optional(),
    whenCheckCannotRun: z.enum(["warn", "block"]).optional(),
    scanCode: z.enum(["auto", "always", "never"]).optional(),
  })
  .strict();

export type PolicyFile = z.infer<typeof PolicySchema>;

export interface Policy {
  allow: Array<{ package: string; reason?: string; ecosystem?: "npm" | "pypi" }>;
  block: string[];
  privateScopes: string[];
  privatePackages: string[];
  newPackageDays: number;
  newVersionHours: number;
  lowDownloads: number;
  maxTarballBytes: number;
  failOn: "block" | "warn";
  whenCheckCannotRun: "warn" | "block";
  scanCode: "auto" | "always" | "never";
  /** Where the policy came from, if a file. */
  file?: string;
}

export const DEFAULT_POLICY: Policy = {
  allow: [],
  block: [],
  privateScopes: [],
  privatePackages: [],
  newPackageDays: 30,
  newVersionHours: 48,
  lowDownloads: 2000,
  maxTarballBytes: 25 * 1024 * 1024,
  failOn: "block",
  whenCheckCannotRun: "warn",
  scanCode: "auto",
};

export function policyFromFile(data: PolicyFile, file?: string): Policy {
  return {
    allow: (data.allow ?? []).map((e) => (typeof e === "string" ? { package: e } : { package: e.package, reason: e.reason, ecosystem: e.ecosystem })),
    block: data.block ?? [],
    privateScopes: data.privateScopes ?? [],
    privatePackages: data.privatePackages ?? [],
    newPackageDays: data.thresholds?.newPackageDays ?? DEFAULT_POLICY.newPackageDays,
    newVersionHours: data.thresholds?.newVersionHours ?? DEFAULT_POLICY.newVersionHours,
    lowDownloads: data.thresholds?.lowDownloads ?? DEFAULT_POLICY.lowDownloads,
    maxTarballBytes: (data.thresholds?.maxTarballMB ?? DEFAULT_POLICY.maxTarballBytes / 1024 / 1024) * 1024 * 1024,
    failOn: data.failOn ?? DEFAULT_POLICY.failOn,
    whenCheckCannotRun: data.whenCheckCannotRun ?? DEFAULT_POLICY.whenCheckCannotRun,
    scanCode: data.scanCode ?? DEFAULT_POLICY.scanCode,
    file,
  };
}

/** Finds .guard.json from cwd upward, stopping at the first folder with .git. */
export function findPolicyFile(cwd: string): string | undefined {
  let dir = resolve(cwd);
  for (let i = 0; i < 40; i++) {
    const candidate = join(dir, POLICY_FILE);
    if (existsSync(candidate)) return candidate;
    if (existsSync(join(dir, ".git"))) return undefined;
    const up = dirname(dir);
    if (up === dir) return undefined;
    dir = up;
  }
  return undefined;
}

export class PolicyError extends Error {}

export function loadPolicy(cwd: string): Policy {
  const file = findPolicyFile(cwd);
  if (!file) return { ...DEFAULT_POLICY };
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(file, "utf8"));
  } catch (err) {
    throw new PolicyError(`${file} is not valid JSON: ${err instanceof Error ? err.message : String(err)}`);
  }
  const parsed = PolicySchema.safeParse(raw);
  if (!parsed.success) {
    throw new PolicyError(`${file} has problems: ${parsed.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ")}`);
  }
  return policyFromFile(parsed.data, file);
}

/** Matches "name", "name@range" and "pypi:name" entries. */
export function policyMatches(entry: string, ecosystem: "npm" | "pypi", name: string, version: string | undefined, satisfies: (v: string, range: string) => boolean): boolean {
  let e = entry.trim();
  let eco: "npm" | "pypi" | undefined;
  if (e.startsWith("pypi:")) {
    eco = "pypi";
    e = e.slice(5);
  } else if (e.startsWith("npm:")) {
    eco = "npm";
    e = e.slice(4);
  }
  if (eco && eco !== ecosystem) return false;
  const at = e.lastIndexOf("@");
  const entryName = at > 0 ? e.slice(0, at) : e;
  const range = at > 0 ? e.slice(at + 1) : "";
  const norm = (s: string) => (ecosystem === "pypi" ? s.replace(/[-_.]+/g, "-").toLowerCase() : s);
  if (norm(entryName) !== norm(name)) return false;
  if (!range) return true;
  if (!version) return false;
  return satisfies(version, range);
}
