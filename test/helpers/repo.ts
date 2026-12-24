import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { tempDir } from "./net.js";

export function lock(pkgs: Record<string, string>): string {
  const packages: Record<string, unknown> = { "": { name: "sample-app", version: "1.0.0" } };
  for (const [path, version] of Object.entries(pkgs)) packages[`node_modules/${path}`] = { version, resolved: `https://registry.npmjs.org/${path.split("node_modules/").pop()}/-/x-${version}.tgz`, integrity: "sha512-x" };
  return JSON.stringify({ name: "sample-app", version: "1.0.0", lockfileVersion: 3, requires: true, packages }, null, 2);
}

export function sampleRepo(lockText: string): string {
  const dir = tempDir("ig-repo-");
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "sample-app", version: "1.0.0", dependencies: { express: "^4.0.0" } }, null, 2));
  writeFileSync(join(dir, "package-lock.json"), lockText);
  const git = (...a: string[]) => execFileSync("git", a, { cwd: dir, stdio: "pipe" });
  git("init", "-q");
  git("-c", "user.email=t@example.invalid", "-c", "user.name=test", "add", ".");
  git("-c", "user.email=t@example.invalid", "-c", "user.name=test", "commit", "-qm", "base");
  return dir;
}

