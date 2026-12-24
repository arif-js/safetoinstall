import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { normalizePyName } from "../sources/pypi.js";

function dataDir(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  return join(here, "..", "..", "data");
}

function load<T>(file: string): T {
  return JSON.parse(readFileSync(join(dataDir(), file), "utf8")) as T;
}

let topNpm: string[] | undefined;
let topPyPI: string[] | undefined;
let knownScripts: Map<string, string[]> | undefined;

/** Most downloaded npm packages, most popular first. */
export function topNpmPackages(): string[] {
  topNpm ??= load<{ packages: string[] }>("top-npm.json").packages;
  return topNpm;
}

export function topPyPIPackages(): string[] {
  topPyPI ??= [...new Set(load<{ packages: string[] }>("top-pypi.json").packages.map(normalizePyName))];
  return topPyPI;
}

/** Known good install scripts: name to the publishers seen on recent versions. */
export function knownInstallScripts(): Map<string, string[]> {
  knownScripts ??= new Map(load<{ packages: Array<{ name: string; publishers: string[] }> }>("known-install-scripts.json").packages.map((p) => [p.name, p.publishers]));
  return knownScripts;
}
