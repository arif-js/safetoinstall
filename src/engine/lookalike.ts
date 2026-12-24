import type { Ecosystem } from "../types.js";
import { editDistance } from "../util/text.js";
import { normalizePyName } from "../sources/pypi.js";
import { topNpmPackages, topPyPIPackages } from "./data.js";

export interface LookAlike {
  target: string;
  rank: number;
  how: string;
}

const strip = (s: string) => s.replace(/[-_.]/g, "");

function splitScope(name: string): [string | undefined, string] {
  if (name.startsWith("@") && name.includes("/")) {
    const i = name.indexOf("/");
    return [name.slice(1, i), name.slice(i + 1)];
  }
  return [undefined, name];
}

/** Returns the popular package this name looks like, or undefined. Names in the top list never match. */
export function findLookAlike(ecosystem: Ecosystem, name: string, top?: string[]): LookAlike | undefined {
  const list = top ?? (ecosystem === "npm" ? topNpmPackages() : topPyPIPackages());
  const cand = ecosystem === "pypi" ? normalizePyName(name) : name.toLowerCase();
  const normList = ecosystem === "pypi" ? list.map(normalizePyName) : list;
  if (normList.includes(cand)) return undefined;
  const [cScope, cBase] = splitScope(cand);
  for (let rank = 0; rank < normList.length; rank++) {
    const t = normList[rank]!;
    const [tScope, tBase] = splitScope(t);
    if (cScope !== undefined && tScope !== undefined) {
      if (cBase === tBase && cScope !== tScope && (editDistance(cScope, tScope, 2) <= 1 || strip(cScope) === strip(tScope))) {
        return { target: list[rank]!, rank, how: `same name under a look alike scope (@${cScope} vs @${tScope})` };
      }
      if (cScope === tScope && tBase.length >= 4 && editDistance(cBase, tBase, 2) <= 1) {
        return { target: list[rank]!, rank, how: "one letter away" };
      }
      continue;
    }
    if (cScope === undefined && tScope === undefined) {
      if (t.length >= 4 && ecosystem === "npm" && strip(cand) === strip(t)) return { target: list[rank]!, rank, how: "same letters with different separators" };
      if (t.length >= 5 && editDistance(cand, t, 2) <= 1) return { target: list[rank]!, rank, how: cand.length === t.length ? "swapped or changed letter" : "one letter added or missing" };
      if (t.length >= 10 && editDistance(cand, t, 3) <= 2) return { target: list[rank]!, rank, how: "two letters away" };
    }
  }
  return undefined;
}

/** Real popular names close to a name that does not exist, for "did you mean". */
export function suggestions(ecosystem: Ecosystem, name: string, max = 3): string[] {
  const list = ecosystem === "npm" ? topNpmPackages() : topPyPIPackages();
  const cand = ecosystem === "pypi" ? normalizePyName(name) : name.toLowerCase();
  const scored: Array<[number, number, string]> = [];
  list.forEach((t, rank) => {
    const d = editDistance(cand, t, 3);
    if (d <= 2) scored.push([d, rank, t]);
  });
  scored.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  return scored.slice(0, max).map((s) => s[2]);
}
