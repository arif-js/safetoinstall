/** Enough of PEP 440 to compare versions and match pip specifiers. */
export interface PyVersion {
  epoch: number;
  release: number[];
  pre?: [number, number];
  post?: number;
  dev?: number;
}

const RE = /^\s*v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?(?:(?:-(\d+))|(?:[-_.]?(?:post|rev|r)[-_.]?(\d*)))?(?:[-_.]?dev[-_.]?(\d*))?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?\s*$/i;

export function parsePy(v: string): PyVersion | undefined {
  const m = RE.exec(v);
  if (!m) return undefined;
  const preKind = m[3]?.toLowerCase();
  const pre: [number, number] | undefined = preKind ? [preKind.startsWith("a") ? 0 : preKind.startsWith("b") ? 1 : 2, Number(m[4] || 0)] : undefined;
  const postRaw = m[5] ?? m[6];
  return {
    epoch: Number(m[1] ?? 0),
    release: m[2]!.split(".").map(Number),
    pre,
    post: postRaw !== undefined ? Number(postRaw || 0) : undefined,
    dev: m[7] !== undefined ? Number(m[7] || 0) : undefined,
  };
}

export function isPyPrerelease(v: string): boolean {
  const p = parsePy(v);
  return Boolean(p && (p.pre || p.dev !== undefined));
}

function key(p: PyVersion): number[] {
  const pre = p.pre ? [p.pre[0], p.pre[1]] : p.post === undefined && p.dev !== undefined ? [-1, 0] : [9, 0];
  const post = p.post === undefined ? -1 : p.post;
  const dev = p.dev === undefined ? Number.MAX_SAFE_INTEGER : p.dev;
  return [...pre, post, dev];
}

export function comparePy(a: string, b: string): number {
  const pa = parsePy(a);
  const pb = parsePy(b);
  if (!pa || !pb) return a.localeCompare(b);
  if (pa.epoch !== pb.epoch) return pa.epoch - pb.epoch;
  const len = Math.max(pa.release.length, pb.release.length);
  for (let i = 0; i < len; i++) {
    const d = (pa.release[i] ?? 0) - (pb.release[i] ?? 0);
    if (d !== 0) return d;
  }
  const ka = key(pa);
  const kb = key(pb);
  for (let i = 0; i < ka.length; i++) {
    const d = ka[i]! - kb[i]!;
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

function matchOne(version: string, clause: string): boolean {
  const m = /^\s*(~=|===|==|!=|<=|>=|<|>)\s*(.+?)\s*$/.exec(clause);
  if (!m) return false;
  const op = m[1]!;
  const target = m[2]!;
  if (op === "===") return version === target;
  if ((op === "==" || op === "!=") && target.endsWith(".*")) {
    const prefix = target.slice(0, -2).split(".").map(Number);
    const rel = parsePy(version)?.release ?? [];
    const same = prefix.every((n, i) => (rel[i] ?? 0) === n);
    return op === "==" ? same : !same;
  }
  const c = comparePy(version, target);
  switch (op) {
    case "==":
      return c === 0;
    case "!=":
      return c !== 0;
    case "<=":
      return c <= 0;
    case ">=":
      return c >= 0;
    case "<":
      return c < 0;
    case ">":
      return c > 0;
    case "~=": {
      const parts = target.split(".");
      if (parts.length < 2) return false;
      const upperPrefix = parts.slice(0, -1).join(".");
      return c >= 0 && matchOne(version, `==${upperPrefix}.*`);
    }
  }
  return false;
}

export function pySatisfies(version: string, spec: string): boolean {
  const clauses = spec.split(",").map((s) => s.trim()).filter(Boolean);
  return clauses.every((c) => matchOne(version, c));
}

/** The version pip would pick: highest match, skipping pre releases unless asked for. */
export function pickPyVersion(versions: string[], spec: string): string | undefined {
  const wantsPre = /\d(a|b|rc|dev|alpha|beta|c)\d*/i.test(spec);
  const sorted = [...versions].filter((v) => parsePy(v)).sort(comparePy).reverse();
  const matches = sorted.filter((v) => (spec ? pySatisfies(v, spec) : true));
  const finals = matches.filter((v) => !isPyPrerelease(v));
  if (finals.length && !wantsPre) return finals[0];
  return matches[0];
}
