export function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

export function ageText(fromIso: string, now: number): string {
  const ms = now - Date.parse(fromIso);
  const hours = ms / 3_600_000;
  if (hours < 1) return "less than an hour ago";
  if (hours < 48) return `${plural(Math.floor(hours), "hour")} ago`;
  const days = hours / 24;
  if (days < 60) return `${plural(Math.floor(days), "day")} ago`;
  const months = days / 30.44;
  if (months < 24) return `${plural(Math.floor(months), "month")} ago`;
  return `${plural(Math.floor(days / 365.25), "year")} ago`;
}

export function truncate(s: string, max: number): string {
  return s.length > max ? s.slice(0, max) + "…" : s;
}

/** Damerau Levenshtein (optimal string alignment) distance, stops early past max. */
export function editDistance(a: string, b: string, max = 3): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  const n = a.length;
  const m = b.length;
  let prev2: number[] = [];
  let prev: number[] = Array.from({ length: m + 1 }, (_, j) => j);
  for (let i = 1; i <= n; i++) {
    const cur: number[] = [i];
    let rowMin = i;
    for (let j = 1; j <= m; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(prev[j]! + 1, cur[j - 1]! + 1, prev[j - 1]! + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        v = Math.min(v, prev2[j - 2]! + 1);
      }
      cur[j] = v;
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > max) return max + 1;
    prev2 = prev;
    prev = cur;
  }
  return prev[m]!;
}
