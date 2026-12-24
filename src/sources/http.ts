import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync, rmSync, existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export interface HttpRequest {
  url: string;
  method?: "GET" | "POST";
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  /** Stop reading once the body passes this many bytes. */
  maxBytes?: number;
}

export interface HttpResponse {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

/** The only door to the network. Tests swap in a recorded fixture fetcher. */
export type Fetcher = (req: HttpRequest) => Promise<HttpResponse>;

export class NetworkError extends Error {
  constructor(
    message: string,
    readonly source: string,
  ) {
    super(message);
    this.name = "NetworkError";
  }
}

export class TooLargeError extends Error {
  constructor(
    message: string,
    readonly limit: number,
  ) {
    super(message);
    this.name = "TooLargeError";
  }
}

export const defaultFetcher: Fetcher = async (req) => {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), req.timeoutMs ?? 20_000);
  try {
    const res = await fetch(req.url, {
      method: req.method ?? "GET",
      headers: { "user-agent": "safetoinstall (+https://github.com/arif-js/safetoinstall)", ...req.headers },
      body: req.body,
      signal: ctrl.signal,
      redirect: "follow",
    });
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => (headers[k] = v));
    const declared = Number(headers["content-length"] ?? "0");
    if (req.maxBytes && declared > req.maxBytes) {
      ctrl.abort();
      throw new TooLargeError(`response is ${declared} bytes, over the ${req.maxBytes} byte cap`, req.maxBytes);
    }
    const chunks: Buffer[] = [];
    let total = 0;
    if (res.body) {
      for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
        total += chunk.byteLength;
        if (req.maxBytes && total > req.maxBytes) {
          ctrl.abort();
          throw new TooLargeError(`response passed the ${req.maxBytes} byte cap`, req.maxBytes);
        }
        chunks.push(Buffer.from(chunk));
      }
    }
    return { status: res.status, headers, body: Buffer.concat(chunks) };
  } finally {
    clearTimeout(timer);
  }
};

export function defaultCacheDir(env: NodeJS.ProcessEnv = process.env): string {
  if (env.SAFETOINSTALL_CACHE_DIR) return env.SAFETOINSTALL_CACHE_DIR;
  if (env.XDG_CACHE_HOME) return join(env.XDG_CACHE_HOME, "safetoinstall");
  if (process.platform === "win32" && env.LOCALAPPDATA) return join(env.LOCALAPPDATA, "safetoinstall", "cache");
  if (process.platform === "darwin") return join(homedir(), "Library", "Caches", "safetoinstall");
  return join(homedir(), ".cache", "safetoinstall");
}

interface CacheEntry<T> {
  storedAt: number;
  value: T;
}

/** Plain JSON files under the user's cache folder. No database. */
export class DiskCache {
  constructor(
    readonly dir: string | null,
    readonly now: () => number = Date.now,
  ) {
    if (dir) mkdirSync(dir, { recursive: true });
  }

  private file(key: string): string {
    return join(this.dir!, createHash("sha256").update(key).digest("hex").slice(0, 40) + ".json");
  }

  private readonly memory = new Map<string, string>();

  get<T>(key: string): CacheEntry<T> | undefined {
    if (!this.dir) {
      const m = this.memory.get(key);
      return m ? (JSON.parse(m) as CacheEntry<T>) : undefined;
    }
    try {
      return JSON.parse(readFileSync(this.file(key), "utf8")) as CacheEntry<T>;
    } catch {
      return undefined;
    }
  }

  set<T>(key: string, value: T): void {
    if (!this.dir) {
      this.memory.set(key, JSON.stringify({ storedAt: this.now(), value }));
      return;
    }
    try {
      writeFileSync(this.file(key), JSON.stringify({ storedAt: this.now(), value }));
    } catch {
      // a cache write failure never stops a check
    }
  }

  clear(): void {
    if (this.dir && existsSync(this.dir)) rmSync(this.dir, { recursive: true, force: true });
    if (this.dir) mkdirSync(this.dir, { recursive: true });
  }
}

export interface JsonResult<T> {
  status: number;
  data?: T;
  /** Served from cache because the network failed. */
  stale?: boolean;
}

export interface HttpOptions {
  fetcher?: Fetcher;
  cache?: DiskCache;
  offline?: boolean;
  retries?: number;
  /** Lets tests skip backoff waits. */
  sleep?: (ms: number) => Promise<void>;
}

/** HTTP with retry, backoff, and a disk cache that also serves stale answers when offline. */
export class Http {
  readonly fetcher: Fetcher;
  readonly cache: DiskCache;
  readonly offline: boolean;
  private readonly retries: number;
  private readonly sleep: (ms: number) => Promise<void>;
  /** Every URL asked for, in order. Tests read this. */
  readonly requested: string[] = [];

  constructor(opts: HttpOptions = {}) {
    this.fetcher = opts.fetcher ?? defaultFetcher;
    this.cache = opts.cache ?? new DiskCache(null);
    this.offline = opts.offline ?? false;
    this.retries = opts.retries ?? 2;
    this.sleep = opts.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  }

  private async send(req: HttpRequest, source: string): Promise<HttpResponse> {
    if (this.offline) throw new NetworkError("offline mode", source);
    let lastError = "";
    for (let attempt = 0; attempt <= this.retries; attempt++) {
      try {
        this.requested.push(req.url);
        const res = await this.fetcher(req);
        if (res.status === 429 || res.status >= 500) {
          lastError = `HTTP ${res.status}`;
          const retryAfter = Number(res.headers["retry-after"]);
          if (attempt < this.retries) await this.sleep(Math.min(Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : 400 * 2 ** attempt, 5000));
          continue;
        }
        return res;
      } catch (err) {
        if (err instanceof TooLargeError) throw err;
        lastError = err instanceof Error ? err.message : String(err);
        if (attempt < this.retries) await this.sleep(400 * 2 ** attempt);
      }
    }
    throw new NetworkError(`${source} could not be reached (${lastError})`, source);
  }

  /**
   * GET or POST returning parsed JSON. 2xx and 404 answers are cached for ttlMs.
   * When the network fails, a cached answer of any age is returned with stale set.
   */
  async json<T>(req: HttpRequest, source: string, ttlMs: number, transform?: (raw: unknown) => T): Promise<JsonResult<T>> {
    const key = `json:${req.method ?? "GET"}:${req.url}:${req.body ?? ""}`;
    const hit = this.cache.get<JsonResult<T>>(key);
    if (hit && this.cache.now() - hit.storedAt < ttlMs) return hit.value;
    let res: HttpResponse;
    try {
      res = await this.send({ ...req, headers: { accept: "application/json", ...req.headers } }, source);
    } catch (err) {
      if (err instanceof NetworkError && hit) return { ...hit.value, stale: true };
      throw err;
    }
    if (res.status === 404 || res.status === 410) {
      const out: JsonResult<T> = { status: 404 };
      this.cache.set(key, out);
      return out;
    }
    if (res.status < 200 || res.status >= 300) return { status: res.status };
    let parsed: unknown;
    try {
      parsed = JSON.parse(res.body.toString("utf8"));
    } catch {
      throw new NetworkError(`${source} sent an answer that is not JSON`, source);
    }
    const out: JsonResult<T> = { status: res.status, data: transform ? transform(parsed) : (parsed as T) };
    this.cache.set(key, out);
    return out;
  }

  /** Raw bytes, never cached (tarballs stay in memory only). */
  async bytes(url: string, source: string, maxBytes: number): Promise<HttpResponse> {
    return this.send({ url, maxBytes, timeoutMs: 60_000 }, source);
  }
}
