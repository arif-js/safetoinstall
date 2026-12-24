import { gunzipSync } from "node:zlib";

export interface TarFile {
  path: string;
  data: Buffer;
}

export class ArchiveLimitError extends Error {}

export interface TarLimits {
  maxUnpackedBytes: number;
  maxFiles: number;
}

function readString(buf: Buffer, start: number, len: number): string {
  const slice = buf.subarray(start, start + len);
  const nul = slice.indexOf(0);
  return slice.subarray(0, nul < 0 ? slice.length : nul).toString("utf8");
}

function readOctal(buf: Buffer, start: number, len: number): number {
  const s = readString(buf, start, len).trim();
  return s ? parseInt(s, 8) : 0;
}

/**
 * Reads a .tgz into memory. Nothing is written to disk and nothing is run.
 * `want` picks which file bodies to keep; every header still counts toward the caps.
 */
export function readTgz(gz: Buffer, limits: TarLimits, want: (path: string) => boolean): { files: TarFile[]; count: number } {
  let tar: Buffer;
  try {
    tar = gunzipSync(gz, { maxOutputLength: limits.maxUnpackedBytes });
  } catch (err) {
    if (err instanceof RangeError || (err as { code?: string }).code === "ERR_BUFFER_TOO_LARGE") {
      throw new ArchiveLimitError(`unpacks to more than ${limits.maxUnpackedBytes} bytes`);
    }
    throw new ArchiveLimitError(`not a readable gzip archive (${(err as Error).message})`);
  }
  const files: TarFile[] = [];
  let offset = 0;
  let count = 0;
  let longName: string | undefined;
  let paxPath: string | undefined;
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;
    const size = readOctal(header, 124, 12);
    const type = String.fromCharCode(header[156] ?? 48);
    const prefix = readString(header, 345, 155);
    let name = readString(header, 0, 100);
    if (prefix && readString(header, 257, 6).startsWith("ustar")) name = `${prefix}/${name}`;
    const bodyStart = offset + 512;
    const body = tar.subarray(bodyStart, bodyStart + size);
    offset = bodyStart + Math.ceil(size / 512) * 512;
    if (type === "L") {
      longName = body.toString("utf8").replace(/\0+$/, "");
      continue;
    }
    if (type === "x" || type === "g") {
      const m = /\d+ path=([^\n]+)\n/.exec(body.toString("utf8"));
      if (m && type === "x") paxPath = m[1];
      continue;
    }
    const path = (paxPath ?? longName ?? name).replace(/^\.\//, "");
    longName = undefined;
    paxPath = undefined;
    if (type !== "0" && type !== "\0" && type !== "7") continue;
    count++;
    if (count > limits.maxFiles) throw new ArchiveLimitError(`has more than ${limits.maxFiles} files`);
    if (want(path)) files.push({ path, data: Buffer.from(body) });
  }
  return { files, count };
}
