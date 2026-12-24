import { run, type Io } from "../../src/cli/run.js";
import { FakeNet, NOW, tempDir } from "./net.js";

export interface CliResult {
  code: number;
  stdout: string;
  stderr: string;
}

export async function cli(argv: string[], net: FakeNet, opts: Partial<Io> & { stdin?: string; cacheDir?: string } = {}): Promise<CliResult> {
  let stdout = "";
  let stderr = "";
  const { stdin, cacheDir, guard, ...rest } = opts;
  const code = await run(argv, {
    stdout: (s) => (stdout += s),
    stderr: (s) => (stderr += s),
    readStdin: async () => stdin ?? "",
    cwd: rest.cwd ?? tempDir(),
    env: {},
    isTTY: false,
    home: tempDir("ig-home-"),
    ...rest,
    guard: { fetcher: net.fetcher, cacheDir: cacheDir ?? tempDir("ig-cache-"), now: () => NOW, retries: 0, ...guard },
  });
  return { code, stdout, stderr };
}
