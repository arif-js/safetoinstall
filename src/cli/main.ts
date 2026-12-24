#!/usr/bin/env node
import { run, readAll } from "./run.js";

const code = await run(process.argv.slice(2), {
  stdout: (s) => process.stdout.write(s),
  stderr: (s) => process.stderr.write(s),
  readStdin: () => readAll(process.stdin),
  cwd: process.cwd(),
  env: process.env,
  isTTY: Boolean(process.stdin.isTTY && process.stderr.isTTY),
});
process.exitCode = code;
