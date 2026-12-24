import { chmodSync, existsSync } from "node:fs";

for (const file of ["dist/cli/main.js", "dist/mcp/main.js"]) {
  if (existsSync(file)) chmodSync(file, 0o755);
}
