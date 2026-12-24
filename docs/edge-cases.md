# safetoinstall: edge cases

Written Dec 24, 2026.

## Edge cases

A guard people switch off is worthless, so false alarms matter as much as misses. The rule throughout: block only on strong evidence, warn on the rest, and always say why.

### Reading commands

| Case | How it is handled |
| --- | --- |
| Many packages in one command, or chains with `&&` and `;` | Every package in every part is checked; one block stops the whole command |
| Version ranges and tags (`^1.2`, `@latest`, `@next`) | Resolved to the exact version npm would pick, using the registry’s tags and semver |
| Aliases (`npm:other@1`) | The real package behind the alias is checked |
| Git URLs, tarball URLs, local paths | Cannot be looked up, so the verdict is warn with “unknown source” |
| Plain `npm install` or `npm ci` with no names | Checks what changed in the lockfile since the last checked state |
| New packages pulled in deep down the tree | The full tree is resolved first in a temp folder with `--package-lock-only --ignore-scripts`, then every new package is checked |
| `npx`, `pnpm dlx`, `bunx`, `uvx` that download and run at once | Treated as install plus run, with stricter thresholds |
| Commands wrapped in `sh -c`, scripts or Makefiles | Parsed where possible; anything the parser cannot read is warn, never a silent allow |
| Python name quirks (`my_pkg`, `my-pkg`, `My.Pkg` are the same package) | Names are normalized before lookups and look alike checks |
| Python source packages that run `setup.py` on install | Treated like npm install scripts |

### Private code and data

| Case | How it is handled |
| --- | --- |
| Private registries in `.npmrc` or `pip.conf` | The configured registry is used; auth stays with the package manager |
| Private package names | Never sent to public services like OSV, so internal names do not leak; their code is still scanned locally if reachable |
| No internet | Cached verdicts are used; anything not cached is warn with “could not check” |
| Rate limits or a service outage | Cache, retry with backoff, then warn and say which source failed |

### False alarms

| Case | How it is handled |
| --- | --- |
| Well known packages with real install scripts (esbuild, sharp, Puppeteer downloading a browser, native builds) | A built in allowlist checked by name and publisher, plus the team’s own allowlist in `.guard.json` |
| A fresh version of a popular package that fixes a security bug | Warn, not block, with the release notes link so a human can decide |
| The team’s own monorepo packages | Workspace packages are recognized and skipped |

### Agents and the guard itself

| Case | How it is handled |
| --- | --- |
| An agent invents a package name | Block, saying the name does not exist; any suggested alternatives come only from a list of top real packages |
| An agent edits `package.json` by hand and runs a plain install | The lockfile diff check catches the new package |
| An agent pipes a downloaded script from curl into a shell | Flagged as an unknown script install and warned |
| MCP alone cannot force an agent to ask | Said plainly in the README: the hook is what enforces, MCP is for questions |
| Huge or booby trapped tarballs (zip bombs) | Size and file count caps; scanning stops and warns past them |
| The guard’s own dependencies | Kept few and pinned, released with npm provenance, so the guard is not the weak link |
