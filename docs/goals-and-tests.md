# safetoinstall: goals and test cases

## Goal for version 1

Before a person or an AI agent installs an npm or PyPI package, safetoinstall answers allow, warn or block with reasons, from the user's own machine. Inside Claude Code the hook blocks a bad install even when the agent did not ask first. Every known bad package in the test set is blocked, and false alarms on the top 1,000 npm packages stay under 2 percent.

Work loop for every phase: write the tests first, build, run, fix, repeat until every test below for that phase passes.

## Start point

Reuse the registry lookups in seekpack's `src/backends/packages.ts` as the starting code for the npm and PyPI clients.

## Test cases

### Unit (Vitest, recorded HTTP fixtures, no live network)

1. A name OSV lists as malicious returns block.
2. A name that the registry does not have returns block with the "may be made up" note.
3. Look alike names (`lodahs`, `reqeusts`, a wrong scope) of top packages with low downloads return block.
4. A package first published 3 days ago returns warn; one from 2 years ago does not.
5. A version published 5 hours ago returns warn.
6. A new publisher compared to earlier versions returns warn.
7. A `postinstall` script returns warn; esbuild and sharp on the built in allowlist return allow.
8. Code scan flags each defanged pattern: network call in an install script, env vars sent out, base64 decode then eval, writes to `.ssh`.
9. Provenance present lowers the score.
10. Command parser: `npm i a b@2 && pnpm add c`, `npm:alias@1`, git URLs, `npx`, `uvx`, `pip install -r` all produce the right package list.
11. Version ranges and dist tags resolve to the version npm would pick.
12. Python name normalization treats `my_pkg`, `my-pkg` and `My.Pkg` as one name.
13. Private scope names are never sent to OSV (assert no request).
14. Offline: cached verdicts are used, uncached ones return warn with "could not check".
15. Tarball over the size cap stops the scan and returns warn.

### Integration

16. Top 1,000 npm packages: false alarm rate under 2 percent (nightly job, live network). A package whose only warning is a new version is listed but not counted, because that warning is correct.
17. `guard npm install` installs only on allow and stops on block.
18. Lockfile diff: adding a risky package in a sample repo is reported; deep new packages are found through `--package-lock-only --ignore-scripts`.
19. GitHub Action fails a pull request that adds a blocked package and names the reason.
20. Claude Code hook: `guard hook install` shows the change; with the hook on, a Bash `npm install <seeded bad package>` is blocked with the reason, and `npm install zod` goes through.

### MCP

21. `check_package`, `check_command`, `check_lockfile_diff`, `explain`, `compare`, `propose_allowlist` all return valid results through the MCP Inspector.
22. `propose_allowlist` writes nothing.
23. A package README that contains instructions to the agent is flagged as a warning sign, not passed on.

## Definition of done for version 1

Tests 1 to 15 and 17 to 23 pass in CI; test 16 passes on the nightly run.

## Where each test lives

| Tests | File |
| --- | --- |
| 1 to 7, 9, 13 to 15, policy file | `test/unit/checks.test.ts` |
| 8, code scan rules | `test/unit/codescan.test.ts` |
| 10, `npm run` scripts | `test/unit/command-parser.test.ts` |
| 11, 12 | `test/unit/versions.test.ts` |
| Phase 0 (top 100 allow, seeded bad names block) | `test/unit/top-packages.test.ts` |
| 16 | `scripts/top-packages-check.ts` (`npm run test:top1000`, nightly workflow) |
| 17 | `test/integration/wrapper.test.ts` |
| 18 | `test/integration/lockfile.test.ts` |
| 19 | `test/integration/ci.test.ts` and `action/action.yml` |
| 20 | `test/integration/hook.test.ts` |
| 21 to 23 | `test/mcp/mcp.test.ts`, plus the MCP Inspector step in `.github/workflows/ci.yml` |
