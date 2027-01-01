<div align="center">

<img src="https://raw.githubusercontent.com/arif-js/safetoinstall/main/docs/media/icon.png" alt="safetoinstall icon: a package box with a shield and a check mark" width="112" height="112" />

# safetoinstall

**Checks npm and PyPI packages before you or your AI agent installs them.**

Every package gets a clear answer, allow, warn or block, with plain reasons. Runs on your machine as a local MCP server, a CLI, a Claude Code hook and a GitHub Action, with no account and only public data.

[![npm](https://img.shields.io/npm/v/safetoinstall)](https://www.npmjs.com/package/safetoinstall)
[![CI](https://github.com/arif-js/safetoinstall/actions/workflows/ci.yml/badge.svg)](https://github.com/arif-js/safetoinstall/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![MCP](https://img.shields.io/badge/MCP-server-8A2BE2)](https://modelcontextprotocol.io)
[![Glama](https://glama.ai/mcp/servers/arif-js/safetoinstall/badges/score.svg)](https://glama.ai/mcp/servers/arif-js/safetoinstall)
[![Node](https://img.shields.io/node/v/safetoinstall)](https://nodejs.org)
[![GitHub stars](https://img.shields.io/github/stars/arif-js/safetoinstall?style=social)](https://github.com/arif-js/safetoinstall)

[What it checks](#what-it-checks) · [Install](#install) · [Claude Code](#use-it-with-claude-code) · [MCP tools](#mcp-tools) · [CLI](#cli) · [GitHub Action](#github-action) · [Privacy](#privacy-and-data) · [Docs](#docs)

</div>

---

![safetoinstall blocking a removed malicious npm package and a made up PyPI name, then the Claude Code hook denying the install](docs/media/demo.gif)

```
$ guard command "npm i zod lodahs && pip install reqeusts"
ALLOW  zod@4.6.7
BLOCK  lodahs@0.0.1-security
        - npm replaced this package with a security holding package, which means the real one was removed as malicious
BLOCK  reqeusts
        - No project named "reqeusts" exists on PyPI. The name may be made up, and an attacker could register it later. Real projects with close names: requests.

Verdict: block. Do not install. Pick another package, or tell the user why it was blocked.
```

## Why

- Install scripts run code on your machine the moment a package installs, before you import it.
- Popular packages get hijacked: a stolen token pushes a new version, and it spreads before anyone notices.
- AI coding agents run `npm install` and `npx` on their own, and sometimes invent package names. Attackers register those names and wait.

safetoinstall is a seatbelt, not a guarantee. It looks for strong warning signs in public data and in the package code, and it never runs that code.

## What it checks

| Check | What it looks at | Verdict |
| --- | --- | --- |
| Known malware | OSV.dev malicious package entries, and npm security holding packages | Block |
| Name does not exist | The registry has no such package, the classic sign of a made up name | Block, with real names close to it |
| Look alike name | One letter off, swapped letters, other separators or a look alike scope of a top package, with low downloads | Block if new or barely used, warn if older |
| Very new package | First published within 30 days (60 for `npx`, `uvx` and friends) | Warn |
| Very new version | Published within 48 hours (96 for run at once tools) | Warn, unless CI published it with provenance from the same publisher |
| Publisher change | This version came from someone who did not publish the previous 20, or a person published after CI trusted publishing | Warn while recent |
| Provenance dropped | Earlier versions had npm provenance, this one does not | Warn while recent |
| Install scripts | `preinstall`, `install`, `postinstall`, native builds, or a Python source package that runs `setup.py` | Warn, allow for a built in list checked by name and publisher |
| Risky install time code | Network calls, environment variables sent out, decoding hidden code then running it, writing to SSH or wallet folders, curl piped into a shell | Block |
| Known advisories | OSV.dev advisories for the exact version | Warn on high or critical, note others |
| Text aimed at agents | A README or description that gives orders to AI agents | Warn; the text is never passed on |
| Trust signals | npm provenance, a source repository link, steady downloads | Lower the risk score |

Every verdict lists the checks that fired. `guard explain <package>` shows all the evidence.

## Install

```
npm install -g safetoinstall
```

That puts `guard` (and `safetoinstall`) on your PATH. Node 20.10 or newer.

From source:

```
git clone https://github.com/arif-js/safetoinstall
cd safetoinstall
npm ci
npm run build
npm link
```

## Use it with Claude Code

Add the MCP server, so the agent can ask before installing:

```
claude mcp add safetoinstall -- guard mcp
```

Add the hook, so the check happens even when the agent forgets to ask. It shows the change first and writes only when you say yes:

```
guard hook install
```

The hook runs before each Bash, Edit and Write call. A blocked install is denied and the agent sees the reason. A warning asks you first. Any edit to `.guard.json` or the hook settings always asks you, so only a person can allow a blocked package.

MCP alone cannot force an agent to ask. The hook is what enforces; MCP is for questions.

### MCP tools

| Tool | What it returns |
| --- | --- |
| `check_package` | Allow, warn or block for a name and version, with the checks that fired |
| `check_command` | A verdict for every package a shell command would pull, including `npx` and chains |
| `check_lockfile_diff` | Verdicts for every package a change added to a lockfile, deep ones included |
| `explain` | The full evidence behind a verdict |
| `compare` | Side by side facts for two or more packages, and the lower risk pick |
| `propose_allowlist` | The exact `.guard.json` change to allow a package. It writes nothing |

## CLI

```
guard check zod lodash@4 pypi:requests==2.32.3
guard explain some-package
guard compare axios ky got
guard command "pnpm add a b@2 && npx create-vite@latest app"
guard npm install some-package
guard diff --base main
guard ci --base origin/main
```

`guard npm ...` (also `pnpm`, `yarn`, `bun`, `npx`, `bunx`, `pip`, `uv`, `uvx`, `pipx`, `poetry`) checks first and runs the real tool only on allow. On a warning it asks on a terminal and stops otherwise; `guard --yes npm ...` goes ahead after you have read the warnings.

Plain `npm install` with no names works out the full tree in a temp folder with `npm install --package-lock-only --ignore-scripts`, then checks every new package. `npm ci` checks what changed in the lockfile since the last checked state.

Exit codes: 0 allow (or warn), 1 block (or a stopped wrapper), 2 usage error.

## Policy file

Put `.guard.json` in your repo so the team shares one set of rules:

```json
{
  "allow": ["our-internal-tool", { "package": "fresh-lib@1.2.3", "reason": "we vetted it" }, "pypi:some-wheel"],
  "block": ["left-pad"],
  "privateScopes": ["@acme"],
  "thresholds": { "newPackageDays": 30, "newVersionHours": 48, "lowDownloads": 2000, "maxTarballMB": 25 },
  "failOn": "block",
  "whenCheckCannotRun": "warn",
  "scanCode": "auto"
}
```

Known malware is never allowed, even when listed. `guard allow <package>` shows the change and writes it after you confirm; `guard propose-allowlist <package>` only prints it.

## GitHub Action

```yaml
on: pull_request
jobs:
  safetoinstall:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: arif-js/safetoinstall/action@main
        with:
          fail-on: block
```

It fails the pull request when a lockfile change adds a blocked package, names the reason in an annotation, and writes a summary table. It reads `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `uv.lock`, `poetry.lock` and `requirements*.txt`.

## Privacy and data

- Lookups go to the npm registry (or the registry in your `.npmrc`), PyPI, OSV.dev, the npm downloads API and pypistats, straight from your machine.
- Private package names (scopes in `privateScopes`, packages in `privatePackages`, or anything from a private registry) are never sent to OSV.dev or download counters.
- Auth tokens are never read; your package manager keeps them.
- Package tarballs are read in memory only. Nothing is extracted to disk and nothing is run.
- Answers are cached as plain JSON files in your cache folder (`~/.cache/safetoinstall` on Linux). Offline, cached verdicts are used and anything not cached is a warning that says "could not check".
- Behind a proxy, start Node with `NODE_USE_ENV_PROXY=1` so it uses `HTTPS_PROXY`.

## What it does not check

- Code that only does harm when you import it at run time, if nothing else looks wrong (entry files are scanned when other signals are raised, or with `--deep`).
- Binaries and native code inside packages.
- Python wheels (they run no code at install time) and `.pth` files.
- Ecosystems other than npm and PyPI.

## Development

```
npm install
npm test
npm run lint
npm run typecheck
npm run build
```

`npm run test:top1000` checks the 1,000 most downloaded npm packages live and fails if the false alarm rate reaches 2 percent. Packages that only have a new version warning are listed but not counted. It runs nightly in GitHub Actions.

Unit tests use recorded registry answers in `test/fixtures/registry` and defanged attack samples in `test/fixtures/attacks`; they never touch the network.

## Releases

From 0.1.1 on, a tagged release publishes `safetoinstall` to npm with provenance from GitHub Actions. The same workflow creates the GitHub Release and lists the MCP server on the MCP Registry.

## Docs

- [Technical analysis](docs/technical-analysis.md): architecture, components, MCP tools
- [Edge cases](docs/edge-cases.md)
- [Goals and test cases](docs/goals-and-tests.md): the definition of done for version 1

## Support

If safetoinstall helped you, please consider giving it a star on GitHub.

Found a bug or have a suggestion? Open an [issue](https://github.com/arif-js/safetoinstall/issues).

## License

[MIT](LICENSE)
