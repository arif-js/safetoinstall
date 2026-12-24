# safetoinstall: technical analysis

Written Dec 24, 2026.

## Architecture

*Diagram: The agent gets a verdict before any package code runs (safetoinstall architecture · agent path and 3 data sources)*

asks\
verdict\
asks\
verdict\
reads public data\
Coding agent · wants to run an · npm install or npx\
Hook or MCP call · pauses the command · until the verdict is in\
Guard engine · runs every check and · answers allow, warn, block\
npm and PyPI · age, maintainers, · install scripts\
OSV.dev · known malware and · security advisories\
Package code · scanned in memory, · never run

The same engine also sits behind the CLI, the install wrapper and the GitHub Action, so a person, an agent and CI all get the same verdict for the same package.

## Components, checks and tech stack

One engine library does every check; the MCP server, CLI, hook and Action are thin doors into it. Registry lookups reuse seekpack’s package backend.

### The checks

| Check | What it looks at | Default verdict |
| --- | --- | --- |
| Known malware | OSV.dev, the free public vulnerability database that also lists confirmed malicious packages | Block |
| Name does not exist | Registry returns not found, the classic sign of an AI invented name | Block, with a note that the name may be made up |
| Look alike name | Close spelling to a top package (swapped letters, extra dash, wrong scope) with low downloads | Block if new, warn if old |
| Very new package | Package first published within the threshold (default 30 days) | Warn |
| Very new version | This version published within the threshold (default 48 hours), the window before a hijacked version is usually noticed and pulled | Warn |
| Maintainer change | Publisher of this version is new compared to earlier versions | Warn |
| Install scripts | `preinstall`, `install` or `postinstall` in npm, or `setup.py` in a Python source package | Warn, allow for a built in list of known good ones |
| Risky code in install paths | Network calls, reading environment variables and sending them out, decoding and running hidden code, writing to SSH or wallet folders | Block |
| Known vulnerabilities | OSV advisories for the exact version | Warn on high, note others |
| Trust signals | npm provenance (a signed record of which repo and build made the package), a matching repo link, steady downloads | Lowers the risk score |

The engine adds these up into allow, warn or block, and always lists which checks fired.

### Components

| Package | What it does |
| --- | --- |
| `engine` | Runs the checks, scores, applies the policy file |
| `sources` | npm registry, PyPI JSON API, npm downloads API and OSV.dev clients, with a disk cache |
| `analyzer` | Downloads the package tarball into memory and scans install scripts and entry files with a JavaScript parser and Python pattern rules, never running them |
| `command-parser` | Reads shell commands, including chains with `&&`, and finds every package an install or `npx` would pull |
| `mcp` | MCP server over stdio |
| `cli` | `check`, the install wrapper, `ci`, `hook install` |
| `action` | GitHub Action for pull requests |

### Stack

TypeScript on Node, the official MCP TypeScript SDK, zod, a streaming tar reader, a fast JavaScript parser such as oxc or acorn, semver for version ranges, and Vitest. No database: the cache is plain files under the user’s cache folder.

## MCP and AI agents

This tool is built for agents first: they are the ones running installs nobody reads. The MCP server lets any agent ask before installing, and the Claude Code hook makes sure the check happens even when the agent forgets to ask.

### Tools

| Tool | What it returns | What the agent does with it |
| --- | --- | --- |
| `check_package` | Allow, warn or block for a name and version, with the checks that fired | Asks before adding any dependency |
| `check_command` | A verdict for every package a whole shell command would pull, including `npx` | Checks a command before running it |
| `check_lockfile_diff` | Verdicts for every package a change added, deep ones included | Reviews a dependency pull request |
| `explain` | The full evidence: publish dates, maintainers, scripts, matched code patterns, OSV entries | Tells the human why, in plain words, when blocked |
| `compare` | Side by side facts for two or more packages (age, downloads, scripts, provenance, advisories) | Picks the safer of two libraries that do the same job |
| `propose_allowlist` | The exact `.guard.json` change to allow a package, without writing it | Asks the human to approve an exception |

### Agent workflows

1. **Ask first:** before `npm install`, the agent calls `check_command`. On allow it installs; on warn it tells the user what it found and asks; on block it picks another package.
2. **Caught anyway:** if the agent skips the check, the Claude Code hook blocks the command and returns the reason, so the agent learns and tries again.
3. **Made up names:** when a name does not exist, the agent is told so and stops, instead of installing whatever an attacker registered under it.
4. **Choosing a library:** the agent calls `compare` on two candidates and explains the pick.

### Safety rules for agents

- Only a human can allow a blocked package: `propose_allowlist` returns a change for them to approve, and the hook ignores allowlist edits made in the same session unless the human confirms.
- The guard never installs or runs anything itself.
- Package text such as a README or description is data. If it tells the agent to do something, the guard flags it as a warning sign rather than passing it on as advice.
