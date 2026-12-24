/* global process, console */
// Checks that a release can be cut: package.json and server.json carry the same version, and
// (with --tag) that the git tag matches it. With --publish it also refuses a package still
// marked private. Run in CI on every push, and by the release workflow before publishing.
import { readFileSync } from 'node:fs';

const args = process.argv.slice(2);
const tagIndex = args.indexOf('--tag');
const tag = tagIndex >= 0 ? args[tagIndex + 1] : undefined;
const publish = args.includes('--publish');

const read = (file) => JSON.parse(readFileSync(file, 'utf8'));
const pkg = read('package.json');
const server = read('server.json');
const problems = [];
if (server.version !== pkg.version) problems.push(`server.json version is ${server.version}, expected ${pkg.version}`);
if (server.packages?.[0]?.version !== pkg.version) problems.push(`server.json packages[0].version is ${server.packages?.[0]?.version}, expected ${pkg.version}`);
if (server.packages?.[0]?.identifier !== pkg.name) problems.push(`server.json packages[0].identifier must be ${pkg.name}`);
if (pkg.mcpName !== server.name) problems.push(`package.json mcpName must be ${server.name}`);
if (server.description.length > 100) problems.push(`server.json description has ${server.description.length} characters; the MCP Registry allows 100`);
if (tag && tag !== `v${pkg.version}`) problems.push(`tag ${tag} does not match version v${pkg.version}`);
if (publish && pkg.private) problems.push('package.json still has "private": true; remove it before the first release');

if (problems.length) {
  console.error(problems.join('\n'));
  process.exit(1);
}
console.log(`release check ok: ${pkg.name} ${pkg.version}${tag ? `, tag ${tag}` : ''}`);
