/* global process, console */
// Runs the README demo commands against the built CLI and saves what a terminal would show to
// demo-out/transcript.json. scripts/demo/render-gif.py then draws it as docs/media/demo.gif.
// Needs the network (npm registry, OSV.dev), so it runs in the "Demo GIF" workflow.
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';

const cli = 'node dist/cli/main.js';
const hookInput = JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'npm install lodahs' } });
const steps = [
  { shown: 'guard command "npm i zod lodahs && pip install reqeusts"', run: `${cli} command "npm i zod lodahs && pip install reqeusts"` },
  { shown: "echo '{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"npm install lodahs\"}}' | guard hook run", run: `echo '${hookInput}' | ${cli} hook run` },
];

const transcript = steps.map((step) => {
  let output;
  try {
    output = execFileSync('bash', ['-c', `${step.run} 2>&1`], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });
  } catch (err) {
    output = String(err.stdout ?? '') + String(err.stderr ?? '');
  }
  output = output
    .split('\n')
    .filter((line) => !/ExperimentalWarning|EnvHttpProxyAgent|--trace-warnings/.test(line))
    .join('\n')
    .trim();
  try {
    const decision = JSON.parse(output).hookSpecificOutput;
    output = [`permissionDecision: ${decision.permissionDecision}`, ...decision.permissionDecisionReason.split('\n')].join('\n');
  } catch {
    // not hook JSON, keep the text as it is
  }
  return { command: step.shown, output };
});

mkdirSync('demo-out', { recursive: true });
writeFileSync('demo-out/transcript.json', JSON.stringify(transcript, null, 2));
console.log(JSON.stringify(transcript, null, 2));
