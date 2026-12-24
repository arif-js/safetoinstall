import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import { Guard, type GuardOptions } from "../guard.js";
import { reasonsOf } from "../format.js";
import type { CommandResult } from "../types.js";

export const HOOK_COMMAND = "guard hook run";
export const HOOK_MATCHER = "Bash|Edit|Write|MultiEdit|NotebookEdit";

interface HookEntry {
  matcher?: string;
  hooks?: Array<{ type?: string; command?: string; timeout?: number }>;
}

interface Settings {
  hooks?: { PreToolUse?: HookEntry[]; [k: string]: unknown };
  [k: string]: unknown;
}

export function settingsPath(opts: { user?: boolean; cwd: string; home?: string }): string {
  return opts.user ? join(opts.home ?? homedir(), ".claude", "settings.json") : join(opts.cwd, ".claude", "settings.json");
}

function hasHook(s: Settings): boolean {
  return (s.hooks?.PreToolUse ?? []).some((e) => (e.hooks ?? []).some((h) => h.command?.trim() === HOOK_COMMAND));
}

/** The settings change that adds the PreToolUse hook, as before and after text. Writes nothing. */
export function planHookInstall(file: string, command = HOOK_COMMAND): { before: string | null; after: string; already: boolean } {
  const before = existsSync(file) ? readFileSync(file, "utf8") : null;
  let s: Settings = {};
  if (before?.trim()) s = JSON.parse(before) as Settings;
  if (hasHook(s)) return { before, after: before ?? "", already: true };
  const entry: HookEntry = { matcher: HOOK_MATCHER, hooks: [{ type: "command", command, timeout: 120 }] };
  const next: Settings = { ...s, hooks: { ...(s.hooks ?? {}), PreToolUse: [...(s.hooks?.PreToolUse ?? []), entry] } };
  return { before, after: JSON.stringify(next, null, 2) + "\n", already: false };
}

export function planHookUninstall(file: string): { before: string | null; after: string; present: boolean } {
  const before = existsSync(file) ? readFileSync(file, "utf8") : null;
  if (!before) return { before, after: "", present: false };
  const s = JSON.parse(before) as Settings;
  if (!hasHook(s)) return { before, after: before, present: false };
  const pre = (s.hooks?.PreToolUse ?? [])
    .map((e) => ({ ...e, hooks: (e.hooks ?? []).filter((h) => h.command?.trim() !== HOOK_COMMAND) }))
    .filter((e) => e.hooks.length);
  const hooks = { ...(s.hooks ?? {}), PreToolUse: pre };
  if (!pre.length) delete (hooks as Record<string, unknown>).PreToolUse;
  const next: Settings = { ...s, hooks };
  if (!Object.keys(hooks).length) delete next.hooks;
  return { before, after: JSON.stringify(next, null, 2) + "\n", present: true };
}

export function writeSettings(file: string, text: string): void {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, text);
}

/** A simple line diff for showing the change before it is made. */
export function lineDiff(before: string | null, after: string): string {
  const a = (before ?? "").split("\n");
  const b = after.split("\n");
  const out: string[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) {
      out.push(`  ${a[i]}`);
      i++;
      j++;
    } else if (j < b.length && (i >= a.length || !a.slice(i).includes(b[j]!))) {
      out.push(`+ ${b[j]}`);
      j++;
    } else {
      out.push(`- ${a[i]}`);
      i++;
    }
  }
  return out.filter((l, k, arr) => !(l === "  " && k === arr.length - 1)).join("\n");
}

export interface HookInput {
  session_id?: string;
  cwd?: string;
  hook_event_name?: string;
  tool_name?: string;
  tool_input?: { command?: string; file_path?: string; notebook_path?: string; [k: string]: unknown };
}

export interface HookDecision {
  decision: "allow" | "ask" | "deny";
  reason?: string;
}

const INSTALLISH = /\b(npm|pnpm|pnpx|yarn|bun|bunx|npx|pip|pip3|python3?\s+-m\s+(pip|uv)|uv|uvx|pipx|poetry|pdm|rye|curl|wget|corepack)\b/;
const POLICY_EDIT = /\.guard\.json|\bguard\s+allow\b|\bsafetoinstall\s+allow\b|\bguard\s+hook\s+uninstall\b/;

/** Decides one Claude Code tool call. Blocks become deny, warns become ask; never a silent allow on failure. */
export async function decideHook(input: HookInput, opts: GuardOptions = {}): Promise<HookDecision> {
  const tool = input.tool_name ?? "";
  if (tool === "Edit" || tool === "Write" || tool === "MultiEdit" || tool === "NotebookEdit") {
    const file = input.tool_input?.file_path ?? input.tool_input?.notebook_path ?? "";
    if (basename(String(file)) === ".guard.json") {
      return { decision: "ask", reason: "safetoinstall: this edits .guard.json, the allowlist. Only a person can allow a blocked package, so please confirm this change yourself." };
    }
    if (/(^|[\\/])\.claude[\\/]settings(\.local)?\.json$/.test(String(file))) {
      return { decision: "ask", reason: "safetoinstall: this edits Claude Code settings, where the guard hook lives. Please confirm this change yourself." };
    }
    return { decision: "allow" };
  }
  if (tool !== "Bash") return { decision: "allow" };
  const command = String(input.tool_input?.command ?? "");
  if (POLICY_EDIT.test(command)) {
    return { decision: "ask", reason: "safetoinstall: this command changes the guard's allowlist or hook. Only a person can allow a blocked package, so please confirm it yourself." };
  }
  if (!INSTALLISH.test(command)) return { decision: "allow" };
  let result: CommandResult;
  try {
    const guard = new Guard({ ...opts, cwd: input.cwd ?? opts.cwd });
    result = await guard.checkCommand(command);
  } catch (err) {
    return { decision: "ask", reason: `safetoinstall could not check this command (${err instanceof Error ? err.message : String(err)}). Please confirm it yourself.` };
  }
  if (result.verdict === "allow") return { decision: "allow" };
  const lines: string[] = [];
  for (const p of result.packages) {
    if (p.verdict === "allow") continue;
    const rs = reasonsOf(p.findings, p.verdict).map((x) => x.message);
    lines.push(`${p.verdict.toUpperCase()} ${p.alias ?? p.name}${p.version ? `@${p.version}` : ""}: ${rs.join("; ")}`);
  }
  for (const x of result.findings) if (x.severity !== "info") lines.push(`${x.severity.toUpperCase()}: ${x.message}`);
  if (result.verdict === "block") {
    return {
      decision: "deny",
      reason: `safetoinstall blocked this install.\n${lines.join("\n")}\nDo not retry the same package. Pick another one or tell the user why. Only a person can allow it in .guard.json.`,
    };
  }
  return { decision: "ask", reason: `safetoinstall found warning signs:\n${lines.join("\n")}\nTell the user what was found before going ahead.` };
}

export function hookOutput(d: HookDecision): string | undefined {
  if (d.decision === "allow") return undefined;
  return JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: d.decision, permissionDecisionReason: d.reason } });
}
