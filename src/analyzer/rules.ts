import * as acorn from "acorn";
import * as walk from "acorn-walk";

export type PatternId = "network" | "env-exfiltration" | "decode-and-run" | "ssh-or-wallet-write" | "reads-secrets" | "download-and-run";

export interface PatternHit {
  pattern: PatternId;
  file: string;
  detail: string;
  /** True when the code runs at install time. Set by the analyzer. */
  installPath?: boolean;
}

export const PATTERN_TEXT: Record<PatternId, string> = {
  network: "makes network calls",
  "env-exfiltration": "reads environment variables and sends them out",
  "decode-and-run": "decodes hidden (base64 or hex) code and runs it",
  "ssh-or-wallet-write": "writes to SSH or crypto wallet folders",
  "reads-secrets": "reads SSH keys, wallet files or tokens and sends them out",
  "download-and-run": "downloads a script and runs it",
};

const NET_MODULES = new Set(["http", "https", "net", "dgram", "dns", "tls", "http2", "axios", "node-fetch", "request", "got", "undici", "superagent", "needle", "ws", "socket.io-client"]);
const SECRET_ENV = /(TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE|API_?KEY|ACCESS_?KEY|CREDENTIAL|NPM_TOKEN|NODE_AUTH|AWS_|GITHUB_|GH_|GCP_|AZURE_|CI_JOB)/i;
const SENSITIVE_PATH = /(^|[\\/'"`\s~])\.ssh([\\/'"`]|$)|authorized_keys|id_rsa|id_ed25519|\.ethereum|\.electrum|exodus|metamask|\.config[\\/]solana|keystore[\\/]|wallet\.dat|\.npmrc|\.aws[\\/]credentials|\.git-credentials/i;
const WALLET_OR_SSH_DIR = /(^|[\\/'"`\s~])\.ssh([\\/'"`]|$)|authorized_keys|\.ethereum|\.electrum|exodus|metamask|\.config[\\/]solana|keystore[\\/]|wallet\.dat/i;
const FS_WRITE = new Set(["writeFile", "writeFileSync", "appendFile", "appendFileSync", "createWriteStream", "copyFile", "copyFileSync", "rename", "renameSync", "symlink", "symlinkSync", "cp", "cpSync"]);
const FS_READ = new Set(["readFile", "readFileSync", "createReadStream", "readdir", "readdirSync"]);
const EVAL_MEMBERS = new Set(["runInThisContext", "runInNewContext", "runInContext", "compileFunction"]);

interface JsSignals {
  network: string[];
  envWhole: string[];
  envSecret: string[];
  decode: string[];
  evalLike: string[];
  fsWrite: boolean;
  fsRead: boolean;
  sensitiveStrings: string[];
  walletOrSshStrings: string[];
  shellDownloadRun: string[];
}

function emptySignals(): JsSignals {
  return { network: [], envWhole: [], envSecret: [], decode: [], evalLike: [], fsWrite: false, fsRead: false, sensitiveStrings: [], walletOrSshStrings: [], shellDownloadRun: [] };
}

function stripNode(m: string): string {
  return m.replace(/^node:/, "");
}

type AnyNode = acorn.Node & Record<string, unknown>;

function propName(n: AnyNode | undefined): string | undefined {
  if (!n) return undefined;
  if (n.type === "Identifier") return n.name as string;
  if (n.type === "Literal" && typeof n.value === "string") return n.value;
  return undefined;
}

function isProcessEnv(n: AnyNode): boolean {
  if (n.type !== "MemberExpression") return false;
  const obj = n.object as AnyNode;
  return obj.type === "Identifier" && obj.name === "process" && propName(n.property as AnyNode) === "env";
}

function parseJs(code: string): acorn.Node | undefined {
  const opts: acorn.Options = { ecmaVersion: "latest", allowHashBang: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true, allowImportExportEverywhere: true };
  for (const sourceType of ["module", "script"] as const) {
    try {
      return acorn.parse(code, { ...opts, sourceType });
    } catch {
      // try the next mode, then fall back to text rules
    }
  }
  return undefined;
}

function jsSignalsFromAst(ast: acorn.Node, code: string): JsSignals {
  const s = emptySignals();
  const parents = new WeakMap<acorn.Node, AnyNode>();
  walk.fullAncestor(ast, (node, _state, ancestors) => {
    const n = node as AnyNode;
    const parent = ancestors[ancestors.length - 2] as AnyNode | undefined;
    if (parent) parents.set(node, parent);
    switch (n.type) {
      case "CallExpression": {
        const callee = n.callee as AnyNode;
        const args = (n.arguments as AnyNode[]) ?? [];
        const first = args[0];
        if (callee.type === "Identifier") {
          const name = callee.name as string;
          if (name === "require" && first?.type === "Literal" && typeof first.value === "string") {
            const mod = stripNode(first.value);
            if (NET_MODULES.has(mod)) s.network.push(`require("${first.value}")`);
            if (mod === "vm") s.evalLike.push('require("vm")');
          }
          if (name === "fetch") s.network.push("fetch()");
          if (name === "eval") s.evalLike.push("eval()");
          if (name === "Function") s.evalLike.push("Function()");
          if (name === "atob") s.decode.push("atob()");
          if (FS_WRITE.has(name)) s.fsWrite = true;
          if (FS_READ.has(name)) s.fsRead = true;
        }
        if (callee.type === "MemberExpression") {
          const prop = propName(callee.property as AnyNode);
          const obj = callee.object as AnyNode;
          if (prop && FS_WRITE.has(prop)) s.fsWrite = true;
          if (prop && FS_READ.has(prop)) s.fsRead = true;
          if (prop && EVAL_MEMBERS.has(prop)) s.evalLike.push(`${prop}()`);
          if (obj.type === "Identifier" && obj.name === "Buffer" && prop === "from") {
            const enc = args[1];
            if (enc?.type === "Literal" && (enc.value === "base64" || enc.value === "hex" || enc.value === "base64url")) s.decode.push(`Buffer.from(…, "${enc.value}")`);
          }
          if (prop === "toString") {
            const enc = first;
            if (enc?.type === "Literal" && enc.value === "utf8" && obj.type === "CallExpression") {
              // Buffer.from(x, "base64").toString("utf8") is covered by the Buffer.from rule
            }
          }
          if (obj.type === "Identifier" && obj.name === "JSON" && prop === "stringify" && first && isProcessEnv(first)) s.envWhole.push("JSON.stringify(process.env)");
          if (obj.type === "Identifier" && obj.name === "Object" && (prop === "keys" || prop === "entries" || prop === "values" || prop === "assign") && args.some((a) => isProcessEnv(a))) s.envWhole.push(`Object.${prop}(process.env)`);
          if (["exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync"].includes(prop ?? "")) {
            for (const a of args) {
              const text = a.type === "Literal" && typeof a.value === "string" ? a.value : a.type === "TemplateLiteral" ? code.slice(a.start, a.end) : "";
              if (/\b(curl|wget|Invoke-WebRequest|nc)\b/.test(text)) s.network.push(`${prop}("${text.slice(0, 60)}")`);
              if (/\b(curl|wget)\b[^|;&]*\|\s*(ba|z|da)?sh\b/.test(text)) s.shellDownloadRun.push(text.slice(0, 80));
            }
          }
        }
        break;
      }
      case "NewExpression": {
        const callee = n.callee as AnyNode;
        if (callee.type === "Identifier" && ["XMLHttpRequest", "WebSocket", "EventSource"].includes(callee.name as string)) s.network.push(`new ${callee.name}()`);
        if (callee.type === "Identifier" && callee.name === "Function") s.evalLike.push("new Function()");
        if (callee.type === "MemberExpression" && propName(callee.property as AnyNode) === "Script") s.evalLike.push("new vm.Script()");
        break;
      }
      case "ImportDeclaration": {
        const src = (n.source as AnyNode).value;
        if (typeof src === "string") {
          if (NET_MODULES.has(stripNode(src))) s.network.push(`import "${src}"`);
          if (stripNode(src) === "vm") s.evalLike.push('import "vm"');
        }
        break;
      }
      case "ImportExpression": {
        const src = n.source as AnyNode;
        if (src.type === "Literal" && typeof src.value === "string" && NET_MODULES.has(stripNode(src.value))) s.network.push(`import("${src.value}")`);
        break;
      }
      case "MemberExpression": {
        if (isProcessEnv(n)) {
          if (parent?.type === "MemberExpression" && parent.object === n) {
            const key = propName(parent.property as AnyNode);
            if (key && SECRET_ENV.test(key) && !/^npm_(config|package|lifecycle)_/i.test(key)) s.envSecret.push(`process.env.${key}`);
          } else if (parent?.type === "SpreadElement" || parent?.type === "ObjectExpression") {
            s.envWhole.push("{...process.env}");
          }
        }
        break;
      }
      case "Literal": {
        if (typeof n.value === "string") {
          if (SENSITIVE_PATH.test(n.value)) s.sensitiveStrings.push(n.value.slice(0, 60));
          if (WALLET_OR_SSH_DIR.test(n.value)) s.walletOrSshStrings.push(n.value.slice(0, 60));
          if (/\b(curl|wget)\b[^|;&]*\|\s*(ba|z|da)?sh\b/.test(n.value)) s.shellDownloadRun.push(n.value.slice(0, 80));
        }
        break;
      }
      case "TemplateElement": {
        const raw = ((n.value as { cooked?: string; raw?: string })?.cooked ?? "") as string;
        if (SENSITIVE_PATH.test(raw)) s.sensitiveStrings.push(raw.slice(0, 60));
        if (WALLET_OR_SSH_DIR.test(raw)) s.walletOrSshStrings.push(raw.slice(0, 60));
        break;
      }
    }
  });
  return s;
}

function jsSignalsFromText(code: string): JsSignals {
  const s = emptySignals();
  for (const m of code.matchAll(/require\(\s*['"](?:node:)?([\w.-]+)['"]\s*\)|from\s+['"](?:node:)?([\w.-]+)['"]/g)) {
    const mod = m[1] ?? m[2] ?? "";
    if (NET_MODULES.has(mod)) s.network.push(`uses ${mod}`);
    if (mod === "vm") s.evalLike.push("uses vm");
  }
  if (/\bfetch\s*\(/.test(code)) s.network.push("fetch()");
  if (/\bnew\s+(XMLHttpRequest|WebSocket)\b/.test(code)) s.network.push("XMLHttpRequest or WebSocket");
  if (/\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(\s*['"`]/.test(code)) s.evalLike.push("eval or Function");
  if (/Buffer\.from\([^)]*['"](base64|hex)['"]\s*\)|\batob\s*\(/.test(code)) s.decode.push("base64 or hex decode");
  if (/JSON\.stringify\(\s*process\.env\s*\)|Object\.(keys|entries|values)\(\s*process\.env\s*\)|\.\.\.process\.env/.test(code)) s.envWhole.push("whole process.env");
  for (const m of code.matchAll(/process\.env\.([A-Z0-9_]+)/gi)) if (SECRET_ENV.test(m[1]!) && !/^npm_(config|package|lifecycle)_/i.test(m[1]!)) s.envSecret.push(`process.env.${m[1]}`);
  if (/\b(writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|copyFile|copyFileSync)\b/.test(code)) s.fsWrite = true;
  if (/\b(readFile|readFileSync|createReadStream|readdirSync)\b/.test(code)) s.fsRead = true;
  for (const m of code.matchAll(/['"`]([^'"`\n]{0,120})['"`]/g)) {
    if (SENSITIVE_PATH.test(m[1]!)) s.sensitiveStrings.push(m[1]!.slice(0, 60));
    if (WALLET_OR_SSH_DIR.test(m[1]!)) s.walletOrSshStrings.push(m[1]!.slice(0, 60));
  }
  if (/\b(curl|wget)\b[^|;&\n]*\|\s*(ba|z|da)?sh\b/.test(code)) s.shellDownloadRun.push("curl or wget piped to a shell");
  return s;
}

export interface ScanOptions {
  /** Install paths get every rule; entry files only the strongest ones. */
  installPath: boolean;
}

function hitsFromSignals(s: JsSignals, file: string, opts: ScanOptions): PatternHit[] {
  const hits: PatternHit[] = [];
  const uniq = (a: string[]) => [...new Set(a)].slice(0, 3).join(", ");
  const hasNet = s.network.length > 0;
  if (s.decode.length && s.evalLike.length) hits.push({ pattern: "decode-and-run", file, detail: `${uniq(s.decode)} then ${uniq(s.evalLike)}` });
  if (s.fsWrite && s.walletOrSshStrings.length) hits.push({ pattern: "ssh-or-wallet-write", file, detail: `writes files and names ${uniq(s.walletOrSshStrings)}` });
  if (hasNet && (s.envWhole.length || s.envSecret.length)) hits.push({ pattern: "env-exfiltration", file, detail: `${uniq([...s.envWhole, ...s.envSecret])} with ${uniq(s.network)}` });
  if (hasNet && s.fsRead && s.sensitiveStrings.length) hits.push({ pattern: "reads-secrets", file, detail: `reads ${uniq(s.sensitiveStrings)} with ${uniq(s.network)}` });
  if (s.shellDownloadRun.length) hits.push({ pattern: "download-and-run", file, detail: uniq(s.shellDownloadRun) });
  if (opts.installPath && hasNet) hits.push({ pattern: "network", file, detail: uniq(s.network) });
  return hits;
}

export function scanJs(code: string, file: string, opts: ScanOptions): PatternHit[] {
  const ast = code.length <= 2_000_000 ? parseJs(code) : undefined;
  const signals = ast ? jsSignalsFromAst(ast, code) : jsSignalsFromText(code);
  if (ast) {
    // Text rules catch what the walk cannot see, like code built from strings.
    const text = jsSignalsFromText(code);
    signals.decode.push(...text.decode.filter(() => signals.decode.length === 0));
    signals.shellDownloadRun.push(...text.shellDownloadRun.filter(() => signals.shellDownloadRun.length === 0));
  }
  return hitsFromSignals(signals, file, opts);
}

export function scanShell(script: string, file: string, opts: ScanOptions): PatternHit[] {
  const hits: PatternHit[] = [];
  if (/\b(curl|wget|Invoke-WebRequest|iwr)\b[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(ba)?sh\s+-c\s+["']?\$\((curl|wget)/.test(script)) hits.push({ pattern: "download-and-run", file, detail: "curl or wget output piped to a shell" });
  if (/base64\s+(-d|--decode)[^|\n]*\|\s*(ba|z)?sh|base64\s+(-d|--decode)[^|\n]*\|\s*(node|python3?)/.test(script)) hits.push({ pattern: "decode-and-run", file, detail: "base64 decode piped to a shell or interpreter" });
  if (/\b(curl|wget)\b[^\n]*(-d\s|--data|--upload-file|-F\s)[^\n]*\$\{?\w*(TOKEN|SECRET|KEY|PASS|ENV|HOME)/i.test(script) || /\benv\b\s*\|\s*(curl|nc|wget)/.test(script)) {
    hits.push({ pattern: "env-exfiltration", file, detail: "sends variables out with curl or wget" });
  }
  if (/(>>?|tee\s+(-a\s+)?|cp\s+\S+\s+)\s*(~|\$HOME|\$\{HOME\})?\/?\.ssh\//.test(script)) hits.push({ pattern: "ssh-or-wallet-write", file, detail: "writes into .ssh" });
  if (opts.installPath && /\b(curl|wget|nc|Invoke-WebRequest)\b/.test(script)) hits.push({ pattern: "network", file, detail: "runs curl, wget or nc" });
  return hits;
}

export function scanPython(code: string, file: string, opts: ScanOptions): PatternHit[] {
  const hits: PatternHit[] = [];
  const net = /\b(urllib\.request|urllib2|urlopen|requests\.(get|post|put)|http\.client|httpx\.|socket\.socket|aiohttp)\b/.test(code) || /subprocess[^\n]*\b(curl|wget)\b/.test(code);
  const envWhole = /os\.environ\.copy\(\)|dict\(os\.environ\)|json\.dumps\(\s*(dict\()?os\.environ|for\s+\w+\s+in\s+os\.environ|os\.environ\.items\(\)/.test(code);
  const envSecret = /os\.(environ(\.get)?\(?\[?|getenv\()\s*['"][^'"]*(TOKEN|SECRET|PASSWORD|KEY|AWS_|GITHUB_)/i.test(code);
  const decode = /\b(base64\.b64decode|base64\.b85decode|codecs\.decode|bytes\.fromhex|zlib\.decompress|marshal\.loads)\b/.test(code);
  const run = /\b(exec|eval|compile)\s*\(/.test(code);
  const writes = /open\([^)]*['"][wa]b?\+?['"]|\.write_text\(|shutil\.copy/.test(code);
  const wallet = WALLET_OR_SSH_DIR.test(code);
  if (decode && run) hits.push({ pattern: "decode-and-run", file, detail: "decodes data then calls exec, eval or compile" });
  if (writes && wallet) hits.push({ pattern: "ssh-or-wallet-write", file, detail: "writes files and names an SSH or wallet folder" });
  if (net && (envWhole || envSecret)) hits.push({ pattern: "env-exfiltration", file, detail: "reads environment variables with network calls" });
  if (net && SENSITIVE_PATH.test(code) && /open\(|read_text\(/.test(code)) hits.push({ pattern: "reads-secrets", file, detail: "reads key or wallet files with network calls" });
  if (/\b(curl|wget)\b[^|\n]*\|\s*(ba)?sh/.test(code)) hits.push({ pattern: "download-and-run", file, detail: "curl or wget piped to a shell" });
  if (opts.installPath && net) hits.push({ pattern: "network", file, detail: "makes network calls in setup.py" });
  return hits;
}
