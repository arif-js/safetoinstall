import type { Ecosystem, PackageRef } from "../types.js";
import { normalizePyName } from "../sources/pypi.js";

const NPM_NAME = /^(@[a-z0-9][\w.~-]*\/)?[a-z0-9][\w.~-]*$/i;

export function isValidNpmName(name: string): boolean {
  return NPM_NAME.test(name) && name.length <= 214;
}

function npmSourceOf(spec: string): PackageRef["source"] | undefined {
  if (/^(git\+|git:\/\/|github:|gitlab:|bitbucket:|gist:)/.test(spec)) return "git";
  if (/^https?:\/\//.test(spec)) return /\.git(#.*)?$/.test(spec) ? "git" : "url";
  if (/^(file:|link:|\.{0,2}\/|~\/)/.test(spec) || spec === "." || spec === ".." || /\.(tgz|tar\.gz|tar)$/.test(spec)) return "path";
  if (/^workspace:/.test(spec)) return "workspace";
  return undefined;
}

/** Reads one npm package argument: name, name@range, @scope/name@tag, alias@npm:real@1, git, URL or path. */
export function parseNpmSpec(raw: string, runNow = false): PackageRef | undefined {
  const ref = (name: string, spec: string, source: PackageRef["source"], extra: Partial<PackageRef> = {}): PackageRef => ({ ecosystem: "npm", name, spec, source, raw, ...(runNow ? { runNow } : {}), ...extra });
  const direct = npmSourceOf(raw);
  if (direct) return ref(raw, "", direct);
  if (raw.startsWith("npm:")) {
    const inner = parseNpmSpec(raw.slice(4), runNow);
    return inner ? { ...inner, raw } : undefined;
  }
  // GitHub shorthand: user/repo or user/repo#ref
  if (!raw.startsWith("@") && /^[\w.-]+\/[\w.-]+(#.*)?$/.test(raw)) return ref(raw, "", "git");
  const at = raw.indexOf("@", raw.startsWith("@") ? 1 : 0);
  const name = at > 0 ? raw.slice(0, at) : raw;
  const spec = at > 0 ? raw.slice(at + 1) : "";
  if (!isValidNpmName(name)) return undefined;
  if (spec.startsWith("npm:")) {
    const inner = parseNpmSpec(spec.slice(4), runNow);
    if (!inner) return undefined;
    return { ...inner, raw, alias: name };
  }
  const src = npmSourceOf(spec);
  if (src) return ref(name, spec, src);
  return ref(name, spec, "registry");
}

/** Reads one pip requirement: name[extras]==1.0 ; markers, name @ url, VCS URLs, paths and wheel files. */
export function parsePySpec(raw: string, runNow = false): PackageRef | undefined {
  const text = raw.split(/\s+#/)[0]!.trim();
  if (!text) return undefined;
  const ref = (name: string, spec: string, source: PackageRef["source"]): PackageRef => ({ ecosystem: "pypi" as Ecosystem, name, spec, source, raw, ...(runNow ? { runNow } : {}) });
  if (/^(git\+|hg\+|svn\+|bzr\+)/.test(text)) return ref(text, "", "git");
  if (/^https?:\/\//.test(text)) return ref(text, "", "url");
  if (/^(\.{0,2}\/|~\/|file:)/.test(text) || text === "." || /\.(whl|tar\.gz|zip|tgz)$/.test(text)) return ref(text, "", "path");
  const noMarker = text.split(";")[0]!.trim();
  // uvx and pipx accept name@version
  const atVersion = /^([A-Za-z0-9][A-Za-z0-9._-]*)@([0-9][\w.!+-]*)$/.exec(noMarker);
  if (atVersion) return ref(normalizePyName(atVersion[1]!), `==${atVersion[2]}`, "registry");
  const atUrl = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*@\s*(\S+)/.exec(noMarker);
  if (atUrl) return ref(atUrl[1]!, "", /^git\+/.test(atUrl[3]!) ? "git" : /^https?:/.test(atUrl[3]!) ? "url" : "path");
  const m = /^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)$/.exec(noMarker);
  if (!m) return undefined;
  const spec = m[3]!.replace(/^\(|\)$/g, "").replace(/\s+/g, "");
  if (spec && !/^(~=|===|==|!=|<=|>=|<|>)/.test(spec)) return undefined;
  return ref(normalizePyName(m[1]!), spec, "registry");
}
