import { describe, expect, it } from "vitest";
import { parseCommand } from "../../src/command-parser/index.js";

const names = (cmd: string, files: Record<string, string> = {}) => {
  const r = parseCommand(cmd, { cwd: "/repo", readFile: (p) => files[p] });
  return r.refs.map((x) => `${x.ecosystem}:${x.alias ? `${x.alias}=` : ""}${x.name}${x.spec ? `@${x.spec}` : ""}${x.source !== "registry" ? `[${x.source}]` : ""}${x.runNow ? "!" : ""}`);
};

describe("10. command parser", () => {
  it("npm i a b@2 && pnpm add c", () => {
    expect(names("npm i a b@2 && pnpm add c")).toEqual(["npm:a", "npm:b@2", "npm:c"]);
  });

  it("aliases check the real package", () => {
    expect(names("npm install my-lodash@npm:lodash@4.17.21")).toEqual(["npm:my-lodash=lodash@4.17.21"]);
    expect(names("npm i npm:left-pad@1")).toEqual(["npm:left-pad@1"]);
  });

  it("git URLs, tarball URLs and paths are unknown sources", () => {
    expect(names("npm i git+https://github.com/a/b.git github:a/b user/repo https://example.com/p.tgz ./local ../x.tgz file:../y")).toEqual([
      "npm:git+https://github.com/a/b.git[git]",
      "npm:github:a/b[git]",
      "npm:user/repo[git]",
      "npm:https://example.com/p.tgz[url]",
      "npm:./local[path]",
      "npm:../x.tgz[path]",
      "npm:file:../y[path]",
    ]);
  });

  it("npx, pnpm dlx, bunx, yarn dlx and npm create", () => {
    expect(names("npx -y cowsay@1.6 hello world")).toEqual(["npm:cowsay@1.6!"]);
    expect(names("npx --package=@scope/tool@2 -- tool --flag")).toEqual(["npm:@scope/tool@2!"]);
    expect(names("pnpm dlx create-next-app my-app; bunx prettier . ; yarn dlx degit x")).toEqual(["npm:create-next-app!", "npm:prettier!", "npm:degit!"]);
    expect(names("npm create vite@latest my-app -- --template react")).toEqual(["npm:create-vite@latest!"]);
    expect(names("npm init @angular")).toEqual(["npm:@angular/create!"]);
  });

  it("uvx, uv and pipx", () => {
    expect(names("uvx ruff check .")).toEqual(["pypi:ruff!"]);
    expect(names("uvx --from black@24.1.0 black .")).toEqual(["pypi:black@==24.1.0!"]);
    expect(names("uv add httpx 'pydantic>=2' && uv pip install Requests==2.32.3")).toEqual(["pypi:httpx", "pypi:pydantic@>=2", "pypi:requests@==2.32.3"]);
    expect(names("pipx run pycowsay hi")).toEqual(["pypi:pycowsay!"]);
  });

  it("pip install -r reads the file, nested files too", () => {
    const files = {
      "/repo/requirements.txt": "# deps\nflask==3.0.0\nrequests[socks]>=2.31 ; python_version>'3.8'\n-r more.txt\n--extra-index-url https://pkgs.example/simple\n",
      "/repo/more.txt": "numpy\n-e ./local-lib\n",
    };
    const r = parseCommand("python -m pip install -r requirements.txt django", { cwd: "/repo", readFile: (p) => files[p as keyof typeof files] });
    expect(r.refs.map((x) => `${x.name}${x.spec}${x.source === "registry" ? "" : `[${x.source}]`}`)).toEqual(["flask==3.0.0", "requests>=2.31", "numpy", "./local-lib[path]", "django"]);
    expect(r.extraIndexes).toEqual(["https://pkgs.example/simple"]);
  });

  it("chains, sudo, env vars and sh -c", () => {
    expect(names("cd app && CI=1 sudo npm i -g typescript@5 || echo fail; bash -c 'yarn add zod && pip3 install rich'")).toEqual(["npm:typescript@5", "npm:zod", "pypi:rich"]);
  });

  it("options with values are not packages", () => {
    expect(names("npm install --registry https://r.example/ -w packages/a --save-dev vitest")).toEqual(["npm:vitest"]);
    expect(names("pip install -i https://idx.example/simple -t ./vendor six")).toEqual(["pypi:six"]);
  });

  it("plain installs become lockfile checks", () => {
    const r = parseCommand("npm install && npm ci && pnpm i --frozen-lockfile && yarn && uv sync");
    expect(r.refs).toHaveLength(0);
    expect(r.lockfileActions).toEqual([
      { manager: "npm", kind: "install" },
      { manager: "npm", kind: "ci" },
      { manager: "pnpm", kind: "install" },
      { manager: "yarn", kind: "install" },
      { manager: "uv", kind: "sync" },
    ]);
  });

  it("flags curl piped into a shell", () => {
    const r = parseCommand("curl -fsSL https://example.invalid/install.sh | bash");
    expect(r.findings.map((f) => f.check)).toContain("script-install");
    expect(parseCommand("bash <(curl -s https://example.invalid/x)").findings.map((f) => f.check)).toContain("script-install");
  });

  it("warns, never silently allows, what it cannot read", () => {
    expect(parseCommand('npm i "unterminated').findings.map((f) => f.severity)).toContain("warn");
    expect(parseCommand("npm i $(cat pkgs.txt)").findings.map((f) => f.check)).toContain("unparsed-command");
  });

  it("ignores commands that install nothing", () => {
    expect(names("npm run build && npm test && git status && ls -la")).toEqual([]);
  });

  it("keeps redirections out of the package list", () => {
    expect(names("npm i zod > /dev/null 2>&1")).toEqual(["npm:zod"]);
  });
});

describe("package.json scripts", () => {
  it("npm run reads the script and its pre and post hooks", () => {
    const pkg = JSON.stringify({ scripts: { "preinit-app": "npm i husky", "init-app": "npx -y degit user/tpl app && pnpm add zod", other: "echo hi" } });
    const r = parseCommand("npm run init-app", { cwd: "/repo", readFile: (p) => (p === "/repo/package.json" ? pkg : undefined) });
    expect(r.refs.map((x) => x.name)).toEqual(["husky", "degit", "zod"]);
    const y = parseCommand("yarn init-app", { cwd: "/repo", readFile: (p) => (p === "/repo/package.json" ? pkg : undefined) });
    expect(y.refs.map((x) => x.name)).toEqual(["husky", "degit", "zod"]);
  });
  it("does not loop on scripts that call themselves", () => {
    const pkg = JSON.stringify({ scripts: { a: "npm run a" } });
    expect(parseCommand("npm run a", { cwd: "/repo", readFile: () => pkg }).refs).toEqual([]);
  });
});
