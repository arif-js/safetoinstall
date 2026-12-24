import { describe, expect, it } from "vitest";
import { pickNpmVersion } from "../../src/engine/versions.js";
import { normalizePyName } from "../../src/sources/pypi.js";
import { pickPyVersion, comparePy, pySatisfies } from "../../src/util/pep440.js";
import { makePackument, DAY, FakeNet, makeGuard } from "../helpers/net.js";

const p = makePackument(
  "ranged",
  [
    { version: "1.2.0", ago: 900 * DAY },
    { version: "1.2.5", ago: 800 * DAY },
    { version: "1.3.0", ago: 700 * DAY },
    { version: "2.0.0", ago: 600 * DAY },
    { version: "2.1.0", ago: 500 * DAY },
    { version: "3.0.0-beta.1", ago: 100 * DAY },
    { version: "2.2.0", ago: 50 * DAY, deprecated: "broken" },
  ],
  { latest: "2.1.0", tags: { next: "3.0.0-beta.1" } },
);

describe("11. version ranges and dist tags", () => {
  it.each([
    ["", "2.1.0"],
    ["latest", "2.1.0"],
    ["next", "3.0.0-beta.1"],
    ["^1.2", "1.3.0"],
    ["~1.2.0", "1.2.5"],
    ["^2", "2.1.0"],
    [">=2.1.0", "2.1.0"],
    ["1.2.5", "1.2.5"],
    ["2.x", "2.1.0"],
    ["*", "2.1.0"],
  ])("%s picks %s", (spec, want) => {
    expect(pickNpmVersion(p, spec)).toBe(want);
  });

  it("skips deprecated versions when another matches", () => {
    expect(pickNpmVersion(p, ">2.1.0 <3.0.0-0")).toBe("2.2.0");
    const q = { ...p, "dist-tags": { latest: "1.3.0" } };
    expect(pickNpmVersion(q, "^2")).toBe("2.1.0");
  });

  it("returns nothing for a range nobody published", () => {
    expect(pickNpmVersion(p, "^9")).toBeUndefined();
  });

  it("pip picks the highest final release that matches", () => {
    const vs = ["1.0", "1.1", "1.1.post1", "2.0rc1", "2.0", "2.1.dev0"];
    expect(pickPyVersion(vs, "")).toBe("2.0");
    expect(pickPyVersion(vs, "<2")).toBe("1.1.post1");
    expect(pickPyVersion(vs, "~=1.0")).toBe("1.1.post1");
    expect(pickPyVersion(vs, "==2.0rc1")).toBe("2.0rc1");
    expect(pickPyVersion(vs, "==1.*")).toBe("1.1.post1");
    expect(comparePy("2.0rc1", "2.0")).toBeLessThan(0);
    expect(pySatisfies("1.4.2", ">=1.4,!=1.4.1")).toBe(true);
  });
});

describe("12. Python name normalization", () => {
  it("treats my_pkg, my-pkg and My.Pkg as one name", () => {
    expect(new Set(["my_pkg", "my-pkg", "My.Pkg", "MY__pkg"].map(normalizePyName))).toEqual(new Set(["my-pkg"]));
  });

  it("looks up one PyPI URL for all spellings", async () => {
    const net = new FakeNet().pypi({ info: { name: "my-pkg", version: "1.0", summary: "x" }, releases: { "1.0": [{ packagetype: "bdist_wheel", filename: "my_pkg-1.0-py3-none-any.whl", url: "u", upload_time_iso_8601: new Date(Date.parse("2024-01-01")).toISOString() }] } });
    const g = makeGuard(net);
    for (const n of ["my_pkg", "My.Pkg", "my-pkg"]) expect((await g.checkPackage(n, "pypi")).name).toBe("my-pkg");
    expect(new Set(net.calls.filter((c) => c.url.includes("pypi.org")).map((c) => c.url))).toEqual(new Set(["https://pypi.org/pypi/my-pkg/json"]));
  });
});
