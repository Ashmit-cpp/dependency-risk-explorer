import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { LockfileError } from "../lib/lockfile/errors";
import { parsePackageLock } from "../lib/lockfile/parser";
import { resolvePackageLock } from "../lib/lockfile/resolver";
import { MAX_LOCKFILE_BYTES, processScan } from "../lib/scan/process-scan";

const fixture = (name: string) => readFile(new URL(`./fixtures/${name}`, import.meta.url), "utf8");

test("parses v2/v3 roots and rejects malformed lockfiles", () => {
  assert.equal(parsePackageLock('{"lockfileVersion":3,"packages":{"":{"name":"empty"},"node_modules/a":{"version":"1"}}}').lockfileVersion, 3);
  assert.throws(() => parsePackageLock("not json"), (error: unknown) => error instanceof LockfileError && error.code === "INVALID_JSON");
  assert.throws(() => parsePackageLock('{"packages":{"":{},"node_modules/a":{"version":"1"}}}'), /missing lockfileVersion/);
  assert.throws(() => parsePackageLock('{"lockfileVersion":1,"packages":{"":{},"node_modules/a":{"version":"1"}}}'), /Only npm package-lock versions 2 and 3/);
});

test("resolves nested and hoisted dependencies without collapsing duplicate versions", async () => {
  const graph = resolvePackageLock(parsePackageLock(await fixture("resolution-package-lock.json")), "scan");
  assert.equal(graph.packages.length, 6);
  const nested = graph.packages.find((pkg) => pkg.packagePath === "node_modules/a/node_modules/shared")!;
  const hoisted = graph.packages.find((pkg) => pkg.packagePath === "node_modules/shared")!;
  assert.notEqual(nested.id, hoisted.id);
  assert.equal(graph.dependencies.find((edge) => edge.sourceId.endsWith("node_modules/a") && edge.targetId === nested.id)?.requirement, "1.0.0");
  assert.equal(graph.dependencies.find((edge) => edge.sourceId.endsWith("node_modules/b") && edge.targetId === hoisted.id)?.requirement, "2.0.0");
});

test("classifies production and development roots and preserves scoped names", async () => {
  const graph = resolvePackageLock(parsePackageLock(await fixture("resolution-package-lock.json")), "scan");
  assert.equal(graph.packages.find((pkg) => pkg.name === "dev-only")?.directType, "development");
  assert.equal(graph.packages.find((pkg) => pkg.name === "@scope/tool")?.directType, "production");
  assert.equal(graph.rootDependencies.length, 4);
});

test("skips missing optional/peer dependencies and rejects missing required dependencies", async () => {
  const parsed = parsePackageLock(await fixture("resolution-package-lock.json"));
  const graph = resolvePackageLock(parsed, "scan");
  assert.equal(graph.dependencies.some((edge) => edge.requirement === "^1.0.0"), false);
  parsed.packages["node_modules/a"].dependencies = { absent: "1.0.0" };
  assert.throws(() => resolvePackageLock(parsed, "scan"), /Could not resolve absent/);
});

test("resolves workspace link metadata onto its installed node_modules path", async () => {
  const graph = resolvePackageLock(parsePackageLock(await fixture("link-package-lock.json")), "scan");
  const linked = graph.packages.find((pkg) => pkg.name === "workspace-pkg")!;
  assert.equal(linked.version, "1.2.3");
  assert.equal(linked.packagePath, "node_modules/workspace-pkg");
  assert.equal(graph.dependencies.length, 1);
});

test("rejects oversized lockfiles before external work", async () => {
  await assert.rejects(() => processScan("x".repeat(MAX_LOCKFILE_BYTES + 1)), (error: unknown) => error instanceof LockfileError && error.code === "FILE_TOO_LARGE");
});
