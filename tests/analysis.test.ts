import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import type { DependencyRelationship, InstalledPackage, RootDependencyRelationship } from "../lib/cognodb/types";
import { parsePackageLock } from "../lib/lockfile/parser";
import { resolvePackageLock } from "../lib/lockfile/resolver";
import { analyzeDependencyStructure, applyVulnerabilityImpact } from "../lib/scan/analyze-dependencies";

const pkg = (id: string, direct = false): InstalledPackage => ({
  id,
  scanId: "scan",
  name: id,
  version: "1.0.0",
  packagePath: `node_modules/${id}`,
  direct,
  ...(direct ? { directType: "production" as const } : {}),
  depth: 0,
});

const root = (targetId: string): RootDependencyRelationship => ({
  targetId,
  type: "production",
  transitivePackages: 0,
  vulnerablePackages: 0,
  uniqueVulnerabilities: 0,
  maxDepth: 1,
});

const edge = (sourceId: string, targetId: string, type: DependencyRelationship["type"] = "dependency"): DependencyRelationship => ({
  sourceId,
  targetId,
  type,
  requirement: "1.0.0",
});

test("combined BFS terminates cycles, visits each root/package pair once, and uses deterministic parents", () => {
  const analysis = analyzeDependencyStructure({
    packages: [pkg("a", true), pkg("b", true), pkg("shared"), pkg("cycle"), pkg("leaf")],
    rootDependencies: [root("b"), root("a")],
    dependencies: [
      edge("a", "shared"),
      edge("b", "shared", "peer"),
      edge("shared", "cycle", "optional"),
      edge("cycle", "shared"),
      edge("cycle", "leaf"),
    ],
  });

  assert.equal(analysis.visitedStates, 8);
  assert.deepEqual(Object.fromEntries(analysis.packages.map((item) => [item.id, item.depth])), {
    a: 1, b: 1, shared: 2, cycle: 3, leaf: 4,
  });
  assert.equal(analysis.canonicalPaths.find((item) => item.targetId === "shared")?.sourceId, "a");
  assert.equal(analysis.canonicalPaths.filter((item) => item.targetId === "shared").length, 1);
  assert.deepEqual(analysis.rootDependencies.map((item) => [item.targetId, item.transitivePackages, item.maxDepth]), [
    ["a", 3, 4],
    ["b", 3, 4],
  ]);
});

test("vulnerability impact counts shared exposure once per root", () => {
  const analysis = analyzeDependencyStructure({
    packages: [pkg("a", true), pkg("b", true), pkg("shared")],
    rootDependencies: [root("a"), root("b")],
    dependencies: [edge("a", "shared"), edge("b", "shared")],
  });
  const impact = applyVulnerabilityImpact(analysis, [
    { packageId: "shared", vulnerabilityId: "OSV-1" },
    { packageId: "shared", vulnerabilityId: "OSV-1" },
    { packageId: "shared", vulnerabilityId: "OSV-2" },
  ]);
  assert.deepEqual(impact.map((item) => [item.targetId, item.vulnerablePackages, item.uniqueVulnerabilities]), [
    ["a", 1, 2],
    ["b", 1, 2],
  ]);
});

test("the current cyclic project lockfile is analyzed without path enumeration", async () => {
  const contents = await readFile(new URL("../package-lock.json", import.meta.url), "utf8");
  const resolved = resolvePackageLock(parsePackageLock(contents), "regression");
  const analysis = analyzeDependencyStructure(resolved);
  assert.equal(analysis.packages.length, 478);
  assert.equal(resolved.dependencies.length, 956);
  assert.ok(analysis.visitedStates <= analysis.packages.length * resolved.rootDependencies.length);
  assert.ok(analysis.packages.every((item) => item.depth >= 1));
});
