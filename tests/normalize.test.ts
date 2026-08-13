import assert from "node:assert/strict";
import test from "node:test";
import type { DepsDevGraph } from "../lib/sources/deps-dev";
import {
  mergeNormalizedGraphs,
  normalizeAffectedRelationships,
  normalizeDependencyGraph,
  normalizeVulnerability,
  packageVersionId,
} from "../lib/dependency-risk/normalize";

function graph(): DepsDevGraph {
  return {
    nodes: [
      { versionKey: { system: "NPM", name: "@scope/root", version: "1.0.0" }, relation: "SELF" },
      { versionKey: { system: "NPM", name: "left-pad", version: "1.3.0" }, relation: "DIRECT" },
      { versionKey: { system: "NPM", name: "left-pad", version: "1.3.0" }, relation: "INDIRECT" },
    ],
    edges: [
      { fromNode: 0, toNode: 1, requirement: "^1.0.0" },
      { fromNode: 0, toNode: 2, requirement: "^1.0.0" },
    ],
  };
}

test("stable IDs preserve scoped npm names", () => {
  assert.equal(packageVersionId("@scope/root", "1.0.0"), "npm:@scope/root@1.0.0");
});

test("normalization marks the configured root and deduplicates repeated package versions", () => {
  const normalized = normalizeDependencyGraph(graph(), { name: "@scope/root", version: "1.0.0" });
  assert.equal(normalized.packages.length, 2);
  assert.equal(normalized.packages.find((pkg) => pkg.name === "@scope/root")?.isRoot, true);
  assert.equal(normalized.packages.find((pkg) => pkg.name === "left-pad")?.isRoot, false);
});

test("deps.dev edges map exact node indexes and deduplicate relationships", () => {
  const normalized = normalizeDependencyGraph(graph(), { name: "@scope/root", version: "1.0.0" });
  assert.deepEqual(normalized.dependencies, [{
    sourceId: "npm:@scope/root@1.0.0",
    targetId: "npm:left-pad@1.3.0",
    requirement: "^1.0.0",
  }]);
});

test("invalid deps.dev edge indexes are rejected", () => {
  const invalid = graph();
  invalid.edges.push({ fromNode: 0, toNode: 99 });
  assert.throws(() => normalizeDependencyGraph(invalid, { name: "@scope/root", version: "1.0.0" }), /invalid node index/);
});

test("merged roots remain roots when a package appears in more than one graph", () => {
  const normalized = normalizeDependencyGraph(graph(), { name: "@scope/root", version: "1.0.0" });
  const merged = mergeNormalizedGraphs([normalized, {
    packages: normalized.packages.map((pkg) => ({ ...pkg, isRoot: false })),
    dependencies: normalized.dependencies,
  }]);
  assert.equal(merged.packages.find((pkg) => pkg.name === "@scope/root")?.isRoot, true);
  assert.equal(merged.dependencies.length, 1);
});

test("OSV severity is omitted when no qualitative source value exists", () => {
  const vulnerability = normalizeVulnerability({
    id: "GHSA-test",
    summary: "Example",
    modified: "2026-01-01T00:00:00Z",
    published: "2025-01-01T00:00:00Z",
  });
  assert.equal("severity" in vulnerability, false);
});

test("affected relationships are unique per package and vulnerability", () => {
  const matches = new Map([["npm:a@1.0.0", new Set(["GHSA-one", "GHSA-one"])]]);
  assert.deepEqual(normalizeAffectedRelationships(matches), [{
    packageVersionId: "npm:a@1.0.0",
    vulnerabilityId: "GHSA-one",
  }]);
});
