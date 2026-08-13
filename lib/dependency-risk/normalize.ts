import type {
  AffectedRelationship,
  DependencyRelationship,
  PackageVersion,
  Severity,
  Vulnerability,
} from "../cognodb/types";
import type { DepsDevGraph } from "../sources/deps-dev";
import type { OsvVulnerability } from "../sources/osv";

export function packageVersionId(name: string, version: string): string {
  return `npm:${name}@${version}`;
}

export function normalizeDependencyGraph(
  graph: DepsDevGraph,
  configuredRoot: { name: string; version: string },
): { packages: PackageVersion[]; dependencies: DependencyRelationship[] } {
  if (!graph.nodes.length) throw new Error(`deps.dev returned no nodes for ${configuredRoot.name}@${configuredRoot.version}.`);

  const rootKey = graph.nodes[0].versionKey;
  const expectedId = packageVersionId(configuredRoot.name, configuredRoot.version);
  const canonicalRootId = packageVersionId(rootKey.name, rootKey.version);
  if (rootKey.system !== "NPM" || canonicalRootId !== expectedId) {
    throw new Error(`deps.dev returned an unexpected root for ${configuredRoot.name}@${configuredRoot.version}.`);
  }

  const packages = new Map<string, PackageVersion>();
  for (const node of graph.nodes) {
    if (node.versionKey.system !== "NPM") throw new Error("The dependency graph contains a non-npm package.");
    const id = packageVersionId(node.versionKey.name, node.versionKey.version);
    packages.set(id, {
      id,
      ecosystem: "npm",
      name: node.versionKey.name,
      version: node.versionKey.version,
      isRoot: id === canonicalRootId,
    });
  }

  const dependencies = new Map<string, DependencyRelationship>();
  for (const edge of graph.edges) {
    const source = graph.nodes[edge.fromNode];
    const target = graph.nodes[edge.toNode];
    if (!source || !target) throw new Error("deps.dev returned an edge with an invalid node index.");
    const relationship: DependencyRelationship = {
      sourceId: packageVersionId(source.versionKey.name, source.versionKey.version),
      targetId: packageVersionId(target.versionKey.name, target.versionKey.version),
      requirement: edge.requirement ?? "",
    };
    const key = `${relationship.sourceId}\u0000${relationship.targetId}`;
    const current = dependencies.get(key);
    if (!current || (!current.requirement && relationship.requirement)) dependencies.set(key, relationship);
  }

  return { packages: [...packages.values()], dependencies: [...dependencies.values()] };
}

export function mergeNormalizedGraphs(
  graphs: Array<{ packages: PackageVersion[]; dependencies: DependencyRelationship[] }>,
): { packages: PackageVersion[]; dependencies: DependencyRelationship[] } {
  const packages = new Map<string, PackageVersion>();
  const dependencies = new Map<string, DependencyRelationship>();
  for (const graph of graphs) {
    for (const pkg of graph.packages) {
      const current = packages.get(pkg.id);
      packages.set(pkg.id, { ...pkg, isRoot: pkg.isRoot || current?.isRoot === true });
    }
    for (const relationship of graph.dependencies) {
      const key = `${relationship.sourceId}\u0000${relationship.targetId}`;
      const current = dependencies.get(key);
      if (!current || (!current.requirement && relationship.requirement)) dependencies.set(key, relationship);
    }
  }
  return { packages: [...packages.values()], dependencies: [...dependencies.values()] };
}

const severities = new Set<Severity>(["LOW", "MODERATE", "MEDIUM", "HIGH", "CRITICAL"]);

export function normalizeVulnerability(record: OsvVulnerability): Vulnerability {
  const candidate = record.database_specific?.severity?.toUpperCase();
  const severity = candidate && severities.has(candidate as Severity) ? candidate as Severity : undefined;
  return {
    id: record.id,
    summary: record.summary?.trim() || "No summary provided by OSV.",
    modified: record.modified ?? "",
    published: record.published ?? "",
    ...(severity ? { severity } : {}),
  };
}

export function normalizeAffectedRelationships(
  matches: Map<string, Set<string>>,
): AffectedRelationship[] {
  const rows = new Map<string, AffectedRelationship>();
  for (const [packageVersionId, vulnerabilityIds] of matches) {
    for (const vulnerabilityId of vulnerabilityIds) {
      const row = { packageVersionId, vulnerabilityId };
      rows.set(`${packageVersionId}\u0000${vulnerabilityId}`, row);
    }
  }
  return [...rows.values()];
}
