import type {
  AffectedRelationship,
  CanonicalPathRelationship,
  DependencyRelationship,
  InstalledPackage,
  RootDependencyRelationship,
} from "../cognodb/types";

export interface StructuralAnalysis {
  packages: InstalledPackage[];
  rootDependencies: RootDependencyRelationship[];
  canonicalPaths: CanonicalPathRelationship[];
  reachability: Map<string, Map<string, number>>;
  visitedStates: number;
}

type QueueState = {
  rootId: string;
  packageId: string;
  depth: number;
  incoming?: DependencyRelationship;
};

function compareEdges(a: DependencyRelationship, b: DependencyRelationship): number {
  return a.targetId.localeCompare(b.targetId)
    || a.type.localeCompare(b.type)
    || a.requirement.localeCompare(b.requirement);
}

export function analyzeDependencyStructure(input: {
  packages: InstalledPackage[];
  rootDependencies: RootDependencyRelationship[];
  dependencies: DependencyRelationship[];
}): StructuralAnalysis {
  const packagesById = new Map(input.packages.map((pkg) => [pkg.id, { ...pkg }]));
  const adjacency = new Map<string, DependencyRelationship[]>();
  for (const edge of input.dependencies) {
    const rows = adjacency.get(edge.sourceId) ?? [];
    rows.push(edge);
    adjacency.set(edge.sourceId, rows);
  }
  for (const rows of adjacency.values()) rows.sort(compareEdges);

  const roots = [...input.rootDependencies].sort((a, b) => a.targetId.localeCompare(b.targetId));
  const queue: QueueState[] = roots.map((root) => ({ rootId: root.targetId, packageId: root.targetId, depth: 1 }));
  const visitedPairs = new Set<string>();
  const reachability = new Map<string, Map<string, number>>();
  const minimumDepth = new Map<string, number>();
  const canonicalParent = new Map<string, DependencyRelationship>();

  let cursor = 0;
  while (cursor < queue.length) {
    const state = queue[cursor++];
    const pairKey = `${state.rootId}\u0000${state.packageId}`;
    if (visitedPairs.has(pairKey)) continue;
    visitedPairs.add(pairKey);

    const rootPackages = reachability.get(state.rootId) ?? new Map<string, number>();
    rootPackages.set(state.packageId, state.depth);
    reachability.set(state.rootId, rootPackages);

    const currentMinimum = minimumDepth.get(state.packageId);
    if (currentMinimum == null || state.depth < currentMinimum) {
      minimumDepth.set(state.packageId, state.depth);
      if (state.incoming) canonicalParent.set(state.packageId, state.incoming);
      else canonicalParent.delete(state.packageId);
    }

    for (const edge of adjacency.get(state.packageId) ?? []) {
      queue.push({ rootId: state.rootId, packageId: edge.targetId, depth: state.depth + 1, incoming: edge });
    }
  }

  const packages = [...packagesById.values()].map((pkg) => ({
    ...pkg,
    depth: minimumDepth.get(pkg.id) ?? 0,
  }));
  const canonicalPaths = [...canonicalParent.values()].map((edge) => ({ ...edge }));
  const rootDependencies = roots.map((root) => {
    const reachable = reachability.get(root.targetId) ?? new Map([[root.targetId, 1]]);
    return {
      ...root,
      transitivePackages: Math.max(0, reachable.size - 1),
      maxDepth: Math.max(1, ...reachable.values()),
    };
  });

  return { packages, rootDependencies, canonicalPaths, reachability, visitedStates: visitedPairs.size };
}

export function applyVulnerabilityImpact(
  analysis: StructuralAnalysis,
  affectedBy: AffectedRelationship[],
): RootDependencyRelationship[] {
  const vulnerabilitiesByPackage = new Map<string, Set<string>>();
  for (const affected of affectedBy) {
    const ids = vulnerabilitiesByPackage.get(affected.packageId) ?? new Set<string>();
    ids.add(affected.vulnerabilityId);
    vulnerabilitiesByPackage.set(affected.packageId, ids);
  }

  return analysis.rootDependencies.map((root) => {
    const vulnerablePackages = new Set<string>();
    const vulnerabilities = new Set<string>();
    for (const packageId of analysis.reachability.get(root.targetId)?.keys() ?? []) {
      const ids = vulnerabilitiesByPackage.get(packageId);
      if (!ids?.size) continue;
      vulnerablePackages.add(packageId);
      for (const id of ids) vulnerabilities.add(id);
    }
    return {
      ...root,
      vulnerablePackages: vulnerablePackages.size,
      uniqueVulnerabilities: vulnerabilities.size,
    };
  });
}
