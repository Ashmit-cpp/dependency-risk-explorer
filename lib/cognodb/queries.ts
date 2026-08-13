import type { Record as Neo4jRecord } from "neo4j-driver";
import { executeRead, toNative } from "./client";
import type {
  DependencyListItem,
  DependencyPath,
  ExposureItem,
  GraphCounts,
  PackageVersion,
  RootPackage,
  RootSummary,
  Vulnerability,
  VulnerabilityIndexItem,
} from "./types";
import { DEPENDENCY_RESULT_LIMIT } from "../dependency-risk/config";

function value<T>(record: Neo4jRecord, key: string): T {
  return toNative(record.get(key)) as T;
}

function packageFrom(record: Neo4jRecord, key: string): PackageVersion {
  return value<PackageVersion>(record, key);
}

export async function getRootPackages(): Promise<RootPackage[]> {
  const result = await executeRead(`
    MATCH (root:PackageVersion {isRoot: true})
    RETURN root { .* } AS root
    ORDER BY toLower(root.name), root.version
  `);
  return result.records.map((record) => packageFrom(record, "root"));
}

export async function getRootPackageCards(): Promise<RootPackage[]> {
  const roots = await getRootPackages();
  return Promise.all(roots.map(async (root) => {
    const summary = await getRootSummary(root.id);
    return {
      ...root,
      dependencyCount: summary?.totalDependencies ?? 0,
      vulnerabilityCount: summary?.reachableVulnerabilities ?? 0,
    };
  }));
}

export async function getRootSummary(rootPackageId: string): Promise<RootSummary | null> {
  const rootResult = await executeRead(`
    MATCH (root:PackageVersion {id: $rootPackageId, isRoot: true})
    RETURN root { .* } AS root
  `, { rootPackageId });
  if (!rootResult.records.length) return null;

  const [dependencyResult, exposures] = await Promise.all([
    executeRead(`
      MATCH (root:PackageVersion {id: $rootPackageId, isRoot: true})
      MATCH path=(root)-[:DEPENDS_ON*1..8]->(dependency:PackageVersion)
      WITH dependency, min(length(path)) AS depth
      RETURN count(dependency) AS total,
        sum(CASE WHEN depth = 1 THEN 1 ELSE 0 END) AS direct
    `, { rootPackageId }),
    getVulnerabilityExposure(rootPackageId),
  ]);

  const dependencyRecord = dependencyResult.records[0];
  const totalDependencies = Number(value(dependencyRecord, "total"));
  const directDependencies = Number(value(dependencyRecord, "direct"));
  return {
    root: packageFrom(rootResult.records[0], "root"),
    totalDependencies,
    directDependencies,
    transitiveDependencies: totalDependencies - directDependencies,
    vulnerablePackages: new Set(exposures.map((item) => item.affectedPackage.id)).size,
    reachableVulnerabilities: new Set(exposures.map((item) => item.vulnerability.id)).size,
  };
}

export async function getDependencies(
  rootPackageId: string,
  limit = DEPENDENCY_RESULT_LIMIT,
): Promise<DependencyListItem[]> {
  const result = await executeRead(`
    MATCH (root:PackageVersion {id: $rootPackageId, isRoot: true})
    MATCH path=(root)-[:DEPENDS_ON*1..8]->(dependency:PackageVersion)
    WITH dependency, min(length(path)) AS depth
    OPTIONAL MATCH (dependency)-[:AFFECTED_BY]->(vulnerability:Vulnerability)
    RETURN dependency { .* } AS dependency, depth,
      count(DISTINCT vulnerability) AS vulnerabilityCount
    ORDER BY depth, toLower(dependency.name), dependency.version
    LIMIT $limit
  `, { rootPackageId, limit });
  return result.records.map((record) => {
    const depth = Number(value(record, "depth"));
    return {
      ...packageFrom(record, "dependency"),
      depth,
      direct: depth === 1,
      vulnerabilityCount: Number(value(record, "vulnerabilityCount")),
    };
  });
}

export async function getVulnerabilityExposure(rootPackageId: string): Promise<ExposureItem[]> {
  const result = await executeRead(`
    MATCH (root:PackageVersion {id: $rootPackageId, isRoot: true})
    MATCH (root)-[:AFFECTED_BY]->(vulnerability:Vulnerability)
    RETURN vulnerability { .* } AS vulnerability, root { .* } AS affectedPackage, 0 AS depth
    UNION ALL
    MATCH (root:PackageVersion {id: $rootPackageId, isRoot: true})
    MATCH path=(root)-[:DEPENDS_ON*1..8]->(dependency:PackageVersion),
      (dependency)-[:AFFECTED_BY]->(vulnerability:Vulnerability)
    WITH vulnerability, dependency, min(length(path)) AS depth
    RETURN vulnerability { .* } AS vulnerability, dependency { .* } AS affectedPackage, depth
  `, { rootPackageId });
  const unique = new Map<string, ExposureItem>();
  for (const record of result.records) {
    const item = {
      vulnerability: value<Vulnerability>(record, "vulnerability"),
      affectedPackage: packageFrom(record, "affectedPackage"),
      depth: Number(value(record, "depth")),
    };
    unique.set(`${item.vulnerability.id}\u0000${item.affectedPackage.id}`, item);
  }
  return [...unique.values()].sort((a, b) => a.depth - b.depth || a.vulnerability.id.localeCompare(b.vulnerability.id));
}

export async function getDependencyPath(
  rootPackageId: string,
  targetPackageId: string,
): Promise<DependencyPath | null> {
  const result = await executeRead(`
    MATCH path=(root:PackageVersion {id: $rootPackageId, isRoot: true})-[:DEPENDS_ON*1..8]->(target:PackageVersion {id: $targetPackageId})
    WITH path ORDER BY length(path) ASC LIMIT 1
    RETURN [node IN nodes(path) | node { .* }] AS packages,
      [relationship IN relationships(path) | relationship.requirement] AS requirements
  `, { rootPackageId, targetPackageId });
  if (!result.records.length) return null;
  const packages = value<PackageVersion[]>(result.records[0], "packages");
  const requirements = value<string[]>(result.records[0], "requirements");
  return {
    steps: packages.map((pkg, index) => ({
      ...pkg,
      ...(index > 0 ? { requirement: requirements[index - 1] ?? "" } : {}),
    })),
  };
}

export async function getVulnerabilityIndex(): Promise<VulnerabilityIndexItem[]> {
  const [vulnerabilityResult, roots] = await Promise.all([
    executeRead(`
      MATCH (packageVersion:PackageVersion)-[:AFFECTED_BY]->(vulnerability:Vulnerability)
      RETURN vulnerability { .* } AS vulnerability,
        count(DISTINCT packageVersion) AS affectedPackages
      ORDER BY vulnerability.id
    `),
    getRootPackages(),
  ]);
  const exposures = await Promise.all(roots.map(async (root) => ({ root, items: await getVulnerabilityExposure(root.id) })));
  return vulnerabilityResult.records.map((record) => {
    const vulnerability = value<Vulnerability>(record, "vulnerability");
    const reachableRoots = exposures
      .filter(({ items }) => items.some((item) => item.vulnerability.id === vulnerability.id))
      .map(({ root }) => ({ id: root.id, name: root.name, version: root.version }));
    return {
      ...vulnerability,
      affectedPackages: Number(value(record, "affectedPackages")),
      reachableRoots,
    };
  }).sort((a, b) => b.reachableRoots.length - a.reachableRoots.length || a.id.localeCompare(b.id));
}

export async function getGraphCounts(): Promise<GraphCounts> {
  const results = await Promise.all([
    executeRead("MATCH (node:PackageVersion) RETURN count(node) AS count"),
    executeRead("MATCH (node:Vulnerability) RETURN count(node) AS count"),
    executeRead("MATCH ()-[relationship:DEPENDS_ON]->() RETURN count(relationship) AS count"),
    executeRead("MATCH ()-[relationship:AFFECTED_BY]->() RETURN count(relationship) AS count"),
  ]);
  const count = (index: number) => Number(value(results[index].records[0], "count"));
  return { packageVersions: count(0), vulnerabilities: count(1), dependsOn: count(2), affectedBy: count(3) };
}
