import { executeRead, toNative } from "../cognodb/client";
import { writeScanAnalysis } from "../cognodb/writes";
import type {
  AffectedRelationship,
  DependencyRelationship,
  InstalledPackage,
  RootDependencyRelationship,
} from "../cognodb/types";
import { analyzeDependencyStructure, applyVulnerabilityImpact } from "./analyze-dependencies";

function native<T>(value: unknown): T {
  return toNative(value) as T;
}

export async function getScansNeedingAnalysis(): Promise<string[]> {
  const result = await executeRead(`
    MATCH (scan:ProjectScan)
    WHERE scan.analysisVersion IS NULL OR scan.analysisVersion <> 2
    RETURN scan.id AS scanId
    ORDER BY scan.createdAt, scan.id
  `);
  return result.records.map((record) => String(record.get("scanId")));
}

export async function migrateScanAnalysis(scanId: string): Promise<void> {
  const [packageResult, rootResult, dependencyResult, affectedResult] = await Promise.all([
    executeRead(`
      MATCH (:ProjectScan {id: $scanId})-[:HAS_PACKAGE]->(package:InstalledPackage)
      RETURN package { .* } AS package
      ORDER BY package.id
    `, { scanId }),
    executeRead(`
      MATCH (:ProjectScan {id: $scanId})-[root:ROOT_DEPENDENCY]->(target:InstalledPackage)
      RETURN target.id AS targetId, root.type AS type
      ORDER BY target.id
    `, { scanId }),
    executeRead(`
      MATCH (source:InstalledPackage {scanId: $scanId})-[dependency:DEPENDS_ON]->(target:InstalledPackage {scanId: $scanId})
      RETURN source.id AS sourceId, target.id AS targetId,
        dependency.requirement AS requirement, dependency.type AS type
      ORDER BY source.id, target.id, dependency.type
    `, { scanId }),
    executeRead(`
      MATCH (package:InstalledPackage {scanId: $scanId})-[:AFFECTED_BY]->(vulnerability:Vulnerability)
      RETURN package.id AS packageId, vulnerability.id AS vulnerabilityId
    `, { scanId }),
  ]);

  const packages = packageResult.records.map((record) => ({
    ...native<InstalledPackage>(record.get("package")),
    depth: 0,
  }));
  const rootDependencies: RootDependencyRelationship[] = rootResult.records.map((record) => ({
    targetId: String(record.get("targetId")),
    type: String(record.get("type")) as RootDependencyRelationship["type"],
    transitivePackages: 0,
    vulnerablePackages: 0,
    uniqueVulnerabilities: 0,
    maxDepth: 1,
  }));
  const dependencies: DependencyRelationship[] = dependencyResult.records.map((record) => ({
    sourceId: String(record.get("sourceId")),
    targetId: String(record.get("targetId")),
    requirement: String(record.get("requirement") ?? ""),
    type: String(record.get("type")) as DependencyRelationship["type"],
  }));
  const affectedBy: AffectedRelationship[] = affectedResult.records.map((record) => ({
    packageId: String(record.get("packageId")),
    vulnerabilityId: String(record.get("vulnerabilityId")),
  }));

  const analysis = analyzeDependencyStructure({ packages, rootDependencies, dependencies });
  await writeScanAnalysis(scanId, {
    packages: analysis.packages,
    rootDependencies: applyVulnerabilityImpact(analysis, affectedBy),
    canonicalPaths: analysis.canonicalPaths,
  });
}
