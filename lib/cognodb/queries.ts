import type { Record as Neo4jRecord } from "neo4j-driver";
import { executeRead, toNative } from "./client";
import type {
  DependencyPath,
  DirectDependencyImpact,
  DuplicatePackageGroup,
  InstalledPackage,
  ProjectScan,
  ScanCounts,
  ScanSummary,
  Vulnerability,
  VulnerablePackageItem,
} from "./types";

function value<T>(record: Neo4jRecord, key: string): T {
  return toNative(record.get(key)) as T;
}

export async function getScanSummary(scanId: string): Promise<ScanSummary | null> {
  const result = await executeRead(`
    MATCH (scan:ProjectScan {id: $scanId})
    OPTIONAL MATCH (scan)-[:HAS_PACKAGE]->(package:InstalledPackage)
    OPTIONAL MATCH (package)-[:AFFECTED_BY]->(vulnerability:Vulnerability)
    RETURN scan { .* } AS scan,
      count(DISTINCT package) AS installedPackages,
      count(DISTINCT CASE WHEN package.direct THEN package END) AS directDependencies,
      count(DISTINCT CASE WHEN NOT package.direct THEN package END) AS transitiveDependencies,
      count(DISTINCT CASE WHEN vulnerability IS NOT NULL THEN package END) AS vulnerablePackageInstances,
      count(DISTINCT vulnerability) AS uniqueVulnerabilities,
      count(DISTINCT CASE WHEN vulnerability.severity IN ['HIGH', 'CRITICAL'] THEN vulnerability END) AS highSeverityVulnerabilities
  `, { scanId });
  if (!result.records.length) return null;
  const record = result.records[0];
  return {
    scan: value<ProjectScan>(record, "scan"),
    installedPackages: Number(value(record, "installedPackages")),
    directDependencies: Number(value(record, "directDependencies")),
    transitiveDependencies: Number(value(record, "transitiveDependencies")),
    vulnerablePackageInstances: Number(value(record, "vulnerablePackageInstances")),
    uniqueVulnerabilities: Number(value(record, "uniqueVulnerabilities")),
    highSeverityVulnerabilities: Number(value(record, "highSeverityVulnerabilities")),
  };
}

export async function getVulnerablePackages(scanId: string): Promise<VulnerablePackageItem[]> {
  const result = await executeRead(`
    MATCH (scan:ProjectScan {id: $scanId})-[:HAS_PACKAGE]->(package:InstalledPackage)
    MATCH (package)-[:AFFECTED_BY]->(vulnerability:Vulnerability)
    RETURN package { .* } AS package, vulnerability { .* } AS vulnerability, package.depth AS depth
    ORDER BY CASE vulnerability.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'MODERATE' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END,
      depth, toLower(package.name), vulnerability.id
  `, { scanId });
  return result.records.map((record) => ({
    package: value<InstalledPackage>(record, "package"),
    vulnerability: value<Vulnerability>(record, "vulnerability"),
    depth: Number(value(record, "depth")),
  }));
}

export async function getDirectDependencyImpact(scanId: string): Promise<DirectDependencyImpact[]> {
  const result = await executeRead(`
    MATCH (:ProjectScan {id: $scanId})-[impact:ROOT_DEPENDENCY]->(direct:InstalledPackage)
    RETURN direct { .* } AS package,
      impact.transitivePackages AS transitivePackages,
      impact.vulnerablePackages AS vulnerablePackages,
      impact.uniqueVulnerabilities AS uniqueVulnerabilities,
      impact.maxDepth AS maxDepth
    ORDER BY impact.vulnerablePackages DESC, impact.uniqueVulnerabilities DESC,
      impact.transitivePackages DESC, toLower(direct.name)
  `, { scanId });
  return result.records.map((record) => ({
    package: value<InstalledPackage>(record, "package"),
    transitivePackages: Number(value(record, "transitivePackages")),
    vulnerablePackages: Number(value(record, "vulnerablePackages")),
    uniqueVulnerabilities: Number(value(record, "uniqueVulnerabilities")),
    maxDepth: Number(value(record, "maxDepth")),
  }));
}

export async function getDuplicatePackages(scanId: string): Promise<DuplicatePackageGroup[]> {
  const result = await executeRead(`
    MATCH (:ProjectScan {id: $scanId})-[:HAS_PACKAGE]->(package:InstalledPackage)
    WITH package.name AS name, collect(DISTINCT package.version) AS versions, count(package) AS instances
    WHERE size(versions) > 1
    RETURN name, versions, instances
    ORDER BY instances DESC, toLower(name)
  `, { scanId });
  return result.records.map((record) => ({
    name: value<string>(record, "name"),
    versions: value<string[]>(record, "versions").sort(),
    instances: Number(value(record, "instances")),
  }));
}

export async function getDependencyPath(
  scanId: string,
  targetPackageId: string,
  vulnerabilityId?: string,
): Promise<DependencyPath | null> {
  const result = await executeRead(`
    MATCH path=(scan:ProjectScan {id: $scanId})-[rootRelationship:ROOT_DEPENDENCY]->(direct:InstalledPackage)-[:PATH_DEPENDS_ON*0..19]->(target:InstalledPackage {id: $targetPackageId, scanId: $scanId})
    WITH scan, path, rootRelationship, target
    ORDER BY length(path) ASC
    LIMIT 1
    RETURN scan.projectName AS projectName,
      [node IN nodes(path) | node { .* }] AS packages,
      rootRelationship.type AS rootType,
      [relationship IN relationships(path) | relationship { .requirement, .type }] AS relationships
  `, { scanId, targetPackageId });
  if (!result.records.length) return null;
  const record = result.records[0];
  const packages = value<InstalledPackage[]>(record, "packages");
  const relationships = value<Array<{ requirement?: string; type?: string }>>(record, "relationships");
  const rootType = value<string>(record, "rootType");
  let vulnerability: Vulnerability | undefined;
  if (vulnerabilityId) {
    const vulnerabilityResult = await executeRead(`
      MATCH (:ProjectScan {id: $scanId})-[:HAS_PACKAGE]->(target:InstalledPackage {id: $targetPackageId, scanId: $scanId})
      MATCH (target)-[:AFFECTED_BY]->(vulnerability:Vulnerability)
      WHERE vulnerability.id = $vulnerabilityId
      RETURN vulnerability { .* } AS vulnerability
      LIMIT 1
    `, { scanId, targetPackageId, vulnerabilityId });
    if (vulnerabilityResult.records.length) vulnerability = value<Vulnerability>(vulnerabilityResult.records[0], "vulnerability");
  }
  return {
    projectName: value<string>(record, "projectName"),
    steps: packages.map((pkg, index) => ({
      ...pkg,
      requirement: index === 0 ? undefined : relationships[index - 1]?.requirement,
      relationshipType: (index === 0 ? rootType : relationships[index - 1]?.type) as never,
    })),
    ...(vulnerability ? { vulnerability } : {}),
  };
}

export async function getScanCounts(scanId: string): Promise<ScanCounts> {
  const result = await executeRead(`
    MATCH (scan:ProjectScan {id: $scanId})-[:HAS_PACKAGE]->(package:InstalledPackage)
    OPTIONAL MATCH (package)-[dependency:DEPENDS_ON]->(:InstalledPackage)
    OPTIONAL MATCH (package)-[:AFFECTED_BY]->(vulnerability:Vulnerability)
    RETURN count(DISTINCT package) AS installedPackages,
      count(DISTINCT dependency) AS dependencyEdges,
      count(DISTINCT package.name + '\\u0000' + package.version) AS uniquePackageVersions,
      count(DISTINCT vulnerability) AS vulnerabilities,
      count(DISTINCT CASE WHEN vulnerability IS NOT NULL THEN package END) AS affectedPackageInstances
  `, { scanId });
  if (!result.records.length) return { installedPackages: 0, dependencyEdges: 0, uniquePackageVersions: 0, vulnerabilities: 0, affectedPackageInstances: 0 };
  const record = result.records[0];
  return {
    installedPackages: Number(value(record, "installedPackages")),
    dependencyEdges: Number(value(record, "dependencyEdges")),
    uniquePackageVersions: Number(value(record, "uniquePackageVersions")),
    vulnerabilities: Number(value(record, "vulnerabilities")),
    affectedPackageInstances: Number(value(record, "affectedPackageInstances")),
  };
}
