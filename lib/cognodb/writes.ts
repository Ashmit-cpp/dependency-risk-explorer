import type { ManagedTransaction } from "neo4j-driver";
import { executeWrite, executeWriteTransaction } from "./client";
import type { CanonicalPathRelationship, InstalledPackage, RootDependencyRelationship, ScanGraph } from "./types";

const BATCH_SIZE = 1_000;

async function inBatches<T>(rows: T[], work: (batch: T[]) => Promise<unknown>) {
  for (let start = 0; start < rows.length; start += BATCH_SIZE) {
    await work(rows.slice(start, start + BATCH_SIZE));
  }
}

export async function ensureSchema(): Promise<void> {
  await executeWrite("MATCH (legacy:PackageVersion) DETACH DELETE legacy");
  await executeWrite(`
    MATCH (vulnerability:Vulnerability)
    OPTIONAL MATCH (:InstalledPackage)-[affected:AFFECTED_BY]->(vulnerability)
    WITH vulnerability, count(affected) AS references
    WHERE references = 0
    DELETE vulnerability
  `);
  await executeWrite("CREATE CONSTRAINT project_scan_id IF NOT EXISTS FOR (n:ProjectScan) REQUIRE n.id IS UNIQUE");
  await executeWrite("CREATE CONSTRAINT installed_package_id IF NOT EXISTS FOR (n:InstalledPackage) REQUIRE n.id IS UNIQUE");
  await executeWrite("CREATE CONSTRAINT vulnerability_id IF NOT EXISTS FOR (n:Vulnerability) REQUIRE n.id IS UNIQUE");
}

async function removeScanInTransaction(transaction: ManagedTransaction, scanId: string) {
  await transaction.run(`
    MATCH (scan:ProjectScan {id: $scanId})
    OPTIONAL MATCH (scan)-[:HAS_PACKAGE]->(package:InstalledPackage)
    DETACH DELETE scan, package
  `, { scanId });
}

export async function writeScan(graph: ScanGraph): Promise<void> {
  await ensureSchema();
  await executeWriteTransaction(async (transaction) => {
    await removeScanInTransaction(transaction, graph.scan.id);
    await transaction.run(`
      CREATE (scan:ProjectScan)
      SET scan = $scan
    `, { scan: graph.scan });

    await inBatches(graph.packages, (rows) => transaction.run(`
      UNWIND $rows AS item
      MATCH (scan:ProjectScan {id: item.scanId})
      CREATE (package:InstalledPackage)
      SET package = item
      CREATE (scan)-[:HAS_PACKAGE]->(package)
    `, { rows }));

    await inBatches(graph.vulnerabilities, (rows) => transaction.run(`
      UNWIND $rows AS item
      MERGE (vulnerability:Vulnerability {id: item.id})
      SET vulnerability.summary = item.summary,
        vulnerability.modified = item.modified,
        vulnerability.published = item.published,
        vulnerability.severity = item.severity
    `, { rows }));

    await inBatches(graph.rootDependencies, (rows) => transaction.run(`
      UNWIND $rows AS item
      MATCH (scan:ProjectScan {id: $scanId})
      MATCH (target:InstalledPackage {id: item.targetId, scanId: $scanId})
      CREATE (scan)-[:ROOT_DEPENDENCY {
        type: item.type,
        transitivePackages: item.transitivePackages,
        vulnerablePackages: item.vulnerablePackages,
        uniqueVulnerabilities: item.uniqueVulnerabilities,
        maxDepth: item.maxDepth
      }]->(target)
    `, { rows, scanId: graph.scan.id }));

    await inBatches(graph.dependencies, (rows) => transaction.run(`
      UNWIND $rows AS item
      MATCH (source:InstalledPackage {id: item.sourceId, scanId: $scanId})
      MATCH (target:InstalledPackage {id: item.targetId, scanId: $scanId})
      CREATE (source)-[:DEPENDS_ON {requirement: item.requirement, type: item.type}]->(target)
    `, { rows, scanId: graph.scan.id }));

    await inBatches(graph.canonicalPaths, (rows) => transaction.run(`
      UNWIND $rows AS item
      MATCH (source:InstalledPackage {id: item.sourceId, scanId: $scanId})
      MATCH (target:InstalledPackage {id: item.targetId, scanId: $scanId})
      CREATE (source)-[:PATH_DEPENDS_ON {requirement: item.requirement, type: item.type}]->(target)
    `, { rows, scanId: graph.scan.id }));

    await inBatches(graph.affectedBy, (rows) => transaction.run(`
      UNWIND $rows AS item
      MATCH (source:InstalledPackage {id: item.packageId, scanId: $scanId})
      MATCH (target:Vulnerability {id: item.vulnerabilityId})
      CREATE (source)-[:AFFECTED_BY]->(target)
    `, { rows, scanId: graph.scan.id }));
  });
}

export async function deleteScan(scanId: string): Promise<void> {
  await executeWriteTransaction(async (transaction) => {
    await removeScanInTransaction(transaction, scanId);
    await transaction.run(`
      MATCH (vulnerability:Vulnerability)
      OPTIONAL MATCH (:InstalledPackage)-[affected:AFFECTED_BY]->(vulnerability)
      WITH vulnerability, count(affected) AS references
      WHERE references = 0
      DELETE vulnerability
    `);
  });
}

export async function writeScanAnalysis(scanId: string, analysis: {
  packages: InstalledPackage[];
  rootDependencies: RootDependencyRelationship[];
  canonicalPaths: CanonicalPathRelationship[];
}): Promise<void> {
  await executeWriteTransaction(async (transaction) => {
    await transaction.run(`
      MATCH (:ProjectScan {id: $scanId})-[:HAS_PACKAGE]->(package:InstalledPackage)
      MATCH (package)-[path:PATH_DEPENDS_ON]->(:InstalledPackage)
      DELETE path
    `, { scanId });
    await inBatches(analysis.packages, (rows) => transaction.run(`
      UNWIND $rows AS item
      MATCH (package:InstalledPackage {id: item.id, scanId: $scanId})
      SET package.depth = item.depth
    `, { rows, scanId }));
    await inBatches(analysis.rootDependencies, (rows) => transaction.run(`
      UNWIND $rows AS item
      MATCH (scan:ProjectScan {id: $scanId})-[impact:ROOT_DEPENDENCY]->(target:InstalledPackage {id: item.targetId, scanId: $scanId})
      SET impact.type = item.type,
        impact.transitivePackages = item.transitivePackages,
        impact.vulnerablePackages = item.vulnerablePackages,
        impact.uniqueVulnerabilities = item.uniqueVulnerabilities,
        impact.maxDepth = item.maxDepth
    `, { rows, scanId }));
    await inBatches(analysis.canonicalPaths, (rows) => transaction.run(`
      UNWIND $rows AS item
      MATCH (source:InstalledPackage {id: item.sourceId, scanId: $scanId})
      MATCH (target:InstalledPackage {id: item.targetId, scanId: $scanId})
      CREATE (source)-[:PATH_DEPENDS_ON {requirement: item.requirement, type: item.type}]->(target)
    `, { rows, scanId }));
    await transaction.run(`
      MATCH (scan:ProjectScan {id: $scanId})
      SET scan.analysisVersion = 2
    `, { scanId });
  });
}
