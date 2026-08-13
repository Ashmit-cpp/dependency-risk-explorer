import nextEnv from "@next/env";
import type { ManagedTransaction } from "neo4j-driver";
import { closeDriver, executeRead, executeWrite, executeWriteTransaction, toNative } from "../lib/cognodb/client";
import type { DependencyRiskGraph, GraphCounts } from "../lib/cognodb/types";
import { ROOT_PACKAGES } from "../lib/dependency-risk/config";
import {
  mergeNormalizedGraphs,
  normalizeAffectedRelationships,
  normalizeDependencyGraph,
  normalizeVulnerability,
} from "../lib/dependency-risk/normalize";
import { fetchDependencyGraph } from "../lib/sources/deps-dev";
import { fetchVulnerabilityDetails, queryOsvForPackages } from "../lib/sources/osv";

nextEnv.loadEnvConfig(process.cwd());

const oldConstraints = ["application_id", "service_id", "package_id", "team_id", "vulnerability_id"];

async function fetchPublicGraph(): Promise<DependencyRiskGraph> {
  const normalizedGraphs = [];
  for (const root of ROOT_PACKAGES) {
    console.log(`Importing ${root.name}@${root.version}`);
    const graph = await fetchDependencyGraph(root.name, root.version);
    const normalized = normalizeDependencyGraph(graph, root);
    normalizedGraphs.push(normalized);
    console.log(`  ${normalized.packages.length} package versions`);
    console.log(`  ${normalized.dependencies.length} dependency relationships`);
  }

  const merged = mergeNormalizedGraphs(normalizedGraphs);
  console.log("\nQuerying OSV");
  const matches = await queryOsvForPackages(merged.packages);
  const vulnerabilityIds = [...new Set([...matches.values()].flatMap((ids) => [...ids]))].sort();
  const records = await fetchVulnerabilityDetails(vulnerabilityIds);
  const affectedBy = normalizeAffectedRelationships(matches);
  console.log(`  ${merged.packages.length} versions checked`);
  console.log(`  ${matches.size} affected package versions`);
  console.log(`  ${vulnerabilityIds.length} unique vulnerabilities`);

  return {
    ...merged,
    vulnerabilities: records.map(normalizeVulnerability),
    affectedBy,
  };
}

async function writeSnapshot(graph: DependencyRiskGraph): Promise<GraphCounts> {
  for (const name of oldConstraints) await executeWrite(`DROP CONSTRAINT ${name} IF EXISTS`);
  await executeWrite("CREATE CONSTRAINT package_version_id IF NOT EXISTS FOR (n:PackageVersion) REQUIRE n.id IS UNIQUE");
  await executeWrite("CREATE CONSTRAINT vulnerability_id IF NOT EXISTS FOR (n:Vulnerability) REQUIRE n.id IS UNIQUE");

  await executeWriteTransaction(async (transaction) => {
    await transaction.run("MATCH (n) DETACH DELETE n");
    await mergePackages(transaction, graph);
    await mergeVulnerabilities(transaction, graph);
    await mergeDependencies(transaction, graph);
    await mergeAffectedBy(transaction, graph);
  });
  return readCommittedCounts();
}

async function readCommittedCounts(): Promise<GraphCounts> {
  const queries = await Promise.all([
    executeRead("MATCH (node:PackageVersion) RETURN count(node) AS count"),
    executeRead("MATCH (node:Vulnerability) RETURN count(node) AS count"),
    executeRead("MATCH ()-[relationship:DEPENDS_ON]->() RETURN count(relationship) AS count"),
    executeRead("MATCH ()-[relationship:AFFECTED_BY]->() RETURN count(relationship) AS count"),
  ]);
  const count = (index: number) => Number(toNative(queries[index].records[0].get("count")));
  return { packageVersions: count(0), vulnerabilities: count(1), dependsOn: count(2), affectedBy: count(3) };
}

async function mergePackages(transaction: ManagedTransaction, graph: DependencyRiskGraph) {
  await transaction.run(`
    UNWIND $rows AS item
    MERGE (node:PackageVersion {id: item.id})
    SET node.ecosystem = item.ecosystem, node.name = item.name,
      node.version = item.version, node.isRoot = item.isRoot
  `, { rows: graph.packages });
}

async function mergeVulnerabilities(transaction: ManagedTransaction, graph: DependencyRiskGraph) {
  await transaction.run(`
    UNWIND $rows AS item
    MERGE (node:Vulnerability {id: item.id})
    SET node.summary = item.summary, node.modified = item.modified,
      node.published = item.published, node.severity = item.severity
  `, { rows: graph.vulnerabilities });
}

async function mergeDependencies(transaction: ManagedTransaction, graph: DependencyRiskGraph) {
  await transaction.run(`
    UNWIND $rows AS item
    MATCH (source:PackageVersion {id: item.sourceId})
    MATCH (target:PackageVersion {id: item.targetId})
    MERGE (source)-[relationship:DEPENDS_ON]->(target)
    SET relationship.requirement = item.requirement
  `, { rows: graph.dependencies });
}

async function mergeAffectedBy(transaction: ManagedTransaction, graph: DependencyRiskGraph) {
  await transaction.run(`
    UNWIND $rows AS item
    MATCH (source:PackageVersion {id: item.packageVersionId})
    MATCH (target:Vulnerability {id: item.vulnerabilityId})
    MERGE (source)-[:AFFECTED_BY]->(target)
  `, { rows: graph.affectedBy });
}

async function main() {
  const graph = await fetchPublicGraph();
  console.log("\nWriting CognoDB graph");
  const counts = await writeSnapshot(graph);
  console.log("  done");
  console.log(`  ${counts.packageVersions} PackageVersion nodes`);
  console.log(`  ${counts.vulnerabilities} Vulnerability nodes`);
  console.log(`  ${counts.dependsOn} DEPENDS_ON relationships`);
  console.log(`  ${counts.affectedBy} AFFECTED_BY relationships`);
}

main()
  .catch((error: unknown) => {
    console.error(error instanceof Error ? `Import failed: ${error.message}` : "Import failed.");
    process.exitCode = 1;
  })
  .finally(closeDriver);
