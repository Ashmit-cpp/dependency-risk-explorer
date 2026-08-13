import nextEnv from "@next/env";
import { closeDriver, executeRead, toNative } from "../lib/cognodb/client";
import {
  getDependencies,
  getDependencyPath,
  getGraphCounts,
  getRootSummary,
  getVulnerabilityExposure,
  getVulnerabilityIndex,
} from "../lib/cognodb/queries";

nextEnv.loadEnvConfig(process.cwd());

function requireValue<T>(value: T | null | undefined, message: string): T {
  if (value == null) throw new Error(message);
  return value;
}

async function main() {
  const counts = await getGraphCounts();
  const oldData = await executeRead(`
    MATCH (node)
    WHERE node:Application OR node:Service OR node:Team OR node:Package
    RETURN count(node) AS count
  `);
  const oldCount = Number(toNative(oldData.records[0].get("count")));
  if (oldCount !== 0) throw new Error(`${oldCount} old-domain nodes remain.`);

  const serveId = "npm:serve@14.2.0";
  const targetId = "npm:on-headers@1.0.2";
  const summary = requireValue(await getRootSummary(serveId), "serve@14.2.0 summary was not found.");
  const dependencies = await getDependencies(serveId);
  const exposures = await getVulnerabilityExposure(serveId);
  const vulnerabilityIndex = await getVulnerabilityIndex();
  const path = requireValue(await getDependencyPath(serveId, targetId), "Expected multi-hop path was not found.");
  const expectedPackages = ["serve@14.2.0", "compression@1.7.4", "on-headers@1.0.2"];
  const actualPackages = path.steps.map((step) => `${step.name}@${step.version}`);
  if (actualPackages.join(" -> ") !== expectedPackages.join(" -> ")) {
    throw new Error(`Unexpected vulnerability path: ${actualPackages.join(" -> ")}`);
  }
  const advisory = exposures.find((item) => item.affectedPackage.id === targetId && item.vulnerability.id === "GHSA-76c9-3jph-rj3q");
  if (!advisory) throw new Error("Expected GHSA-76c9-3jph-rj3q exposure was not found.");
  const representative = requireValue(dependencies.find((dependency) => dependency.depth >= 2), "No 2+ hop dependency was found.");
  const representativePath = requireValue(await getDependencyPath(serveId, representative.id), "Representative dependency path failed.");

  console.log("CognoDB verification passed");
  console.log(`  ${counts.packageVersions} PackageVersion nodes`);
  console.log(`  ${counts.vulnerabilities} Vulnerability nodes`);
  console.log(`  ${counts.dependsOn} DEPENDS_ON relationships`);
  console.log(`  ${counts.affectedBy} AFFECTED_BY relationships`);
  console.log(`  ${summary.totalDependencies} dependencies reachable from serve@14.2.0`);
  console.log(`  ${exposures.length} vulnerability exposures reachable from serve@14.2.0`);
  console.log(`  ${vulnerabilityIndex.length} vulnerabilities returned by the global index`);
  console.log(`  2+ hop path: ${representativePath.steps.map((step) => `${step.name}@${step.version}`).join(" -> ")}`);
  console.log(`  vulnerability path: ${actualPackages.join(" -> ")} -> ${advisory.vulnerability.id}`);
  console.log("  old-domain nodes: 0");
}

main()
  .catch((error: unknown) => {
    console.error(error instanceof Error ? `Verification failed: ${error.message}` : "Verification failed.");
    process.exitCode = 1;
  })
  .finally(closeDriver);
