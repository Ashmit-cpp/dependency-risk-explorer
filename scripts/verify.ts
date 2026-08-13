import nextEnv from "@next/env";
import { closeDriver } from "../lib/cognodb/client";
import { getDependencyPath, getDirectDependencyImpact, getDuplicatePackages, getScanCounts, getScanSummary, getVulnerablePackages } from "../lib/cognodb/queries";

nextEnv.loadEnvConfig(process.cwd());

async function main() {
  const scanId = process.argv[2] ?? "demo";
  const summary = await getScanSummary(scanId);
  if (!summary) throw new Error(`Scan ${scanId} was not found.`);
  const [counts, vulnerable, impact, duplicates] = await Promise.all([
    getScanCounts(scanId),
    getVulnerablePackages(scanId),
    getDirectDependencyImpact(scanId),
    getDuplicatePackages(scanId),
  ]);
  const target = vulnerable.find((item) => item.depth >= 2) ?? vulnerable[0];
  const path = target ? await getDependencyPath(scanId, target.package.id, target.vulnerability.id) : null;
  if (!path || path.steps.length < 2) throw new Error("A real 2+ hop dependency and vulnerability path was not found.");

  console.log("Dependency Risk verification passed");
  console.log(`  ${counts.installedPackages} installed package instances`);
  console.log(`  ${counts.dependencyEdges} dependency edges`);
  console.log(`  ${counts.uniquePackageVersions} unique package/version combinations`);
  console.log(`  ${counts.vulnerabilities} vulnerability nodes`);
  console.log(`  ${counts.affectedPackageInstances} affected package instances`);
  console.log(`  ${impact.length} direct dependency impact rows`);
  console.log(`  ${duplicates.length} duplicate-version groups`);
  console.log(`  vulnerability status: ${summary.scan.vulnerabilityLookupStatus}`);
  console.log(`  2+ hop path: Project -> ${path.steps.map((step) => `${step.name}@${step.version}`).join(" -> ")}`);
  console.log(`  vulnerability path: Project -> ${path.steps.map((step) => `${step.name}@${step.version}`).join(" -> ")} -> ${path.vulnerability?.id}`);
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? `Verification failed: ${error.message}` : "Verification failed.");
  process.exitCode = 1;
}).finally(closeDriver);
