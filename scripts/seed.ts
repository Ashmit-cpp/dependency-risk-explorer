import nextEnv from "@next/env";
import { readFile } from "node:fs/promises";
import { closeDriver } from "../lib/cognodb/client";
import { processScan } from "../lib/scan/process-scan";

nextEnv.loadEnvConfig(process.cwd());

async function main() {
  const fixture = await readFile(new URL("../fixtures/sample-package-lock.json", import.meta.url), "utf8");
  const graph = await processScan(fixture, {
    scanId: "demo",
    onStage: (stage) => console.log(`  ${stage}`),
  });
  console.log(`Seeded ${graph.scan.projectName}`);
  console.log(`  ${graph.packages.length} installed package instances`);
  console.log(`  ${graph.dependencies.length} dependency edges`);
  console.log(`  ${graph.vulnerabilities.length} vulnerability nodes`);
  console.log(`  ${new Set(graph.affectedBy.map((item) => item.packageId)).size} affected package instances`);
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? `Seed failed: ${error.message}` : "Seed failed.");
  process.exitCode = 1;
}).finally(closeDriver);
