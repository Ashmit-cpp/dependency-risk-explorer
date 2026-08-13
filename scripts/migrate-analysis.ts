import nextEnv from "@next/env";
import { closeDriver } from "../lib/cognodb/client";
import { getScansNeedingAnalysis, migrateScanAnalysis } from "../lib/scan/migrate-analysis";

nextEnv.loadEnvConfig(process.cwd());

async function main() {
  const requested = process.argv.slice(2);
  const scanIds = requested.length ? requested : await getScansNeedingAnalysis();
  if (!scanIds.length) {
    console.log("All scans already use analysis version 2.");
    return;
  }
  for (const scanId of scanIds) {
    console.log(`Migrating ${scanId}`);
    await migrateScanAnalysis(scanId);
  }
  console.log(`Migrated ${scanIds.length} scan${scanIds.length === 1 ? "" : "s"}.`);
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? `Analysis migration failed: ${error.message}` : "Analysis migration failed.");
  process.exitCode = 1;
}).finally(closeDriver);
