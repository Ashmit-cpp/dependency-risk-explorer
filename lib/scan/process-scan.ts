import { randomUUID } from "node:crypto";
import { parsePackageLock } from "../lockfile/parser";
import { resolvePackageLock } from "../lockfile/resolver";
import { queryOsv } from "../sources/osv";
import { writeScan } from "../cognodb/writes";
import type { AffectedRelationship, ProjectScan, ScanGraph } from "../cognodb/types";
import { analyzeDependencyStructure, applyVulnerabilityImpact } from "./analyze-dependencies";

export const MAX_LOCKFILE_BYTES = 10 * 1024 * 1024;
export type ScanStage = "reading" | "parsing" | "resolving" | "osv" | "writing" | "report";

export async function processScan(
  lockfileJson: string,
  options: { scanId?: string; onStage?: (stage: ScanStage) => void | Promise<void> } = {},
): Promise<ScanGraph> {
  const size = Buffer.byteLength(lockfileJson, "utf8");
  if (size > MAX_LOCKFILE_BYTES) {
    const { LockfileError } = await import("../lockfile/errors");
    throw new LockfileError("FILE_TOO_LARGE", "package-lock.json must be 10 MiB or smaller.");
  }

  const stage = async (value: ScanStage) => options.onStage?.(value);
  await stage("parsing");
  const parsed = parsePackageLock(lockfileJson);
  const scanId = options.scanId ?? randomUUID();
  await stage("resolving");
  const resolved = resolvePackageLock(parsed, scanId);
  const analysis = analyzeDependencyStructure(resolved);
  await stage("osv");
  const osv = await queryOsv(analysis.packages);

  const packagesByKey = new Map<string, string[]>();
  for (const pkg of analysis.packages) {
    const key = `${pkg.name}\u0000${pkg.version}`;
    const ids = packagesByKey.get(key) ?? [];
    ids.push(pkg.id);
    packagesByKey.set(key, ids);
  }
  const affected = new Map<string, AffectedRelationship>();
  for (const [key, vulnerabilityIds] of osv.matches) {
    for (const packageId of packagesByKey.get(key) ?? []) {
      for (const vulnerabilityId of vulnerabilityIds) {
        affected.set(`${packageId}\u0000${vulnerabilityId}`, { packageId, vulnerabilityId });
      }
    }
  }

  const scan: ProjectScan = {
    id: scanId,
    projectName: parsed.projectName,
    createdAt: new Date().toISOString(),
    lockfileVersion: parsed.lockfileVersion,
    vulnerabilityLookupStatus: osv.status,
    analysisVersion: 2,
  };
  const graph: ScanGraph = {
    scan,
    packages: analysis.packages,
    rootDependencies: applyVulnerabilityImpact(analysis, [...affected.values()]),
    dependencies: resolved.dependencies,
    canonicalPaths: analysis.canonicalPaths,
    vulnerabilities: osv.vulnerabilities,
    affectedBy: [...affected.values()],
  };
  await stage("writing");
  await writeScan(graph);
  await stage("report");
  return graph;
}
