import type { DependencyType, DirectType, InstalledPackage } from "../cognodb/types";
import { LockfileError } from "./errors";
import type { LockfilePackageEntry, ParsedLockfile, ResolvedLockfileGraph } from "./types";

function installedName(packagePath: string): string | null {
  const marker = "node_modules/";
  const index = packagePath.lastIndexOf(marker);
  if (index < 0) return null;
  const remainder = packagePath.slice(index + marker.length);
  const parts = remainder.split("/");
  return parts[0]?.startsWith("@") ? parts.slice(0, 2).join("/") : parts[0] ?? null;
}

function parentPackagePath(packagePath: string): string {
  const marker = packagePath.lastIndexOf("/node_modules/");
  return marker < 0 ? "" : packagePath.slice(0, marker);
}

function isInstalledPath(path: string): boolean {
  return path.startsWith("node_modules/") || path.includes("/node_modules/");
}

function metadataFor(path: string, entry: LockfilePackageEntry, all: Record<string, LockfilePackageEntry>): LockfilePackageEntry {
  if (!entry.link) return entry;
  const target = entry.resolved ? all[entry.resolved] : undefined;
  if (!target) throw new LockfileError("MALFORMED_LOCKFILE", `Linked package at ${path} has no usable target metadata.`);
  return { ...target, name: entry.name ?? target.name, version: entry.version ?? target.version };
}

function candidatePaths(fromPath: string, dependencyName: string): string[] {
  const candidates: string[] = [];
  let current = fromPath;
  while (true) {
    candidates.push(current ? `${current}/node_modules/${dependencyName}` : `node_modules/${dependencyName}`);
    if (!current) break;
    current = parentPackagePath(current);
  }
  return candidates;
}

function directTypes(root: LockfilePackageEntry): Map<string, DirectType> {
  const result = new Map<string, DirectType>();
  for (const name of Object.keys(root.devDependencies ?? {})) result.set(name, "development");
  for (const name of Object.keys(root.dependencies ?? {})) result.set(name, "production");
  for (const name of Object.keys(root.optionalDependencies ?? {})) result.set(name, "optional");
  return result;
}

function declarations(entry: LockfilePackageEntry): Array<{ name: string; requirement: string; type: DependencyType; required: boolean }> {
  const rows = new Map<string, { name: string; requirement: string; type: DependencyType; required: boolean }>();
  for (const [name, requirement] of Object.entries(entry.dependencies ?? {})) {
    rows.set(name, { name, requirement, type: "dependency", required: true });
  }
  for (const [name, requirement] of Object.entries(entry.optionalDependencies ?? {})) {
    rows.set(name, { name, requirement, type: "optional", required: false });
  }
  for (const [name, requirement] of Object.entries(entry.peerDependencies ?? {})) {
    rows.set(`peer:${name}`, {
      name,
      requirement,
      type: "peer",
      required: false,
    });
  }
  return [...rows.values()];
}

export function resolvePackageLock(lockfile: ParsedLockfile, scanId: string): ResolvedLockfileGraph {
  const packageMap = new Map<string, InstalledPackage>();
  const metadata = new Map<string, LockfilePackageEntry>();
  const root = lockfile.packages[""];
  const rootTypes = directTypes(root);

  for (const [path, rawEntry] of Object.entries(lockfile.packages)) {
    if (!path || !isInstalledPath(path)) continue;
    const entry = metadataFor(path, rawEntry, lockfile.packages);
    const name = entry.name ?? installedName(path);
    if (!name || !entry.version) {
      throw new LockfileError("MALFORMED_LOCKFILE", `Installed package at ${path} is missing a name or version.`);
    }
    const directType = rootTypes.get(name);
    packageMap.set(path, {
      id: `${scanId}:${path}`,
      scanId,
      name,
      version: entry.version,
      packagePath: path,
      direct: directType != null && path === `node_modules/${name}`,
      ...(directType != null && path === `node_modules/${name}` ? { directType } : {}),
      depth: 0,
    });
    metadata.set(path, entry);
  }

  if (!packageMap.size) throw new LockfileError("NO_DEPENDENCIES", "The lockfile contains no usable installed dependencies.");

  const rootDependencies = [];
  for (const [name, type] of rootTypes) {
    const target = candidatePaths("", name).map((path) => packageMap.get(path)).find(Boolean);
    if (!target) {
      if (type === "optional") continue;
      throw new LockfileError("DEPENDENCY_RESOLUTION_FAILED", `Could not resolve root dependency ${name}.`);
    }
    rootDependencies.push({
      targetId: target.id,
      type,
      transitivePackages: 0,
      vulnerablePackages: 0,
      uniqueVulnerabilities: 0,
      maxDepth: 1,
    });
  }

  const dependencies = [];
  for (const [sourcePath, source] of packageMap) {
    const entry = metadata.get(sourcePath)!;
    for (const declaration of declarations(entry)) {
      const target = candidatePaths(sourcePath, declaration.name).map((path) => packageMap.get(path)).find(Boolean);
      if (!target) {
        if (!declaration.required) continue;
        throw new LockfileError(
          "DEPENDENCY_RESOLUTION_FAILED",
          `Could not resolve ${declaration.name} required by ${source.name}@${source.version}.`,
        );
      }
      dependencies.push({
        sourceId: source.id,
        targetId: target.id,
        requirement: declaration.requirement,
        type: declaration.type,
      });
    }
  }

  return { packages: [...packageMap.values()], rootDependencies, dependencies };
}
