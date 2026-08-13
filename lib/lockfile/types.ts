import type { DependencyRelationship, InstalledPackage, RootDependencyRelationship } from "../cognodb/types";

export interface LockfilePackageEntry {
  name?: string;
  version?: string;
  resolved?: string;
  link?: boolean;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  peerDependenciesMeta?: Record<string, { optional?: boolean }>;
}

export interface ParsedLockfile {
  projectName: string;
  lockfileVersion: 2 | 3;
  packages: Record<string, LockfilePackageEntry>;
}

export interface ResolvedLockfileGraph {
  packages: InstalledPackage[];
  rootDependencies: RootDependencyRelationship[];
  dependencies: DependencyRelationship[];
}
