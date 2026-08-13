export type DirectType = "production" | "development" | "optional";
export type DependencyType = "dependency" | "optional" | "peer";
export type LookupStatus = "complete" | "partial" | "failed";
export type Severity = "LOW" | "MODERATE" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface ProjectScan {
  id: string;
  projectName: string;
  createdAt: string;
  lockfileVersion: 2 | 3;
  vulnerabilityLookupStatus: LookupStatus;
  analysisVersion?: 2;
}

export interface InstalledPackage {
  id: string;
  scanId: string;
  name: string;
  version: string;
  packagePath: string;
  direct: boolean;
  directType?: DirectType;
  depth: number;
}

export interface DependencyRelationship {
  sourceId: string;
  targetId: string;
  requirement: string;
  type: DependencyType;
}

export interface RootDependencyRelationship {
  targetId: string;
  type: DirectType;
  transitivePackages: number;
  vulnerablePackages: number;
  uniqueVulnerabilities: number;
  maxDepth: number;
}

export interface CanonicalPathRelationship {
  sourceId: string;
  targetId: string;
  requirement: string;
  type: DependencyType;
}

export interface Vulnerability {
  id: string;
  summary: string;
  modified: string;
  published: string;
  severity?: Severity;
}

export interface AffectedRelationship {
  packageId: string;
  vulnerabilityId: string;
}

export interface ScanGraph {
  scan: ProjectScan;
  packages: InstalledPackage[];
  rootDependencies: RootDependencyRelationship[];
  dependencies: DependencyRelationship[];
  canonicalPaths: CanonicalPathRelationship[];
  vulnerabilities: Vulnerability[];
  affectedBy: AffectedRelationship[];
}

export interface ScanSummary {
  scan: ProjectScan;
  installedPackages: number;
  directDependencies: number;
  transitiveDependencies: number;
  vulnerablePackageInstances: number;
  uniqueVulnerabilities: number;
  highSeverityVulnerabilities: number;
}

export interface VulnerablePackageItem {
  package: InstalledPackage;
  vulnerability: Vulnerability;
  depth: number;
}

export interface DirectDependencyImpact {
  package: InstalledPackage;
  transitivePackages: number;
  vulnerablePackages: number;
  uniqueVulnerabilities: number;
  maxDepth: number;
}

export interface DuplicatePackageGroup {
  name: string;
  versions: string[];
  instances: number;
}

export interface DependencyPathStep {
  id: string;
  name: string;
  version: string;
  packagePath: string;
  direct: boolean;
  directType?: DirectType;
  requirement?: string;
  relationshipType?: DependencyType | DirectType;
}

export interface DependencyPath {
  projectName: string;
  steps: DependencyPathStep[];
  vulnerability?: Vulnerability;
}

export interface ScanCounts {
  installedPackages: number;
  dependencyEdges: number;
  uniquePackageVersions: number;
  vulnerabilities: number;
  affectedPackageInstances: number;
}
