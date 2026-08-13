export type Severity = "LOW" | "MODERATE" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface PackageVersion {
  id: string;
  ecosystem: "npm";
  name: string;
  version: string;
  isRoot: boolean;
}

export interface Vulnerability {
  id: string;
  summary: string;
  modified: string;
  published: string;
  severity?: Severity;
}

export interface DependencyRelationship {
  sourceId: string;
  targetId: string;
  requirement: string;
}

export interface AffectedRelationship {
  packageVersionId: string;
  vulnerabilityId: string;
}

export interface DependencyRiskGraph {
  packages: PackageVersion[];
  vulnerabilities: Vulnerability[];
  dependencies: DependencyRelationship[];
  affectedBy: AffectedRelationship[];
}

export interface RootPackage extends PackageVersion {
  dependencyCount?: number;
  vulnerabilityCount?: number;
}

export interface RootSummary {
  root: PackageVersion;
  totalDependencies: number;
  directDependencies: number;
  transitiveDependencies: number;
  vulnerablePackages: number;
  reachableVulnerabilities: number;
}

export interface DependencyListItem extends PackageVersion {
  depth: number;
  direct: boolean;
  vulnerabilityCount: number;
}

export interface ExposureItem {
  vulnerability: Vulnerability;
  affectedPackage: PackageVersion;
  depth: number;
}

export interface DependencyPathStep extends PackageVersion {
  requirement?: string;
}

export interface DependencyPath {
  steps: DependencyPathStep[];
}

export interface VulnerabilityIndexItem extends Vulnerability {
  affectedPackages: number;
  reachableRoots: Array<Pick<PackageVersion, "id" | "name" | "version">>;
}

export interface GraphCounts {
  packageVersions: number;
  vulnerabilities: number;
  dependsOn: number;
  affectedBy: number;
}
