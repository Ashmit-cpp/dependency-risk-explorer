"use client";

import { useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { ChevronDown, GitFork, LoaderCircle, Search, ShieldAlert } from "lucide-react";
import { EmptyState, QueryError, SeverityBadge } from "@/components/ui";
import type { DependencyListItem, DependencyPath, ExposureItem, RootPackage, RootSummary, Vulnerability } from "@/lib/cognodb/types";

export function PackageExplorer({ roots, summary, dependencies, exposures }: {
  roots: RootPackage[];
  summary: RootSummary;
  dependencies: DependencyListItem[];
  exposures: ExposureItem[];
}) {
  const router = useRouter();
  const [search, setSearch] = useState("");
  const [path, setPath] = useState<DependencyPath | null>(null);
  const [pathVulnerability, setPathVulnerability] = useState<Vulnerability>();
  const [pathTitle, setPathTitle] = useState("Why is this dependency here?");
  const [pathError, setPathError] = useState("");
  const [loadingPath, setLoadingPath] = useState(false);
  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return term ? dependencies.filter((item) => `${item.name}@${item.version}`.toLowerCase().includes(term)) : dependencies;
  }, [dependencies, search]);

  async function explain(target: DependencyListItem | ExposureItem["affectedPackage"], vulnerability?: Vulnerability) {
    setPathError(""); setPathVulnerability(vulnerability); setPathTitle(vulnerability ? "Why is this vulnerable package present?" : "Why is this dependency here?");
    if (target.id === summary.root.id) {
      setPath({ steps: [summary.root] });
      return;
    }
    setLoadingPath(true);
    try {
      const parameters = new URLSearchParams({ rootPackageId: summary.root.id, targetPackageId: target.id });
      const response = await fetch(`/api/dependency-path?${parameters}`);
      const body = await response.json() as DependencyPath | null | { error: string };
      if (!response.ok) throw new Error(body && "error" in body ? body.error : "The path query failed.");
      if (!body) throw new Error("No dependency path was found within eight hops.");
      setPath(body as DependencyPath);
    } catch (error) {
      setPath(null); setPathError(error instanceof Error ? error.message : "The path query failed.");
    } finally { setLoadingPath(false); }
  }

  const metrics = [
    ["Dependencies", summary.totalDependencies], ["Direct", summary.directDependencies],
    ["Transitive", summary.transitiveDependencies], ["Vulnerable packages", summary.vulnerablePackages],
    ["Known vulnerabilities", summary.reachableVulnerabilities],
  ] as const;

  return (
    <>
      <div className="package-title-row">
        <div><span className="npm-badge">npm</span><h1>{summary.root.name}</h1><code>{summary.root.version}</code></div>
        <label className="root-picker"><span>Root package</span><select value={summary.root.id} onChange={(event) => router.push(`/explorer?rootPackageId=${encodeURIComponent(event.target.value)}`)}>{roots.map((root) => <option value={root.id} key={root.id}>{root.name}@{root.version}</option>)}</select><ChevronDown size={14} /></label>
      </div>
      <section className="metric-grid">{metrics.map(([label, value]) => <div className="metric-card" key={label}><span>{label}</span><strong>{value}</strong></div>)}</section>

      <section className="panel exposure-panel">
        <div className="panel-heading"><div><h2>Vulnerability exposure</h2><p>Known OSV records reachable from this package version.</p></div><ShieldAlert size={18} /></div>
        {exposures.length ? <div className="risk-table"><div className="risk-head"><span>Vulnerability</span><span>Package version</span><span>Depth</span><span>Severity</span></div>{exposures.map((item) => <button className="risk-row" key={`${item.vulnerability.id}-${item.affectedPackage.id}`} onClick={() => void explain(item.affectedPackage, item.vulnerability)}><span className="mono primary">{item.vulnerability.id}</span><span>{item.affectedPackage.name}@{item.affectedPackage.version}</span><span>{item.depth}</span><SeverityBadge severity={item.vulnerability.severity} /></button>)}</div> : <EmptyState title="No known vulnerabilities" message="OSV returned no known vulnerabilities for reachable package versions in this imported snapshot." />}
      </section>

      <div className="explorer-grid">
        <section className="panel dependencies-panel">
          <div className="panel-heading"><div><h2>Dependencies</h2><p>{filtered.length} of {dependencies.length} reachable package versions</p></div><div className="compact-search"><Search size={14} /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Filter packages…" aria-label="Filter dependencies" /></div></div>
          {!filtered.length ? <EmptyState /> : <div className="dependency-list">{filtered.map((item) => <button className="dependency-row" key={item.id} onClick={() => void explain(item)}><div><strong>{item.name}</strong><code>{item.version}</code></div><span className={item.direct ? "relation direct" : "relation"}>{item.direct ? "Direct" : "Transitive"}</span><span className="depth">Depth {item.depth}</span>{item.vulnerabilityCount > 0 ? <span className="vuln-count"><ShieldAlert size={13} />{item.vulnerabilityCount}</span> : <span className="safe-count">No known issues</span>}<GitFork size={14} /></button>)}</div>}
        </section>
        <aside className="panel path-panel" aria-live="polite">
          <div className="panel-heading"><div><h2>{pathTitle}</h2><p>Smallest returned path within eight hops.</p></div>{loadingPath && <LoaderCircle className="animate-spin" size={17} />}</div>
          {pathError && <div className="path-padding"><QueryError message={pathError} /></div>}
          {!path && !pathError ? <EmptyState title="Select a dependency" message="Choose a dependency or vulnerability to retrieve its actual CognoDB path." /> : path && <div className="ordered-path">{path.steps.map((step, index) => <div className="path-step" key={`${step.id}-${index}`}>{index > 0 && <div className="path-edge"><span>↓</span><code>{step.requirement || "dependency"}</code></div>}<div className="path-node"><span>{index === 0 ? "Root" : `Depth ${index}`}</span><strong>{step.name}</strong><code>{step.version}</code></div></div>)}{pathVulnerability && <><div className="path-edge vulnerable"><span>↓</span><code>AFFECTED_BY</code></div><div className="path-vulnerability"><SeverityBadge severity={pathVulnerability.severity} /><strong>{pathVulnerability.id}</strong><p>{pathVulnerability.summary}</p></div></>}</div>}
        </aside>
      </div>
    </>
  );
}
