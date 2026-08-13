"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { AlertTriangle, ChevronRight, GitBranch, LoaderCircle, PackageCheck, ShieldAlert, Trash2 } from "lucide-react";
import { EmptyState, InlineWarning, SeverityBadge } from "@/components/ui";
import type { DependencyPath, DirectDependencyImpact, DuplicatePackageGroup, ScanSummary, VulnerablePackageItem } from "@/lib/cognodb/types";

export function ScanReport({ summary, vulnerablePackages, directImpact, duplicates }: {
  summary: ScanSummary;
  vulnerablePackages: VulnerablePackageItem[];
  directImpact: DirectDependencyImpact[];
  duplicates: DuplicatePackageGroup[];
}) {
  const router = useRouter();
  const [path, setPath] = useState<DependencyPath>();
  const [pathOpen, setPathOpen] = useState(false);
  const [pathLoading, setPathLoading] = useState(false);
  const [pathError, setPathError] = useState("");
  const [deleting, setDeleting] = useState(false);

  async function explain(item: VulnerablePackageItem) {
    setPathOpen(true);
    setPathLoading(true);
    setPathError("");
    try {
      const query = new URLSearchParams({ targetPackageId: item.package.id, vulnerabilityId: item.vulnerability.id });
      const response = await fetch(`/api/scans/${encodeURIComponent(summary.scan.id)}/path?${query}`);
      const body = await response.json() as DependencyPath | { error: string } | null;
      if (!response.ok || !body || "error" in body) throw new Error(body && "error" in body ? body.error : "No dependency path was found within 20 levels.");
      setPath(body);
    } catch (error) {
      setPath(undefined);
      setPathError(error instanceof Error ? error.message : "The path could not be loaded.");
    } finally {
      setPathLoading(false);
    }
  }

  async function deleteCurrentScan() {
    if (!window.confirm("Delete this scan and its dependency data? This cannot be undone.")) return;
    setDeleting(true);
    const response = await fetch(`/api/scans/${encodeURIComponent(summary.scan.id)}`, { method: "DELETE" });
    if (response.ok) router.push("/");
    else setDeleting(false);
  }

  const metrics = [
    ["Installed packages", summary.installedPackages],
    ["Direct dependencies", summary.directDependencies],
    ["Transitive dependencies", summary.transitiveDependencies],
    ["Vulnerable instances", summary.vulnerablePackageInstances],
    ["Unique vulnerabilities", summary.uniqueVulnerabilities],
    ["High / critical", summary.highSeverityVulnerabilities],
  ] as const;
  const footprint = [...directImpact].sort((a, b) => b.transitivePackages - a.transitivePackages || a.package.name.localeCompare(b.package.name));
  const maxFootprint = Math.max(1, ...footprint.map((item) => item.transitivePackages));

  return (
    <div className="report-shell">
      <header className="report-header">
        <div><span className="eyebrow">Project dependency report</span><h1>{summary.scan.projectName}</h1><p>npm lockfile v{summary.scan.lockfileVersion} · scanned {summary.scan.createdAt.slice(0, 16).replace("T", " ")} UTC</p></div>
        <button className="delete-button" type="button" disabled={deleting} onClick={() => void deleteCurrentScan()}>{deleting ? <LoaderCircle className="spin" size={15} /> : <Trash2 size={15} />} Delete scan</button>
      </header>

      {summary.scan.vulnerabilityLookupStatus !== "complete" && <InlineWarning>{summary.scan.vulnerabilityLookupStatus === "failed" ? "Vulnerability lookup failed. Dependency metrics are available, but this report does not claim there are zero vulnerabilities." : "OSV returned partial results. Vulnerability counts may be incomplete."}</InlineWarning>}

      <section className="summary-grid" aria-label="Scan summary">{metrics.map(([label, count]) => <div className="summary-card" key={label}><span>{label}</span><strong>{count.toLocaleString()}</strong></div>)}</section>

      <section className="report-section">
        <div className="section-heading"><div><span className="section-icon danger"><ShieldAlert size={17} /></span><div><h2>Vulnerable dependencies</h2><p>Known OSV advisories matched to exact installed versions.</p></div></div><span>{vulnerablePackages.length} matches</span></div>
        {summary.scan.vulnerabilityLookupStatus === "failed" ? <EmptyState title="Vulnerability status unavailable" message="OSV could not be reached during this scan. Run a new scan to retry." /> : vulnerablePackages.length ? <div className="data-table vulnerability-table"><div className="table-head"><span>Package</span><span>Advisory</span><span>Severity</span><span>Type</span><span>Depth</span><span /></div>{vulnerablePackages.map((item) => <button className="table-row" key={`${item.package.id}:${item.vulnerability.id}`} onClick={() => void explain(item)}><span><strong>{item.package.name}</strong><code>{item.package.version}</code></span><span className="advisory-id">{item.vulnerability.id}</span><SeverityBadge severity={item.vulnerability.severity} /><span className={`type-pill ${item.package.direct ? "direct" : ""}`}>{item.package.direct ? item.package.directType : "Transitive"}</span><span>Depth {item.depth}</span><ChevronRight size={15} /></button>)}</div> : <EmptyState title="No known vulnerabilities found" message="OSV returned no advisories for the exact package versions in this scan." />}
      </section>

      <section className="report-section">
        <div className="section-heading"><div><span className="section-icon"><GitBranch size={17} /></span><div><h2>Direct dependency risk</h2><p>Ranked by vulnerable instances, unique advisories, then transitive footprint.</p></div></div></div>
        <div className="impact-grid">{directImpact.map((item) => <article className="impact-card" key={item.package.id}><div className="impact-card-header"><div><strong>{item.package.name}</strong><code>{item.package.version}</code></div><span className="type-pill direct">{item.package.directType}</span></div><dl><div><dt>Transitive packages</dt><dd>{item.transitivePackages}</dd></div><div><dt>Vulnerable instances</dt><dd className={item.vulnerablePackages ? "risk-number" : ""}>{item.vulnerablePackages}</dd></div><div><dt>Unique vulnerabilities</dt><dd>{item.uniqueVulnerabilities}</dd></div><div><dt>Max depth</dt><dd>{item.maxDepth}</dd></div></dl></article>)}</div>
      </section>

      <div className="report-two-column">
        <section className="report-section report-fixed-card">
          <div className="section-heading"><div><span className="section-icon"><PackageCheck size={17} /></span><div><h2>Dependency footprint</h2><p>Top-level packages ranked by reachable transitive instances.</p></div></div></div>
          <div className="footprint-list">{footprint.map((item) => <div className="footprint-row" key={item.package.id}><div><strong>{item.package.name}</strong><span>{item.transitivePackages}</span></div><div className="footprint-track"><span style={{ width: `${Math.max(2, item.transitivePackages / maxFootprint * 100)}%` }} /></div></div>)}</div>
        </section>
        <section className="report-section report-fixed-card">
          <div className="section-heading"><div><span className="section-icon warning"><AlertTriangle size={17} /></span><div><h2>Duplicate package versions</h2><p>Footprint information, not a security finding.</p></div></div><span>{duplicates.length} packages</span></div>
          {duplicates.length ? <div className="duplicate-list">{duplicates.map((item) => <article key={item.name}><div><strong>{item.name}</strong><span>{item.instances} instances</span></div><div>{item.versions.map((version) => <code key={version}>{version}</code>)}</div></article>)}</div> : <EmptyState title="No duplicate versions" message="Each package name resolves to a single installed version in this scan." />}
        </section>
      </div>

      {pathOpen && <div className="drawer-backdrop" onMouseDown={(event) => { if (event.currentTarget === event.target) setPathOpen(false); }}><aside className="path-drawer" aria-label="Dependency path" aria-live="polite"><div className="drawer-heading"><div><span className="eyebrow">Why is this package here?</span><h2>Dependency path</h2></div><button onClick={() => setPathOpen(false)} aria-label="Close dependency path">×</button></div>{pathLoading ? <div className="drawer-loading"><LoaderCircle className="spin" size={24} />Finding the smallest path…</div> : pathError ? <InlineWarning>{pathError}</InlineWarning> : path && <div className="path-list"><div className="path-project"><span>Project</span><strong>{path.projectName}</strong></div>{path.steps.map((step, index) => <div className="path-step" key={step.id}><div className="path-edge"><span>↓</span><code>{step.requirement || step.relationshipType}</code></div><div className="path-package"><span>{index === 0 ? "Direct dependency" : `Depth ${index + 1}`}</span><strong>{step.name}<code>@{step.version}</code></strong><small>{step.packagePath}</small></div></div>)}{path.vulnerability && <><div className="path-edge vulnerable"><span>↓</span><code>AFFECTED_BY</code></div><div className="path-advisory"><SeverityBadge severity={path.vulnerability.severity} /><strong>{path.vulnerability.id}</strong><p>{path.vulnerability.summary || "Summary unavailable from OSV."}</p></div></>}</div>}</aside></div>}
    </div>
  );
}
