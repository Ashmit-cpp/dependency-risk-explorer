import Link from "next/link";
import { ArrowRight, Database, GitFork, ShieldCheck } from "lucide-react";
import { EmptyState, ErrorState, PageHeader, Provenance } from "@/components/ui";
import { getGraphCounts, getRootPackageCards } from "@/lib/cognodb/queries";

export const dynamic = "force-dynamic";

export default async function HomePage() {
  let data: Awaited<ReturnType<typeof loadHomeData>> | null = null;
  try {
    data = await loadHomeData();
  } catch {}
  if (!data) return <div className="content-wrap"><PageHeader eyebrow="Real public npm data" title="Dependency Risk Explorer" description="Explore real open-source dependency chains and known vulnerabilities." /><ErrorState /></div>;
  const { roots, counts } = data;
  return (
    <div className="content-wrap">
      <PageHeader eyebrow="Real public npm data" title="Dependency Risk Explorer" description="Explore real open-source dependency chains and known vulnerabilities. Choose an imported package version to inspect its resolved graph." />
      <Provenance />
      <section className="metric-grid metric-grid-four" aria-label="Imported graph counts">
        <div className="metric-card"><span>Package versions</span><strong>{counts.packageVersions}</strong></div><div className="metric-card"><span>Known vulnerabilities</span><strong>{counts.vulnerabilities}</strong></div><div className="metric-card"><span>Dependency relationships</span><strong>{counts.dependsOn}</strong></div><div className="metric-card"><span>Affected relationships</span><strong>{counts.affectedBy}</strong></div>
      </section>
      <div className="section-heading"><div><h2>Imported packages</h2><p>Exact npm versions resolved by deps.dev during the last import.</p></div></div>
      {roots.length ? <section className="package-grid">{roots.map((root) => <Link className="package-card" href={`/explorer?rootPackageId=${encodeURIComponent(root.id)}`} key={root.id}><div className="package-card-top"><span className="npm-badge">npm</span><ArrowRight size={16} /></div><h2>{root.name}</h2><code>{root.version}</code><div className="package-card-stats"><span><GitFork size={14} />{root.dependencyCount} dependencies</span><span><ShieldCheck size={14} />{root.vulnerabilityCount} vulnerabilities</span></div></Link>)}</section> : <section className="panel"><EmptyState title="No packages imported" message="Run npm run import to load the public dependency snapshot into CognoDB." /></section>}
      <section className="architecture-note"><Database size={19} /><div><strong>Imported, then queried</strong><p>deps.dev and OSV.dev are used only by the importer. This interface derives its analysis from the graph stored in CognoDB.</p></div></section>
    </div>
  );
}

async function loadHomeData() {
  const [roots, counts] = await Promise.all([getRootPackageCards(), getGraphCounts()]);
  return { roots, counts };
}
