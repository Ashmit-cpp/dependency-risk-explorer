import type { Metadata } from "next";
import Link from "next/link";
import { EmptyState, ErrorState, Provenance } from "@/components/ui";
import { PackageExplorer } from "@/features/explorer/package-explorer";
import { getDependencies, getRootPackages, getRootSummary, getVulnerabilityExposure } from "@/lib/cognodb/queries";

export const metadata: Metadata = { title: "Explorer" };
export const dynamic = "force-dynamic";

export default async function ExplorerPage({ searchParams }: { searchParams: Promise<{ rootPackageId?: string }> }) {
  let data: Awaited<ReturnType<typeof loadExplorerData>> | null = null;
  try {
    data = await loadExplorerData(searchParams);
  } catch {}
  if (!data) return <div className="content-wrap"><ErrorState /></div>;
  if (!data.roots.length) return <div className="content-wrap"><section className="panel"><EmptyState title="No packages imported" message="Run npm run import to load the public dependency snapshot into CognoDB." /></section></div>;
  if (!data.selected || !data.summary) return <div className="content-wrap"><div className="state-card"><div><h2>Unknown root package</h2><p>The selected package is not an imported root.</p><Link className="button" href={`/explorer?rootPackageId=${encodeURIComponent(data.roots[0].id)}`}>Open a valid package</Link></div></div></div>;
  return <div className="content-wrap"><PackageExplorer roots={data.roots} summary={data.summary} dependencies={data.dependencies} exposures={data.exposures} /><Provenance /></div>;
}

async function loadExplorerData(searchParams: Promise<{ rootPackageId?: string }>) {
  const roots = await getRootPackages();
  const requested = (await searchParams).rootPackageId;
  const selected = requested ? roots.find((root) => root.id === requested) : roots[0];
  if (!selected) return { roots, selected: null, summary: null, dependencies: [], exposures: [] };
  const [summary, dependencies, exposures] = await Promise.all([getRootSummary(selected.id), getDependencies(selected.id), getVulnerabilityExposure(selected.id)]);
  return { roots, selected, summary, dependencies, exposures };
}
