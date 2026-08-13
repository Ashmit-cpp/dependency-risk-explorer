import type { Metadata } from "next";
import Link from "next/link";
import { EmptyState, ErrorState, PageHeader, Provenance, SeverityBadge } from "@/components/ui";
import { getVulnerabilityIndex } from "@/lib/cognodb/queries";

export const metadata: Metadata = { title: "Vulnerabilities" };
export const dynamic = "force-dynamic";

export default async function VulnerabilitiesPage() {
  let vulnerabilities: Awaited<ReturnType<typeof getVulnerabilityIndex>> | null = null;
  try {
    vulnerabilities = await getVulnerabilityIndex();
  } catch {}
  if (!vulnerabilities) return <div className="content-wrap"><PageHeader eyebrow="Imported OSV records" title="Known vulnerabilities" description="Real advisories affecting exact npm package versions." /><ErrorState /></div>;
  return <div className="content-wrap"><PageHeader eyebrow="Imported OSV records" title="Known vulnerabilities" description="Real advisories affecting exact npm package versions in the imported CognoDB graph." /><Provenance /><section className="panel vulnerability-index"><div className="vulnerability-head"><span>Advisory</span><span>Affected versions</span><span>Reachable roots</span><span>Severity</span></div>{vulnerabilities.length ? vulnerabilities.map((item) => <article className="vulnerability-row" key={item.id}><div><strong className="mono">{item.id}</strong><p>{item.summary}</p><span className="date">Modified {formatDate(item.modified)}</span></div><strong>{item.affectedPackages}</strong><div className="root-links">{item.reachableRoots.length ? item.reachableRoots.map((root) => <Link href={`/explorer?rootPackageId=${encodeURIComponent(root.id)}`} key={root.id}>{root.name}@{root.version}</Link>) : <span>Not reachable from a configured root</span>}</div><SeverityBadge severity={item.severity} /></article>) : <EmptyState title="No vulnerabilities imported" message="Run the importer to refresh OSV data." />}</section></div>;
}

function formatDate(value: string) {
  if (!value) return "unavailable";
  return new Intl.DateTimeFormat("en", { dateStyle: "medium" }).format(new Date(value));
}
