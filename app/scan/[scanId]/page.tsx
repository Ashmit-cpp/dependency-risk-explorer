import { notFound } from "next/navigation";
import { ErrorState } from "@/components/ui";
import { getDirectDependencyImpact, getDuplicatePackages, getScanSummary, getVulnerablePackages } from "@/lib/cognodb/queries";
import { ScanReport } from "@/features/report/scan-report";
import { DatabaseUnavailableError } from "@/lib/cognodb/client";

export const dynamic = "force-dynamic";

export default async function ScanPage({ params }: PageProps<"/scan/[scanId]">) {
  const { scanId } = await params;
  const result = await loadScan(scanId);
  if (result === "database-error") return <div className="report-shell"><ErrorState /></div>;
  if (result === "query-error") return <div className="report-shell"><ErrorState title="Report query failed" message="CognoDB could not complete a bounded report query. Try again or check the server logs." /></div>;
  if (result === "migration-required") return <div className="report-shell"><ErrorState title="Scan analysis needs migration" message="This scan predates upload-time analysis. Run npm run migrate:analysis, then reload the report." /></div>;
  if (!result) notFound();
  return <ScanReport summary={result.summary} vulnerablePackages={result.vulnerablePackages} directImpact={result.directImpact} duplicates={result.duplicates} />;
}

async function loadScan(scanId: string) {
  try {
    const summary = await getScanSummary(scanId);
    if (!summary) return null;
    if (summary.scan.analysisVersion !== 2) return "migration-required" as const;
    const [vulnerablePackages, directImpact, duplicates] = await Promise.all([
      getVulnerablePackages(scanId),
      getDirectDependencyImpact(scanId),
      getDuplicatePackages(scanId),
    ]);
    return { summary, vulnerablePackages, directImpact, duplicates };
  } catch (error) {
    return error instanceof DatabaseUnavailableError ? "database-error" as const : "query-error" as const;
  }
}
