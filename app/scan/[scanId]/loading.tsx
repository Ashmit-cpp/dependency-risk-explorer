import { Skeleton } from "@/components/ui";

export default function Loading() {
  return <div className="report-shell"><Skeleton className="report-title-skeleton" /><div className="summary-grid">{Array.from({ length: 6 }, (_, index) => <Skeleton className="summary-skeleton" key={index} />)}</div><Skeleton className="report-panel-skeleton" /></div>;
}
