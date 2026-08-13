import { Skeleton } from "@/components/ui";

export default function Loading() {
  return <div className="landing-shell"><div><Skeleton className="report-title-skeleton" /><Skeleton /></div><Skeleton className="report-panel-skeleton" /></div>;
}
