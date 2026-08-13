import { Skeleton } from "@/components/ui";

export default function Loading() {
  return <div className="content-wrap"><Skeleton className="h-20 mb-8" /><div className="loading-grid">{Array.from({ length: 4 }, (_, index) => <Skeleton key={index} />)}</div><Skeleton className="loading-panel" /></div>;
}
