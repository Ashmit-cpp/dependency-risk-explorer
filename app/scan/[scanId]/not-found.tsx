import Link from "next/link";
import { EmptyState } from "@/components/ui";

export default function NotFound() {
  return <div className="report-shell"><EmptyState title="Scan not found" message="This scan may have been deleted or the link is incorrect." /><Link className="primary-button compact-button" href="/">Start a new scan</Link></div>;
}
