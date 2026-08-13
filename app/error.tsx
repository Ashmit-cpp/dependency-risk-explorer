"use client";

import { ErrorState } from "@/components/ui";

export default function GlobalError({ retry }: { error: Error & { digest?: string }; retry: () => void }) {
  return <div className="report-shell"><ErrorState message="The page could not be loaded. Check the service connection and try again." title="Something went wrong" /><button className="primary-button compact-button" onClick={retry}>Try again</button></div>;
}
