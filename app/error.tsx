"use client";

import { ErrorState } from "@/components/ui";

export default function GlobalError({ retry }: { error: Error & { digest?: string }; retry: () => void }) {
  return <div className="content-wrap"><ErrorState message="The page query could not be completed. Check CognoDB and refresh the page." /><button className="button" onClick={retry}>Try again</button></div>;
}
