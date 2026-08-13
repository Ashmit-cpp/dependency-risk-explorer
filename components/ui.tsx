import { AlertTriangle, DatabaseZap, PackageSearch } from "lucide-react";

export function SeverityBadge({ severity }: { severity?: string }) {
  if (!severity) return <span className="severity severity-unavailable">Severity unavailable</span>;
  return <span className={`severity severity-${severity.toLowerCase()}`}>{severity}</span>;
}

export function ErrorState({ message, title = "Graph database unavailable" }: { message?: string; title?: string }) {
  return (
    <div className="state-card">
      <div className="state-icon danger"><DatabaseZap size={20} /></div>
      <div><h2>{title}</h2><p>{message ?? "Dependency Risk could not reach CognoDB. Check the server credentials and try again."}</p></div>
    </div>
  );
}

export function EmptyState({ title, message }: { title: string; message: string }) {
  return <div className="empty-state"><PackageSearch size={22} /><h3>{title}</h3><p>{message}</p></div>;
}

export function InlineWarning({ children }: { children: React.ReactNode }) {
  return <div className="inline-warning"><AlertTriangle size={17} /><span>{children}</span></div>;
}

export function Skeleton({ className = "" }: { className?: string }) {
  return <div className={`skeleton ${className}`} aria-hidden="true" />;
}
