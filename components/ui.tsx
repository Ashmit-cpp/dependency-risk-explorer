import { AlertTriangle, DatabaseZap, Search } from "lucide-react";

export function PageHeader({ eyebrow, title, description, action }: {
  eyebrow: string;
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <header className="page-header">
      <div><span className="eyebrow">{eyebrow}</span><h1>{title}</h1><p>{description}</p></div>
      {action}
    </header>
  );
}

export function SeverityBadge({ severity }: { severity?: string }) {
  if (!severity) return <span className="severity severity-unavailable">Severity unavailable</span>;
  return <span className={`severity severity-${severity.toLowerCase()}`}>{severity}</span>;
}

export function ErrorState({ message, compact = false }: { message?: string; compact?: boolean }) {
  return (
    <div className={compact ? "state-card compact" : "state-card"}>
      <div className="state-icon danger"><DatabaseZap size={20} /></div>
      <div><h2>Graph database unavailable</h2><p>{message ?? "Dependency Risk Explorer could not reach CognoDB. Check the server credentials and try again."}</p></div>
    </div>
  );
}

export function EmptyState({ title = "No results found", message = "Try adjusting your search." }: { title?: string; message?: string }) {
  return <div className="empty-state"><Search size={22} /><h3>{title}</h3><p>{message}</p></div>;
}

export function QueryError({ message }: { message: string }) {
  return <div className="inline-error"><AlertTriangle size={16} />{message}</div>;
}

export function Skeleton({ className = "" }: { className?: string }) {
  return <div className={`skeleton ${className}`} aria-hidden="true" />;
}

export function Provenance() {
  return (
    <div className="provenance">
      <span>Dependency data: <a href="https://deps.dev" target="_blank" rel="noreferrer">deps.dev</a></span>
      <span>Vulnerability data: <a href="https://osv.dev" target="_blank" rel="noreferrer">OSV.dev</a></span>
      <span>Application reads: CognoDB snapshot</span>
    </div>
  );
}
