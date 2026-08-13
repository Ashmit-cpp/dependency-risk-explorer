import { CheckCircle2, GitBranch, ShieldAlert } from "lucide-react";
import { UploadPanel } from "@/features/upload/upload-panel";

export default function HomePage() {
  return (
    <div className="landing-shell">
      <section className="landing-copy">
        <span className="eyebrow">npm dependency analysis</span>
        <h1>Understand where dependency risk comes from.</h1>
        <p className="lede">Upload your exact npm dependency tree. We match installed versions against OSV and use CognoDB to explain every vulnerable path.</p>
        <ul className="benefit-list">
          <li><ShieldAlert size={18} /><span><strong>Find vulnerable packages</strong><small>Exact installed versions, not broad manifest ranges.</small></span></li>
          <li><GitBranch size={18} /><span><strong>Trace dependency paths</strong><small>See which direct dependency brought each package in.</small></span></li>
          <li><CheckCircle2 size={18} /><span><strong>Measure transitive footprint</strong><small>Rank top-level dependencies using factual counts.</small></span></li>
        </ul>
      </section>
      <UploadPanel />
    </div>
  );
}
