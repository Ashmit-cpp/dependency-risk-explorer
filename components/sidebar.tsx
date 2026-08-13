"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Boxes, PackageSearch, ShieldAlert } from "lucide-react";

const navigation = [
  { href: "/", label: "Packages", icon: Boxes },
  { href: "/explorer", label: "Explorer", icon: PackageSearch },
  { href: "/vulnerabilities", label: "Vulnerabilities", icon: ShieldAlert },
];

export function Sidebar() {
  const pathname = usePathname();
  return (
    <aside className="sidebar">
      <Link className="brand" href="/">
        <div className="brand-mark"><PackageSearch size={18} /></div>
        <div><strong>Dependency Risk</strong><span>npm package explorer</span></div>
      </Link>
      <nav aria-label="Primary navigation">
        {navigation.map(({ href, label, icon: Icon }) => {
          const active = href === "/" ? pathname === href : pathname.startsWith(href);
          return <Link href={href} className={active ? "nav-link active" : "nav-link"} key={href}><Icon size={17} />{label}</Link>;
        })}
      </nav>
      <div className="sidebar-foot"><span className="status-dot" /><div><strong>CognoDB</strong><span>Imported public snapshot</span></div></div>
    </aside>
  );
}
