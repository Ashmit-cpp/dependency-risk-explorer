import type { Metadata } from "next";
import Link from "next/link";
import { PackageSearch, Plus } from "lucide-react";
import "./globals.css";

export const metadata: Metadata = {
  metadataBase: new URL(process.env.NEXT_PUBLIC_SITE_URL ?? "http://localhost:3000"),
  title: { default: "Dependency Risk", template: "%s · Dependency Risk" },
  description: "Analyze npm dependency trees and understand where vulnerabilities come from.",
  openGraph: {
    title: "Dependency Risk",
    description: "Understand where npm vulnerabilities come from.",
    type: "website",
    images: [{ url: "/og.png", width: 1731, height: 909, alt: "Dependency Risk npm vulnerability path analysis" }],
  },
  twitter: {
    card: "summary_large_image",
    title: "Dependency Risk",
    description: "Understand where npm vulnerabilities come from.",
    images: ["/og.png"],
  },
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <header className="topbar">
          <Link className="brand" href="/">
            <span className="brand-mark"><PackageSearch size={18} /></span>
            <span><strong>Dependency Risk</strong><small>npm lockfile analysis</small></span>
          </Link>
          <Link className="new-scan" href="/"><Plus size={15} /> New scan</Link>
        </header>
        <main>{children}</main>
      </body>
    </html>
  );
}
