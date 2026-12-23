"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";

import { REPOSITORY, TEAM } from "@/lib/project";


const PAGES = [
  ["/dashboard/", "Dashboard"],
  ["/search/", "Search"],
  ["/blast-radius/", "Blast radius"],
  ["/fix-first/", "Fix first"],
  ["/my-setup/", "My setup"],
  ["/ask/", "Ask"],
] as const;

export function Mark() {
  return (
    <svg viewBox="0 0 40 44" width="30" height="33" aria-hidden="true">
      <path d="M20 1.5 37 8v14.5c0 10-7.2 16.600-17 20C10.200 39.100 3 32.500 3 22.500V8Z" fill="#6d1f3b" stroke="#e3bb62" strokeWidth="1.800" />
      <circle cx="20" cy="20.500" r="9" fill="none" stroke="#e3bb62" strokeWidth="1.500" />
      <circle cx="20" cy="20.500" r="3.400" fill="#e3bb62" />
      <path d="M20 4.500v7M20 29.500v8M6.500 20.500H11M29 20.500h4.500" stroke="#e3bb62" strokeWidth="1.500" />
    </svg>
  );
}

export function Header() {
  const path = usePathname();
  const [open, setOpen] = useState(false);
  return (
    <header className="site-header" data-open={open || undefined}>
      <Link href="/" className="brand" onClick={() => setOpen(false)}>
        <Mark />
        <span>MCP Sentinel</span>
      </Link>
      <button type="button" className="menu" aria-expanded={open} aria-controls="pages" onClick={() => setOpen(!open)}>
        {open ? "Close" : "Menu"}
      </button>
      <nav id="pages" aria-label="Pages">
        {PAGES.map(([href, name]) => (
          <Link key={href} href={href} aria-current={path === href ? "page" : undefined} onClick={() => setOpen(false)}>
            {name}
          </Link>
        ))}
      </nav>
    </header>
  );
}

export function Footer() {
  return (
    <footer className="site-footer">
      <div className="wide">
        <div>
          <p className="brand"><Mark /><span>MCP Sentinel</span></p>
          <p>A group project by {TEAM.slice(0, -1).join(", ")} and {TEAM.at(-1)}.</p>
        </div>
        <nav aria-label="More">
          <Link href="/method/">How it works</Link>
          <Link href="/compare/">Compare servers</Link>
          <a href={REPOSITORY}>Source code</a>
        </nav>
        <p className="fine">
          Data from the Official MCP Registry, OSV.dev, deps.dev, the GitHub Advisory Database (CC BY 4.0), CVE.org, FIRST EPSS, CISA KEV, npm, PyPI, GitHub, Agora (CC BY 4.0), PolicyLayer (CC BY 4.0) and
          ToolHive (Apache-2.0). This product uses data from the NVD API but is not endorsed or certified by the NVD. This project did not contact or run any server.
        </p>
      </div>
    </footer>
  );
}
