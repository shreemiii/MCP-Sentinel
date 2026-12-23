import type { Metadata, Viewport } from "next";
import { Albert_Sans, Bodoni_Moda } from "next/font/google";

import "./site.css";
import { Footer, Header } from "@/ui/shell";

const display = Bodoni_Moda({ subsets: ["latin", "latin-ext"], variable: "--font-display", axes: ["opsz"] });
const text = Albert_Sans({ subsets: ["latin", "latin-ext"], variable: "--font-text" });

const title = "MCP Sentinel: know what you plug into your AI";
const description = "Security search for all 50,019 servers in the official MCP registry. See known vulnerabilities, who a new one would reach, what to fix first, and what nobody has checked.";

export const metadata: Metadata = {
  metadataBase: new URL(process.env.NEXT_PUBLIC_SITE_URL ?? "http://localhost:3200"),
  title: { default: title, template: "%s | MCP Sentinel" },
  description,
  openGraph: { title, description, siteName: "MCP Sentinel", type: "website", images: [{ url: "/og.jpg", width: 1200, height: 630 }] },
  twitter: { card: "summary_large_image", title, description, images: ["/og.jpg"] },
};
export const viewport: Viewport = { themeColor: "#1a050c" };

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${display.variable} ${text.variable}`}>
      <body>
        <a className="skip" href="#main">Skip to content</a>
        <Header />
        <main id="main">{children}</main>
        <Footer />
      </body>
    </html>
  );
}
