import type { NextConfig } from "next";

// The site is plain files: no server, no database, nothing to keep running.
const nextConfig: NextConfig = { reactStrictMode: true, output: "export", trailingSlash: true };

export default nextConfig;
