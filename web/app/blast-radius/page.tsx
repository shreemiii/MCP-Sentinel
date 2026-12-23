import type { Metadata } from "next";
import { Suspense } from "react";

import { BlastPage } from "@/ui/blast";

export const metadata: Metadata = { title: "Blast radius", description: "Pick a library and see every MCP server that would install it, directly or through another package." };

export default function Page() {
  return (
    <Suspense>
      <BlastPage />
    </Suspense>
  );
}
