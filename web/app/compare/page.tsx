import type { Metadata } from "next";
import { Suspense } from "react";

import { ComparePage } from "@/ui/compare";

export const metadata: Metadata = { title: "Compare servers", description: "Up to four MCP servers side by side." };

export default function Page() {
  return (
    <Suspense>
      <ComparePage />
    </Suspense>
  );
}
