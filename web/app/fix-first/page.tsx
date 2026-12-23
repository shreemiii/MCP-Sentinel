import type { Metadata } from "next";
import { Suspense } from "react";

import { FixPage } from "@/ui/fix";

export const metadata: Metadata = { title: "Fix first", description: "Library upgrades ranked by how many MCP servers each one clears." };

export default function Page() {
  return (
    <Suspense>
      <FixPage />
    </Suspense>
  );
}
