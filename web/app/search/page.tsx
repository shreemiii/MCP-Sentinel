import type { Metadata } from "next";
import { Suspense } from "react";

import { SearchPage } from "@/ui/search";

export const metadata: Metadata = { title: "Search", description: "Search 50,019 MCP servers by name, description, package type, severity and what was checked." };

export default function Page() {
  return (
    <Suspense>
      <SearchPage />
    </Suspense>
  );
}
