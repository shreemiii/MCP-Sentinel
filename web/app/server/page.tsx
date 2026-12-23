import type { Metadata } from "next";
import { Suspense } from "react";

import { ServerPage } from "@/ui/server";

export const metadata: Metadata = { title: "Server review", description: "The evidence a risk review asks for, for one MCP server." };

export default function Page() {
  return (
    <Suspense>
      <ServerPage />
    </Suspense>
  );
}
