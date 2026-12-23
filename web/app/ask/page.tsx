import type { Metadata } from "next";
import { Suspense } from "react";

import { AskPage } from "@/ui/ask";

export const metadata: Metadata = { title: "Ask", description: "Ask about servers, libraries and vulnerabilities. Every answer comes from the stored data, with its sources." };

export default function Page() {
  return (
    <Suspense>
      <AskPage />
    </Suspense>
  );
}
