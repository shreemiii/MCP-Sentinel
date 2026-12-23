import type { Metadata } from "next";
import { Suspense } from "react";

import { SetupPage } from "@/ui/my-setup";

export const metadata: Metadata = { title: "My setup", description: "Check your own Claude, Cursor, VS Code or Codex settings against your rules. Nothing leaves your browser." };

export default function Page() {
  return (
    <Suspense>
      <SetupPage />
    </Suspense>
  );
}
