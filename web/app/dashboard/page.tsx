import type { Metadata } from "next";

import { Dashboard } from "@/ui/dashboard";

export const metadata: Metadata = { title: "Dashboard", description: "Every chart is a filter. Press a bar to see the rest of the registry through it." };

export default function Page() {
  return <Dashboard />;
}
