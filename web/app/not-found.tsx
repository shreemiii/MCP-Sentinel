import Link from "next/link";

import { PageHead } from "@/ui/bits";

export default function NotFound() {
  return (
    <>
      <PageHead title="This page does not exist">The address may be old or mistyped.</PageHead>
      <div className="wide actions"><Link className="button is-primary" href="/search/">Search servers</Link><Link className="button" href="/">Go to the start</Link></div>
    </>
  );
}
