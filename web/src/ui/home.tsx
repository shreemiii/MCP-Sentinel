"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo, useState, useSyncExternalStore } from "react";

import { type Core, isDeleted, loadCore, loadFindings, loadPackages, loadUsage } from "@/data/store";
import { useData } from "@/data/use-data";
import { exploreHref } from "@/lib/filter";
import type { Layout } from "@/lib/layouts";
import { Planner } from "@/lib/plan";
import { longDay, num, packageHref, percent, serverHref, SEVERITIES, STATES } from "@/lib/words";
import { Loading } from "@/ui/bits";
import { Finder } from "@/ui/finder";
import { Scene } from "@/ui/scene";

const VIEWS: { key: Layout; label: string }[] = [
  { key: "rings", label: "All servers" },
  { key: "state", label: "What the checks found" },
  { key: "growth", label: "Month by month" },
  { key: "runs", label: "Where they run" },
];
const NOTES: Record<string, string> = {
  rings: "Every dot is one real server. The oldest are in the middle, the newest at the rim.",
  state: "Areas are true to scale. Most servers are hosted elsewhere, so there is nothing to look up.",
  growth: "The month each server was last published. October stops at the snapshot, on the 23rd.",
  runs: "A server on your machine runs with your access. A hosted one sees whatever you send it.",
};

const narrow = "(max-width: 640px)";
const watch = (change: () => void) => {
  const query = window.matchMedia(narrow);
  query.addEventListener("change", change);
  return () => query.removeEventListener("change", change);
};

function Hero({ core }: { core?: Core }) {
  const router = useRouter();
  const [view, setView] = useState<Layout>("rings");
  const small = useSyncExternalStore(watch, () => window.matchMedia(narrow).matches, () => false);
  return (
    <section className="hero" aria-labelledby="hero-title">
      {core ? (
        <Scene
          core={core}
          layout={view}
          inset={small ? [0.02, 0.02, 0.4, 0.285] : [0.03, 0.03, 0.55, 0.115]}
          rings={small ? { x: 0, y: -0.14, scale: 1.75 } : { x: 0.24, y: -0.4, scale: 1.75 }}
          label="A picture made of 48,673 dots, one for each listed server"
          onPick={(server) => router.push(serverHref(core.names[server]))}
          onLabel={view === "growth" ? (month) => router.push(exploreHref({ month })) : view === "state" ? (state) => router.push(exploreHref({ state })) : (runs) => router.push(exploreHref({ runs }))}
        />
      ) : null}
      <div className="hero-text">
        <h1 id="hero-title">Know what you plug into your AI</h1>
        <p>MCP servers let AI assistants read files, query databases and move money. MCP Sentinel looks up all {num(50019)} in the official registry, and tells you what nobody has checked.</p>
        <Finder />
      </div>
      <div className="hero-foot">
        <div className="segmented" role="group" aria-label="Arrange the dots">
          {VIEWS.map((item) => <button key={item.key} type="button" aria-pressed={view === item.key} onClick={() => setView(item.key)}>{item.label}</button>)}
        </div>
        <p aria-live="polite">{NOTES[view]}</p>
        <ul className="legend" aria-label="Colors">
          <li><i style={{ background: SEVERITIES[4].color }} />Critical</li>
          <li><i style={{ background: SEVERITIES[3].color }} />High</li>
          <li><i style={{ background: SEVERITIES[2].color }} />Moderate</li>
          {STATES.slice(1, 4).map((state) => <li key={state.key}><i style={{ background: state.color }} />{state.short}</li>)}
        </ul>
      </div>
    </section>
  );
}

function OneLibrary({ core }: { core: Core }) {
  const { data } = useData("plan", () => Promise.all([loadFindings(), loadPackages()]));
  const [step, setStep] = useState(0);
  const planner = useMemo(() => data && new Planner(data[0], (server) => !isDeleted(core, server)), [data, core]);
  const plan = useMemo(() => planner?.plan(5), [planner]);
  if (!data || !planner || !plan) return <Loading what="the upgrade plan" />;
  const total = planner.servers.length;
  const left = step ? plan[step - 1].remaining : total;
  const name = (pkg: number) => data[1].n[pkg].split("|")[1];
  return (
    <div className="one-library">
      <div className="big-share" role="img" aria-label={`${num(total - left)} of ${num(total)} affected servers cleared`}>
        {plan.map((item, at) => <i key={item.pkg} data-done={at < step || undefined} style={{ flexGrow: item.clears }} />)}
        <i className="rest" style={{ flexGrow: plan[4].remaining }} />
      </div>
      <p className="big-line" aria-live="polite">
        <strong>{num(left)}</strong> {step ? `of ${num(total)} still have a known vulnerability` : "servers have at least one known vulnerability"}
      </p>
      <ol className="steps">
        {plan.map((item, at) => (
          <li key={item.pkg}>
            <button type="button" aria-pressed={at < step} onClick={() => setStep(at < step ? at : at + 1)}>
              <span>Upgrade <b>{name(item.pkg)}</b></span>
              <small>clears {num(item.clears)}</small>
            </button>
          </li>
        ))}
      </ol>
      <Link className="button" href="/fix-first/">Plan the whole list</Link>
    </div>
  );
}

const POPULAR = ["npm|zod", "npm|express", "npm|axios", "pypi|mcp", "pypi|httpx", "npm|sharp", "npm|lodash", "pypi|requests"];

function BlastTeaser({ core }: { core: Core }) {
  const { data: packages } = useData("packages", loadPackages);
  const [pick, setPick] = useState("npm|express");
  const { data: usage } = useData(packages ? pick : null, () => loadUsage(packages!.n.indexOf(pick)));
  const lit = useMemo(() => usage && new Map(usage.servers.map((u) => [u.server, u.how ? "#ff5a50" : "#ffc073"])), [usage]);
  const count = usage?.servers.filter((u) => !isDeleted(core, u.server)).length;
  const direct = usage?.servers.filter((u) => u.how && !isDeleted(core, u.server)).length ?? 0;
  return (
    <div className="blast-teaser">
      <div className="blast-dish"><Scene core={core} layout="disc" lit={lit} label={`Servers that would install ${pick.split("|")[1]}, lit up among all servers`} /></div>
      <div>
        <h2>A library turns out to be dangerous. Who has it?</h2>
        <p>When Log4Shell broke in 2021, finding every affected system was the hard part. Pick a library and see every MCP server that would install it, even through another package.</p>
        <div className="chips" role="group" aria-label="Library">
          {POPULAR.map((key) => <button key={key} type="button" className="chip" aria-pressed={pick === key} onClick={() => setPick(key)}>{key.split("|")[1]}</button>)}
        </div>
        <p className="big-line" aria-live="polite">{count === undefined ? "Counting" : <><strong>{num(count)}</strong> servers would install it. {num(count - direct)} never mention it.</>}</p>
        <Link className="button is-primary" href={packageHref(pick)}>Open the blast radius</Link>
      </div>
    </div>
  );
}

const ROLES = [
  { who: "Security teams", ask: "Can we approve this server?", get: "A review sheet per server with the evidence a third-party risk review asks for, and an SBOM to download.", href: "/search/", go: "Find a server" },
  { who: "Platform teams", ask: "What are our developers running?", get: "Paste a Claude, Cursor or VS Code settings file. Each server is held against your own rules.", href: "/my-setup/", go: "Check a setup" },
  { who: "Incident response", ask: "Are we hit by today's vulnerability?", get: "The path from each server to the affected library, and the version that fixes it.", href: "/blast-radius/", go: "Trace a library" },
  { who: "Maintainers", ask: "Which upgrade helps the most people?", get: "Upgrades ranked by how many servers each one clears.", href: "/fix-first/", go: "See the ranking" },
];

export function Home() {
  const { data: core, error } = useData("core", loadCore);
  const found = core ? core.state.reduce((sum, state, i) => sum + Number(state === 0 && core.status[i] !== 2), 0) : 0;
  return (
    <>
      <Hero core={core} />
      {error ? <Loading error={error} /> : null}
      {core ? (
        <>
          <section className="band split">
            <div>
              <h2>Fix one library, clear two thirds of the problem</h2>
              <p>
                {num(found)} listed servers install something with a known vulnerability. Most of them share the same few libraries, so the order of upgrades matters more than their number. Press the upgrades to see what each one clears.
              </p>
            </div>
            <OneLibrary core={core} />
          </section>
          <section className="band is-deep"><BlastTeaser core={core} /></section>
          <section className="band">
            <h2>Who it is for</h2>
            <ul className="roles">
              {ROLES.map((role) => (
                <li key={role.who}>
                  <h3>{role.who}</h3>
                  <p className="role-ask">{role.ask}</p>
                  <p>{role.get}</p>
                  <Link href={role.href} className="more">{role.go}</Link>
                </li>
              ))}
            </ul>
          </section>
          <section className="band honest">
            <h2>It says so when it does not know</h2>
            <div>
              <p>
                {percent(core.state.reduce((sum, state) => sum + Number(state === 3), 0), 48673)} of listed servers run on someone else&apos;s computer. There is no package to look up, so MCP Sentinel never calls them clean. “Not checked” is its own answer everywhere on this site.
              </p>
              <p>
                The data is a snapshot of {longDay(core.meta.snapshot)}, looked up by {longDay(core.meta.checked)}. <Link href="/method/">Read how it was made</Link>
              </p>
            </div>
          </section>
        </>
      ) : null}
    </>
  );
}
