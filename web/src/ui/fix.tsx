"use client";

import Link from "next/link";
import { useMemo, useState } from "react";

import { type Core, isDeleted, loadAdvisories, loadCore, loadFindings, loadPackages } from "@/data/store";
import { useData } from "@/data/use-data";
import { Planner } from "@/lib/plan";
import { csv, download } from "@/lib/sbom";
import { ecosystemLabel, num, packageHref, percent, plural } from "@/lib/words";
import { Loading, PageHead } from "@/ui/bits";
import { Scene } from "@/ui/scene";

const SCOPES = [
  { key: "all", label: "Any known vulnerability" },
  { key: "high", label: "High or critical at worst" },
  { key: "exploited", label: "With one used in attacks" },
] as const;

function Plan({ core, planner, names }: { core: Core; planner: Planner; names: string[] }) {
  const [done, setDone] = useState<number[]>([]);
  const set = useMemo(() => new Set(done), [done]);
  const next = useMemo(() => planner.next(set, 14), [planner, set]);
  const left = useMemo(() => planner.remaining(set), [planner, set]);
  const lit = useMemo(() => new Map(planner.servers.map((server) => [server, planner.isClear(server, set) ? "#9fd8c0" : "#ff5a50"])), [planner, set]);
  const total = planner.servers.length;
  const name = (pkg: number) => names[pkg].split("|")[1];
  const most = Math.max(1, ...next.map((row) => row.servers));
  const save = () => {
    const steps = planner.plan(50);
    download("upgrade-plan.csv", csv([["step", "library", "package_type", "servers_cleared", "servers_left"], ...steps.map((s, at) => [at + 1, name(s.pkg), ecosystemLabel(names[s.pkg].split("|")[0]), s.clears, s.remaining])]), "text/csv");
  };
  return (
    <div className="fix">
      <div className="fix-side">
        <p className="fix-count" aria-live="polite"><strong>{num(left)}</strong><span>of {num(total)} servers still have a known vulnerability</span></p>
        <div className="meter" role="img" aria-label={`${percent(total - left, total)} cleared`}><i style={{ width: `${(100 * (total - left)) / total}%` }} /></div>
        <div className="blast-dish"><Scene core={core} layout="disc" lit={lit} label={`${num(total - left)} servers cleared, ${num(left)} left`} /></div>
        <ul className="legend"><li><i style={{ background: "#ff5a50" }} />Still affected</li><li><i style={{ background: "#9fd8c0" }} />Cleared</li></ul>
        {planner.withoutFix ? <p className="note">{plural(planner.withoutFix, "server")} cannot be cleared by upgrades alone, because at least one vulnerability has no fixed version listed.</p> : null}
      </div>
      <div>
        <div className="result-bar">
          <p>{done.length ? <><strong>{done.length}</strong> {done.length === 1 ? "upgrade" : "upgrades"} done</> : "Press an upgrade to apply it"}</p>
          <button type="button" className="button is-primary" disabled={!next.length} onClick={() => setDone([...done, ...planner.plan(5, done).map((step) => step.pkg)])}>Apply the next five</button>
          {done.length ? <button type="button" className="quiet" onClick={() => setDone([])}>Start over</button> : null}
          <button type="button" className="button" onClick={save}>Download plan</button>
        </div>
        {done.length ? <div className="chips">{done.map((pkg) => <button key={pkg} type="button" className="chip is-on" aria-label={`Undo ${name(pkg)}`} onClick={() => setDone(done.filter((d) => d !== pkg))}>{name(pkg)}<span aria-hidden="true">×</span></button>)}</div> : null}
        <ol className="fix-list">
          {next.map((row) => (
            <li key={row.pkg}>
              <button type="button" onClick={() => setDone([...done, row.pkg])}>
                <span><strong>{name(row.pkg)}</strong> <small>{ecosystemLabel(names[row.pkg].split("|")[0])}</small></span>
                <span className="fix-numbers"><b>clears {num(row.clears)}</b><small>affects {num(row.servers)}</small></span>
                <span className="bar-track is-double"><i style={{ width: `${(100 * row.servers) / most}%` }} /><i className="is-front" style={{ width: `${(100 * row.clears) / most}%` }} /></span>
              </button>
              <Link href={packageHref(names[row.pkg])} aria-label={`Who uses ${name(row.pkg)}`}>Who uses it</Link>
            </li>
          ))}
        </ol>
        {!next.length ? <p className="empty">Every upgrade with a published fix is applied.</p> : null}
      </div>
    </div>
  );
}

export function FixPage() {
  const { data, error } = useData("fix", () => Promise.all([loadCore(), loadFindings(), loadPackages(), loadAdvisories()]));
  const [scope, setScope] = useState<(typeof SCOPES)[number]["key"]>("all");
  const planner = useMemo(() => {
    if (!data) return null;
    const [core, findings] = data;
    return new Planner(findings, (i) => !isDeleted(core, i) && (scope === "all" || (scope === "high" ? core.severity[i] >= 3 : core.kev[i] > 0)));
  }, [data, scope]);
  return (
    <>
      <PageHead title="Fix first">A server is clear only when every affected library in it is upgraded. This finds the order that clears the most servers soonest.</PageHead>
      <div className="wide">
        {!data || !planner ? <Loading error={error} what="findings" /> : (
          <>
            <div className="segmented" role="group" aria-label="Which servers">{SCOPES.map((item) => <button key={item.key} type="button" aria-pressed={scope === item.key} onClick={() => setScope(item.key)}>{item.label}</button>)}</div>
            <Plan key={scope} core={data[0]} planner={planner} names={data[2].n} />
          </>
        )}
      </div>
    </>
  );
}
