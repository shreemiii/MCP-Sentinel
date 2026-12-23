"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useDeferredValue, useMemo, useState } from "react";

import { type Core, loadAdvisories, loadCore, loadFindings, loadPackages } from "@/data/store";
import { useData } from "@/data/use-data";
import { EMPTY, exploreHref, type Filter, matches, NEEDS, order, toQuery } from "@/lib/filter";
import { colorOf } from "@/lib/layouts";
import { csv, download } from "@/lib/sbom";
import { dayToDate, DEPLOYMENTS, ECOSYSTEMS, ENDPOINTS, longDay, monthIndex, monthLabel, num, packageHref, percent, serverHref, SEVERITIES, STATES } from "@/lib/words";
import { Bars, Loading, PageHead, ServerRow, stateLine } from "@/ui/bits";
import { Scene } from "@/ui/scene";

type One = "state" | "severity" | "ecosystem" | "runs" | "month" | "endpoint";

/** Counts for one chart: every filter applies except the chart's own, so its other bars stay readable. */
function tally(core: Core, filter: Filter, own: One | "needs", groups: number, group: (i: number) => number | number[]): number[] {
  const others = own === "needs" ? filter : { ...filter, [own]: "" };
  const out = new Array<number>(groups).fill(0);
  for (let i = 0; i < core.n; i++) {
    if (!matches(core, i, others)) continue;
    const at = group(i);
    if (typeof at === "number") out[at] += 1;
    else for (const one of at) out[one] += 1;
  }
  return out;
}

export function Months({ core, filter, onPick }: { core: Core; filter: Filter; onPick: (month: string) => void }) {
  const [over, setOver] = useState<number | null>(null);
  const months = monthIndex(core.meta.epoch, (Date.parse(core.meta.snapshot) - Date.parse(core.meta.epoch)) / 86_400_000) + 1;
  const cells = useMemo(() => tally(core, filter, "month", months * 4, (i) => monthIndex(core.meta.epoch, core.day[i]) * 4 + Math.min(3, core.state[i])), [core, filter, months]);
  const totals = Array.from({ length: months }, (_, m) => cells.slice(m * 4, m * 4 + 4).reduce((a, b) => a + b, 0));
  const most = Math.max(1, ...totals);
  const shown = over ?? (filter.month ? Number(filter.month) : null);
  return (
    <div className="months">
      <div className="month-bars" onPointerLeave={() => setOver(null)}>
        {totals.map((total, m) => (
          <button key={m} type="button" aria-pressed={filter.month === String(m)} data-off={filter.month && filter.month !== String(m) ? "" : undefined}
            aria-label={`${monthLabel(core.meta.epoch, m, true)}: ${num(total)} servers`} onPointerEnter={() => setOver(m)} onFocus={() => setOver(m)} onBlur={() => setOver(null)} onClick={() => onPick(String(m))}>
            <span className="room"><span className="stack" style={{ height: `${(100 * total) / most}%` }}>
              {[3, 2, 1, 0].map((s) => (cells[m * 4 + s] ? <i key={s} style={{ flexGrow: cells[m * 4 + s], background: STATES[s].color }} /> : null))}
            </span></span>
            <small>{monthLabel(core.meta.epoch, m)}{m === 0 || m === 4 ? <i>{m ? 2026 : 2025}</i> : null}</small>
          </button>
        ))}
      </div>
      <p className="readout" aria-live="polite">
        {shown === null ? <>Point at a month to read it. The last one stops on {longDay(core.meta.snapshot)}.</> : (
          <>
            <b>{monthLabel(core.meta.epoch, shown, true)}: {num(totals[shown])}</b>
            {STATES.slice(0, 4).map((state, s) => <span key={state.key}><i className="dot" style={{ background: state.color }} />{state.short} {num(cells[shown * 4 + s])}</span>)}
          </>
        )}
      </p>
    </div>
  );
}

export function Dashboard() {
  const router = useRouter();
  const { data: core, error } = useData("core", loadCore);
  const [live, setFilter] = useState<Filter>(EMPTY);
  const filter = useDeferredValue(live);
  const { data: more } = useData("dashboard", () => Promise.all([loadFindings(), loadPackages(), loadAdvisories()]));
  const pick = (key: One) => (value: string) => setFilter((old) => ({ ...old, [key]: old[key] === value ? "" : value }));
  const pickNeed = (value: string) => setFilter((old) => ({ ...old, needs: old.needs.includes(value) ? old.needs.filter((n) => n !== value) : [...old.needs, value] }));

  const chosen = useMemo(() => {
    if (!core) return [];
    const rows: number[] = [];
    for (let i = 0; i < core.n; i++) if (matches(core, i, filter)) rows.push(i);
    return order(core, rows, "findings");
  }, [core, filter]);
  const counts = useMemo(() => core && {
    state: tally(core, filter, "state", 5, (i) => core.state[i]),
    severity: tally(core, filter, "severity", 5, (i) => (core.state[i] === 0 ? core.severity[i] : [])),
    ecosystem: tally(core, filter, "ecosystem", 6, (i) => ECOSYSTEMS.flatMap((_, bit) => (core.ecosystems[i] & (1 << bit) ? [bit] : []))),
    runs: tally(core, filter, "runs", 4, (i) => core.deployment[i]),
    endpoint: tally(core, filter, "endpoint", 5, (i) => core.endpoint[i]),
    needs: NEEDS.map((need) => {
      const wanted = { ...filter, needs: [...new Set([...filter.needs, need.key])] };
      let sum = 0;
      for (let i = 0; i < core.n; i++) sum += Number(matches(core, i, wanted));
      return sum;
    }),
  }, [core, filter]);
  const tops = useMemo(() => {
    if (!core || !more) return null;
    const [findings, packages, advisories] = more;
    const inside = new Uint8Array(core.n);
    for (const i of chosen) inside[i] = 1;
    const count = (key: Uint32Array) => {
      const seen = new Map<number, Set<number>>();
      for (let at = 0; at < findings.server.length; at++) if (inside[findings.server[at]]) {
        const set = seen.get(key[at]);
        if (set) set.add(findings.server[at]);
        else seen.set(key[at], new Set([findings.server[at]]));
      }
      return [...seen].map(([id, set]) => [id, set.size] as const).sort((a, b) => b[1] - a[1]).slice(0, 7);
    };
    return { packages: count(findings.pkg).map(([id, n]) => ({ key: packages.n[id], n })), advisories: count(findings.advisory).map(([id, n]) => ({ ...advisories[id], n })) };
  }, [core, more, chosen]);

  const lit = useMemo(() => (core && toQuery(filter) ? new Map(chosen.map((i) => [i, colorOf(core, i)])) : undefined), [core, filter, chosen]);

  if (!core || !counts) return <><PageHead title="Dashboard" /><Loading error={error} what="50,019 servers" /></>;
  const total = chosen.length;
  const chips: { label: string; clear: () => void }[] = [
    ...(filter.state ? [{ label: STATES.find((s) => s.key === filter.state)!.label, clear: () => pick("state")(filter.state) }] : []),
    ...(filter.severity ? [{ label: `${SEVERITIES[Number(filter.severity)].label} severity`, clear: () => pick("severity")(filter.severity) }] : []),
    ...(filter.ecosystem ? [{ label: ECOSYSTEMS.find((e) => e.key === filter.ecosystem)!.label, clear: () => pick("ecosystem")(filter.ecosystem) }] : []),
    ...(filter.runs ? [{ label: DEPLOYMENTS.find((d) => d.key === filter.runs)!.label, clear: () => pick("runs")(filter.runs) }] : []),
    ...(filter.endpoint ? [{ label: ENDPOINTS.find((e) => e.key === filter.endpoint)!.label, clear: () => pick("endpoint")(filter.endpoint) }] : []),
    ...(filter.month ? [{ label: monthLabel(core.meta.epoch, Number(filter.month), true), clear: () => pick("month")(filter.month) }] : []),
    ...filter.needs.map((need) => ({ label: NEEDS.find((n) => n.key === need)!.label, clear: () => pickNeed(need) })),
  ];
  const sum = (test: (i: number) => boolean) => chosen.reduce((n, i) => n + Number(test(i)), 0);
  const figures = [
    ["With a known vulnerability", sum((i) => core.state[i] === 0)],
    ["Critical at worst", sum((i) => core.severity[i] === 4)],
    ["With one used in attacks", sum((i) => core.kev[i] > 0)],
    ["Nothing to check", sum((i) => core.state[i] === 3)],
  ] as const;
  const save = () => download("mcp-sentinel-servers.csv", csv([
    ["server", "status", "known_vulnerabilities", "worst_severity", "used_in_attacks", "runs", "last_published"],
    ...chosen.map((i) => [core.names[i], stateLine(core, i), core.advisories[i] === 65535 ? "" : core.advisories[i], core.state[i] === 0 ? SEVERITIES[core.severity[i]].label : "", core.kev[i], DEPLOYMENTS[core.deployment[i]].label,
      dayToDate(core.meta.epoch, core.day[i]).toISOString().slice(0, 10)]),
  ]), "text/csv");

  return (
    <div data-busy={live !== filter || undefined} className="dash">
      <PageHead title="Dashboard">Every chart is a filter. Press a bar and the whole page follows.</PageHead>
      <div className="wide">
        <div className="dash-bar">
          <p aria-live="polite"><strong>{num(total)}</strong> {total === 1 ? "server" : "servers"}</p>
          <div className="chips">
            {chips.map((chip) => <button key={chip.label} type="button" className="chip is-on" onClick={chip.clear} aria-label={`Remove filter: ${chip.label}`}>{chip.label}<span aria-hidden="true">×</span></button>)}
            {chips.length > 1 ? <button type="button" className="quiet" onClick={() => setFilter(EMPTY)}>Clear all</button> : null}
          </div>
          <div className="actions">
            <button type="button" className="button" onClick={save} disabled={!total}>Download CSV</button>
            <Link className="button is-primary" href={exploreHref(filter)}>Open in search</Link>
          </div>
        </div>
        <dl className="figures">
          {figures.map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{num(value)}<small>{percent(value, total)}</small></dd></div>)}
        </dl>
        <div className="grid">
          <section className="panel is-two"><h2>Last published, by month</h2><Months core={core} filter={filter} onPick={pick("month")} /></section>
          <section className="panel is-dish"><h2>Every server is a dot</h2>
            <div className="blast-dish"><Scene core={core} layout="disc" lit={lit} label={`${num(total)} servers in this selection, lit among all servers`} onPick={(server) => router.push(serverHref(core.names[server]))} /></div>
            <p className="note">Oldest in the middle, newest at the rim. Your selection stays lit. Press a dot to open it.</p></section>
          <section className="panel"><h2>What the checks found</h2>
            <Bars label="Check results" rows={STATES.slice(0, 4).map((s, at) => ({ key: s.key, label: s.label, value: counts.state[at], color: s.color, help: s.help }))} total={counts.state.reduce((a, b) => a + b, 0)} picked={filter.state} onPick={pick("state")} /></section>
          <section className="panel"><h2>Worst known vulnerability</h2>
            <Bars label="Worst severity" rows={[4, 3, 2, 1].map((s) => ({ key: String(s), label: SEVERITIES[s].label, value: counts.severity[s], color: SEVERITIES[s].color }))} total={counts.severity.reduce((a, b) => a + b, 0)} picked={filter.severity} onPick={pick("severity")} /></section>
          <section className="panel"><h2>Where it runs</h2>
            <Bars label="Where it runs" rows={DEPLOYMENTS.map((d, at) => ({ key: d.key, label: d.label, value: counts.runs[at], help: d.help }))} total={counts.runs.reduce((a, b) => a + b, 0)} picked={filter.runs} onPick={pick("runs")} /></section>
          <section className="panel"><h2>Did hosted servers answer?</h2>
            <Bars label="Endpoint status" rows={[1, 2, 3, 4].map((e) => ({ key: ENDPOINTS[e].key, label: ENDPOINTS[e].label, value: counts.endpoint[e] }))} total={counts.endpoint.slice(1).reduce((a, b) => a + b, 0)} picked={filter.endpoint} onPick={pick("endpoint")} />
            <p className="note">Recorded by Agora around the snapshot date, not live.</p></section>
          <section className="panel"><h2>How it is packaged</h2>
            <Bars label="Package types" rows={ECOSYSTEMS.map((e, at) => ({ key: e.key, label: e.label, value: counts.ecosystem[at] }))} picked={filter.ecosystem} onPick={pick("ecosystem")} /></section>
          <section className="panel"><h2>Libraries behind it</h2>
            {tops ? tops.packages.length ? <Bars label="Affected libraries" rows={tops.packages.map((p) => ({ key: p.key, label: p.key.split("|")[1], value: p.n, color: "#ff7a5c", href: packageHref(p.key) }))} /> : <p className="empty">No known vulnerability in this selection.</p> : <Loading what="libraries" />}</section>
          <section className="panel"><h2>What to look for</h2>
            <Bars label="Properties" rows={NEEDS.map((n, at) => ({ key: n.key, label: n.label, value: counts.needs[at] }))} picked={filter.needs} onPick={pickNeed} /></section>
          <section className="panel"><h2>Look at these first</h2>
            <ul className="server-list is-tight">{chosen.slice(0, 5).map((i) => <ServerRow key={i} core={core} i={i} />)}</ul></section>
          <section className="panel is-three"><h2>Vulnerabilities that reach the most servers</h2>
            {tops ? tops.advisories.length ? (
              <table className="table">
                <thead><tr><th>Vulnerability</th><th>What it is</th><th>Severity</th><th className="right">Servers</th></tr></thead>
                <tbody>{tops.advisories.map((a) => <tr key={a.id}><td><Link href={`/ask/?q=${encodeURIComponent(a.id)}`}>{a.id}</Link></td><td>{a.t}</td><td><i className="dot" style={{ background: SEVERITIES[a.s ?? 0].color }} />{SEVERITIES[a.s ?? 0].label}</td><td className="right">{num(a.n)}</td></tr>)}</tbody>
              </table>
            ) : <p className="empty">None in this selection.</p> : <Loading what="vulnerabilities" />}</section>
        </div>
      </div>
    </div>
  );
}
