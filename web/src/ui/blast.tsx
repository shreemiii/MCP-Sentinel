"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { useCallback, useMemo, useState } from "react";

import { type Core, isDeleted, loadAdvisories, loadCore, loadFindings, loadPackages, loadProfile, loadUsage, type Packages, type Usage } from "@/data/store";
import { useData } from "@/data/use-data";
import { csv, download } from "@/lib/sbom";
import { ecosystemLabel, longDay, num, packageHref, percent, plural, serverHref, SEVERITIES, splitName } from "@/lib/words";
import { Bars, Loading, PageHead, ServerRow } from "@/ui/bits";
import { Picker } from "@/ui/picker";
import { Scene } from "@/ui/scene";

const COLOR = { direct: "#ff5a50", through: "#ffc073" };

function Path({ server, pkg }: { server: number; pkg: string }) {
  const { data } = useData(server, () => loadProfile(server));
  const finding = data?.f?.find((f) => f.p === pkg);
  if (!data) return <p className="note">Loading the path</p>;
  if (!finding?.path?.length) return <p className="note">No path is stored, because this library has no known vulnerability here.</p>;
  return <p className="note">{[finding.root.split("|")[1], ...finding.path].map((step, at) => <span key={at} className="path-step">{step}</span>)}</p>;
}

function Result({ core, packages, at }: { core: Core; packages: Packages; at: number }) {
  const router = useRouter();
  const key = packages.n[at];
  const [ecosystem, name] = key.split("|");
  const { data, error } = useData(at, () => Promise.all([loadUsage(at), loadFindings(), loadAdvisories()]));
  const [version, setVersion] = useState("");
  const [how, setHow] = useState("");
  const [shown, setShown] = useState(20);
  const [open, setOpen] = useState<number | null>(null);
  const view = useMemo(() => {
    if (!data) return null;
    const [usage, findings, advisories] = data;
    const all = usage.servers.filter((u) => !isDeleted(core, u.server));
    const count = (test: (u: Usage) => boolean) => all.reduce((sum, u) => sum + Number(test(u)), 0);
    const versions = usage.versions.map(([v]) => ({ v, n: count((u) => u.versions.includes(v)) })).filter((row) => row.n).sort((a, b) => b.n - a.n);
    const rows = all.filter((u) => (!version || u.versions.includes(version)) && (!how || (how === "direct") === u.how > 0)).sort((a, b) => b.how - a.how || core.severity[b.server] - core.severity[a.server] || a.server - b.server);
    const known = new Map<number, Set<number>>();
    for (let f = 0; f < findings.server.length; f++) if (findings.pkg[f] === at && !isDeleted(core, findings.server[f])) known.set(findings.advisory[f], (known.get(findings.advisory[f]) ?? new Set()).add(findings.server[f]));
    return {
      total: all.length, direct: count((u) => u.how > 0), versions, rows,
      lit: new Map(rows.map((u) => [u.server, u.how ? COLOR.direct : COLOR.through])),
      known: [...known].map(([a, servers]) => ({ ...advisories[a], n: servers.size })).sort((a, b) => Number(Boolean(b.kev)) - Number(Boolean(a.kev)) || (b.s ?? 0) - (a.s ?? 0) || b.n - a.n),
    };
  }, [data, core, at, version, how]);
  if (!view) return <Loading error={error} what="its users" />;
  const save = () => download(`servers-using-${name.replace(/[^\w.-]+/g, "_")}.csv`, csv([["server", "uses_it", "versions"], ...view.rows.map((u) => [core.names[u.server], u.how ? "directly" : "through another package", u.versions.join(" ")])]), "text/csv");
  return (
    <div className="blast">
      <div className="blast-dish">
        <Scene core={core} layout="disc" lit={view.lit} label={`${num(view.rows.length)} servers that would install ${name}`} onPick={(server) => router.push(serverHref(core.names[server]))} />
        <ul className="legend"><li><i style={{ background: COLOR.direct }} />Uses it directly</li><li><i style={{ background: COLOR.through }} />Through another package</li></ul>
      </div>
      <div className="blast-side">
        <h2>{name} <small>{ecosystemLabel(ecosystem)}</small></h2>
        <p className="big-line" aria-live="polite"><strong>{num(view.total)}</strong> servers would install it. {num(view.total - view.direct)} get it through another package and may not know.</p>
        <div className="segmented" role="group" aria-label="How it is used">
          {[["", "All"], ["direct", "Directly"], ["through", "Through another"]].map(([value, label]) => <button key={value} type="button" aria-pressed={how === value} onClick={() => setHow(value)}>{label}</button>)}
        </div>
        <h3>Versions a fresh install brings in</h3>
        <Bars label="Versions" rows={view.versions.slice(0, 6).map((row) => ({ key: row.v, label: row.v, value: row.n }))} total={view.total} picked={version} onPick={(v) => setVersion(version === v ? "" : v)} />
        {view.versions.length > 6 ? <p className="note">and {plural(view.versions.length - 6, "more version")}</p> : null}
        <h3>Known vulnerabilities in it</h3>
        {view.known.length ? (
          <ul className="advisories">{view.known.slice(0, 5).map((a) => <li key={a.id}><i className="dot" style={{ background: SEVERITIES[a.s ?? 0].color }} /><span><a href={`https://osv.dev/vulnerability/${a.id}`}>{a.id}</a> {a.t}{a.kev ? <b className="alarm">Used in attacks</b> : null}</span><small>{num(a.n)}</small></li>)}
            {view.known.length > 5 ? <li className="note">and {view.known.length - 5} more</li> : null}</ul>
        ) : <p className="note">None in the versions these servers install, as of {longDay(core.meta.checked)}.</p>}
      </div>
      <section className="blast-list">
        <div className="result-bar"><p><strong>{num(view.rows.length)}</strong> {view.rows.length === 1 ? "server" : "servers"}{version ? ` on ${version}` : ""} ({percent(view.rows.length, 48673)} of the registry)</p><button type="button" className="button" onClick={save}>Download CSV</button></div>
        <ul className="server-list">
          {view.rows.slice(0, shown).map((u) => (
            <ServerRow key={u.server} core={core} i={u.server} description={`${u.how === 2 ? "Is this package" : u.how ? "Uses it directly" : "Gets it through another package"}: ${u.versions.join(", ")}`}
              extra={<div className="row-extra"><button type="button" className="quiet" aria-expanded={open === u.server} onClick={() => setOpen(open === u.server ? null : u.server)}>{open === u.server ? "Hide path" : "Show path"}</button>{open === u.server ? <Path server={u.server} pkg={key} /> : null}</div>} />
          ))}
        </ul>
        {view.rows.length > shown ? <button type="button" className="button more-rows" onClick={() => setShown(shown + 40)}>Show more</button> : null}
      </section>
    </div>
  );
}

const SUGGEST = ["npm|express", "npm|axios", "npm|lodash", "npm|hono", "npm|sharp", "pypi|requests", "pypi|litellm", "pypi|starlette"];

export function BlastPage() {
  const router = useRouter();
  const wanted = (useSearchParams().get("package") ?? "npm:express").replace(":", "|");
  const { data, error } = useData("blast", () => Promise.all([loadCore(), loadPackages()]));
  const packages = data?.[1];
  const find = useCallback((query: string) => {
    const q = query.toLowerCase();
    const scored: [number, number][] = [];
    packages?.n.forEach((entry, at) => {
      const name = entry.slice(entry.indexOf("|") + 1).toLowerCase();
      if (name === q) scored.push([0, at]);
      else if (name.startsWith(q)) scored.push([1, at]);
      else if (name.includes(q)) scored.push([2, at]);
    });
    return scored.sort((a, b) => a[0] - b[0] || a[1] - b[1]).slice(0, 8).map(([, at]) => ({ key: packages!.n[at], title: packages!.n[at].split("|")[1], note: `${ecosystemLabel(packages!.n[at].split("|")[0])}, in ${plural(packages!.c[at], "server")}` }));
  }, [packages]);
  const at = packages ? packages.n.indexOf(wanted) : -1;
  const go = (key: string) => router.push(packageHref(key), { scroll: false });
  return (
    <>
      <PageHead title="Blast radius">Pick a library and see every MCP server that would install it, directly or through another package.</PageHead>
      <div className="wide">
        {!data ? <Loading error={error} what="33,758 libraries" /> : (
          <>
            <Picker label="Library" placeholder="Type a library, such as axios" find={find} onPick={go} empty="No server installs a library with that name." />
            <div className="chips" role="group" aria-label="Common libraries">{SUGGEST.filter((key) => packages!.n.includes(key)).map((key) => <button key={key} type="button" className="chip" aria-pressed={wanted === key} onClick={() => go(key)}>{key.split("|")[1]}</button>)}</div>
            {at >= 0 ? <Result key={at} core={data[0]} packages={data[1]} at={at} /> : <p className="empty">No server in the snapshot would install {splitName(wanted.split("|")[1] ?? wanted).title}.</p>}
          </>
        )}
      </div>
    </>
  );
}
