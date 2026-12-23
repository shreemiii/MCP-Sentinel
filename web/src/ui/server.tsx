"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useMemo, useState } from "react";

import { type Advisory, type Core, type Finding, hasFlag, indexOfName, isDeleted, loadAdvisories, loadCore, loadDependencies, loadProfile, loadText, type Profile } from "@/data/store";
import { useData } from "@/data/use-data";
import { type Item, review, type Verdict } from "@/lib/review";
import { download, sbom } from "@/lib/sbom";
import { DEPLOYMENTS, ecosystemLabel, longDay, num, packageHref, percent, plural, SEVERITIES, shortDay, splitName, STATE } from "@/lib/words";
import { Loading, PageHead, stateLine } from "@/ui/bits";
import { Finder } from "@/ui/finder";

export const VERDICTS: Record<Verdict, { label: string; mark: string }> = {
  attention: { label: "Look at this", mark: "!" },
  missing: { label: "Missing", mark: "–" },
  unknown: { label: "Not checked", mark: "?" },
  good: { label: "On record", mark: "✓" },
  na: { label: "Does not apply", mark: "·" },
};
const ORDER: Verdict[] = ["attention", "missing", "unknown", "good", "na"];

export function Checklist({ items }: { items: Item[] }) {
  return (
    <ul className="checklist">
      {[...items].sort((a, b) => ORDER.indexOf(a.verdict) - ORDER.indexOf(b.verdict)).map((item) => (
        <li key={item.key} data-verdict={item.verdict}>
          <span className="verdict" title={VERDICTS[item.verdict].label} aria-hidden="true">{VERDICTS[item.verdict].mark}</span>
          <div>
            <h3>{item.label} <small>{VERDICTS[item.verdict].label}</small></h3>
            <p>{item.detail}</p>
          </div>
          <span className="from">{item.source}</span>
        </li>
      ))}
    </ul>
  );
}

const split = (key: string) => {
  const [ecosystem, name] = key.split("|");
  return { ecosystem, name };
};

/** Findings grouped by library, because one upgrade closes all of a library's findings. */
function Findings({ findings, advisories }: { findings: Finding[]; advisories: Advisory[] }) {
  const groups = useMemo(() => {
    const map = new Map<string, Finding[]>();
    for (const finding of findings) map.set(`${finding.p}|${finding.v}`, [...(map.get(`${finding.p}|${finding.v}`) ?? []), finding]);
    const worst = (list: Finding[]) => Math.max(...list.map((f) => (advisories[f.a].kev ? 10 : 0) + (advisories[f.a].s ?? 0)));
    return [...map.values()].map((list) => list.sort((a, b) => (advisories[b.a].s ?? 0) - (advisories[a.a].s ?? 0) || (advisories[b.a].epss ?? 0) - (advisories[a.a].epss ?? 0))).sort((a, b) => worst(b) - worst(a) || b.length - a.length);
  }, [findings, advisories]);
  const [all, setAll] = useState(false);
  return (
    <>
      <div className="finding-groups">
        {(all ? groups : groups.slice(0, 6)).map((list, at) => {
          const first = list[0];
          const { ecosystem, name } = split(first.p);
          const top = advisories[first.a];
          const path = [split(first.root).name, ...(first.path ?? [])];
          return (
            <details key={`${first.p}|${first.v}`} open={at === 0}>
              <summary>
                <i className="dot" style={{ background: SEVERITIES[top.s ?? 0].color }} />
                <span><strong>{name}</strong> {first.v}</span>
                <span>{plural(list.length, "vulnerability", "vulnerabilities")}, {SEVERITIES[top.s ?? 0].label.toLowerCase()} at worst</span>
                {list.some((f) => advisories[f.a].kev) ? <span className="alarm">Used in attacks</span> : null}
              </summary>
              <div>
                <p className="note">{first.d ? "This is the server's own package." : <>How it gets in: {path.map((step, i) => <span key={i} className="path-step">{step}</span>)}</>}</p>
                <div className="scroll">
                  <table className="table">
                    <thead><tr><th>Vulnerability</th><th>What it is</th><th>Severity</th><th>Attack chance, 30 days</th><th>Fixed in</th></tr></thead>
                    <tbody>
                      {list.map((finding) => {
                        const advisory = advisories[finding.a];
                        return (
                          <tr key={finding.a}>
                            <td><a href={`https://osv.dev/vulnerability/${advisory.id}`}>{advisory.ids?.find((id) => id.startsWith("CVE-")) ?? advisory.id}</a></td>
                            <td>{advisory.t ?? "No summary recorded"}</td>
                            <td>{SEVERITIES[advisory.s ?? 0].label}{advisory.cvss ? ` (${advisory.cvss.toFixed(1)})` : ""}</td>
                            <td>{advisory.kev ? "Used in attacks" : advisory.epss ? percent(advisory.epss * 100_000, 100_000) : "Unknown"}</td>
                            <td>{finding.fx?.length ? finding.fx.join(" or ") : "No fix listed"}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                <Link className="more" href={packageHref(`${ecosystem}|${name}`)}>Who else uses {name}</Link>
              </div>
            </details>
          );
        })}
      </div>
      {groups.length > 6 ? <button type="button" className="button" onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show all ${groups.length} libraries`}</button> : null}
    </>
  );
}

function Tools({ profile }: { profile: Profile }) {
  const [query, setQuery] = useState("");
  const tools = profile.tl ?? [];
  const seen = tools.filter((tool) => `${tool.n} ${tool.d ?? ""}`.toLowerCase().includes(query.toLowerCase()));
  const risky = (tool: (typeof tools)[number]) => tool.ds || ["Destructive", "Execute", "Financial"].includes(tool.c ?? "");
  return (
    <>
      {tools.length > 8 ? <input type="search" className="small-search" placeholder="Filter tools" aria-label="Filter tools" value={query} onChange={(event) => setQuery(event.target.value)} /> : null}
      <ul className="tools">
        {seen.slice(0, 60).map((tool, at) => (
          <li key={`${tool.n}-${tool.src}-${at}`} data-risky={risky(tool) || undefined}>
            <code>{tool.n}</code>
            {tool.c || tool.ds ? <span className="tag">{tool.c === "Financial" ? "Moves money" : tool.c === "Execute" ? "Runs code" : tool.ds || tool.c === "Destructive" ? "Can delete" : tool.c === "Write" ? "Changes data" : tool.c === "Read" ? "Reads" : tool.c}</span> : null}
            {tool.d ? <p>{tool.d}</p> : null}
          </li>
        ))}
      </ul>
      {seen.length > 60 ? <p className="note">Showing 60 of {num(seen.length)}. Filter to see the others.</p> : null}
    </>
  );
}

export function verdictLine(core: Core, i: number): { title: string; tone: string } {
  if (core.kev[i]) return { title: "Has a vulnerability attackers are using", tone: "bad" };
  if (core.state[i] === STATE.found) return { title: stateLine(core, i), tone: core.severity[i] >= 3 ? "bad" : "warn" };
  if (core.state[i] === STATE.clear) return { title: "No known vulnerability in its packages", tone: "good" };
  if (core.state[i] === STATE.noPackage) return { title: "Hosted elsewhere, so nothing could be checked", tone: "quiet" };
  return { title: core.state[i] === STATE.blocked ? "The vulnerability check could not finish" : "Not checked", tone: "quiet" };
}

function Review({ core, i }: { core: Core; i: number }) {
  const { data, error } = useData(i, () => Promise.all([loadProfile(i), loadText(), loadAdvisories()]));
  const [busy, setBusy] = useState(false);
  const { title, owner } = splitName(core.names[i]);
  if (!data) return <><PageHead title={title} /><Loading error={error} what="its evidence" /></>;
  const [profile, text, advisories] = data;
  const items = review(core, i, profile);
  const count = (verdict: Verdict) => items.filter((item) => item.verdict === verdict).length;
  const verdict = verdictLine(core, i);
  const repo = profile.repo?.[0]?.u;
  const file = core.names[i].replace(/[^\w.-]+/g, "_");
  const saveSbom = async () => {
    setBusy(true);
    try {
      const list = await loadDependencies(i);
      download(`${file}.cdx.json`, JSON.stringify(sbom(core.names[i], profile.v ?? "", core.meta.checked, list), null, 2), "application/json");
    } finally {
      setBusy(false);
    }
  };
  return (
    <article className="wide server-page">
      <header className="server-head">
        <div>
          <h1>{title}</h1>
          <p className="server-id">by {owner}{profile.v ? `, version ${profile.v}` : ""}</p>
          <p className="lead">{text.descriptions[i] || "The publisher gives no description."}</p>
          {isDeleted(core, i) ? <p className="notice">This server was deleted from the registry.</p> : core.status[i] === 1 ? <p className="notice">{profile.msg ? `Deprecated: ${profile.msg}` : "The publisher marked this server as deprecated."}</p> : null}
          <div className="actions no-print">
            <button type="button" className="button is-primary" onClick={() => window.print()}>Print or save as PDF</button>
            {hasFlag(core, i, "sbom") ? <button type="button" className="button" disabled={busy} onClick={saveSbom}>{busy ? "Preparing" : "Download SBOM"}</button> : null}
            <Link className="button" href={`/compare/?names=${encodeURIComponent(core.names[i])}`}>Compare</Link>
            {repo && /^https?:\/\//.test(repo) ? <a className="button" href={repo}>Source code</a> : null}
          </div>
        </div>
        <aside className="seal" data-tone={verdict.tone}>
          <p>{verdict.title}</p>
          <dl>
            <div><dt>Look at</dt><dd>{count("attention")}</dd></div>
            <div><dt>Missing</dt><dd>{count("missing")}</dd></div>
            <div><dt>Not checked</dt><dd>{count("unknown")}</dd></div>
            <div><dt>On record</dt><dd>{count("good")}</dd></div>
          </dl>
          <small>Evidence for your decision, not a safety rating.</small>
        </aside>
      </header>
      <section className="certificate" aria-labelledby="review-title">
        <h2 id="review-title">Review sheet</h2>
        <p className="note">{core.names[i]}. Registry snapshot of {longDay(core.meta.snapshot)}.</p>
        <Checklist items={items} />
      </section>
      {profile.f?.length ? <section><h2>Known vulnerabilities, by library</h2><Findings findings={profile.f} advisories={advisories} /></section> : null}
      {profile.tl?.length ? <section><h2>What its tools can do</h2>
        {profile.h?.length ? <div className="notice"><p>Phrases worth reading in its tool text:</p><ul>{profile.h.slice(0, 6).map((hint, at) => <li key={at}><code>{hint[0]}</code>: “{hint[3]}”</li>)}</ul></div> : null}
        <Tools profile={profile} /></section> : null}
      <section>
        <h2>How it connects</h2>
        <div className="connect">
          <p>{DEPLOYMENTS[core.deployment[i]].label}. {profile.pub ? `First published ${shortDay(profile.pub)}.` : ""} {profile.upd ? `Last changed ${shortDay(profile.upd)}.` : ""}</p>
          {profile.pk?.length ? <ul>{profile.pk.map((p, at) => <li key={at}><span className="tag">{ecosystemLabel(p.r)}</span> <code>{p.i}{p.v ? `@${p.v}` : ""}</code>{p.old ? " Deprecated by its author." : ""}{p.yank ? " Withdrawn from the package registry." : ""}</li>)}</ul> : null}
          {profile.rm?.length ? <ul>{profile.rm.map((r, at) => <li key={at}><span className="tag">Hosted</span> <code>{r.u}</code>{r.o?.at ? ` ${{ answers: "Answered", gated: "Asked for a login", down: "Did not answer" }[r.o.c ?? ""] ?? "Unclear reply"} on ${shortDay(r.o.at)}.` : " Not observed."}</li>)}</ul> : null}
        </div>
      </section>
    </article>
  );
}

export function ServerPage() {
  const name = useSearchParams().get("name") ?? "";
  const { data: core, error } = useData("core", loadCore);
  if (!core) return <><PageHead title="Server review" /><Loading error={error} /></>;
  const i = name ? indexOfName(core, name) : -1;
  if (i < 0) return (
    <>
      <PageHead title={name ? "That server is not in the registry" : "Which server?"}>{name ? `No server is called “${name}” in the snapshot of ${longDay(core.meta.snapshot)}.` : "Search for one to open its review sheet."}</PageHead>
      <div className="wide finder-alone"><Finder /></div>
    </>
  );
  return <Review key={i} core={core} i={i} />;
}
