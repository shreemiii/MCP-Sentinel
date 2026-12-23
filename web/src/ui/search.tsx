"use client";

import { useSearchParams } from "next/navigation";
import { useDeferredValue, useEffect, useMemo, useState } from "react";

import { loadCore, loadText } from "@/data/store";
import { useData } from "@/data/use-data";
import { EMPTY, type Filter, fromQuery, NEEDS, search, toQuery } from "@/lib/filter";
import { csv, download } from "@/lib/sbom";
import { DEPLOYMENTS, ECOSYSTEMS, ENDPOINTS, monthIndex, monthLabel, num, SEVERITIES, STATES } from "@/lib/words";
import { Loading, PageHead, ServerRow, stateLine } from "@/ui/bits";

const PAGE = 40;

function Pick({ label, value, options, onChange }: { label: string; value: string; options: { key: string; label: string }[]; onChange: (value: string) => void }) {
  return (
    <label className="field">
      <span>{label}</span>
      <select value={value} onChange={(event) => onChange(event.target.value)}>
        <option value="">Any</option>
        {options.map((option) => <option key={option.key} value={option.key}>{option.label}</option>)}
      </select>
    </label>
  );
}

export function SearchPage() {
  const params = useSearchParams();
  const wanted = params.toString();
  const [filter, setFilter] = useState<Filter>(() => fromQuery(wanted));
  const [seen, setSeen] = useState(wanted);
  const [shown, setShown] = useState(PAGE);
  // A link to this page can change the address while the page is open.
  if (seen !== wanted) {
    setSeen(wanted);
    if (`?${wanted}` !== toQuery(filter) && !(wanted === "" && toQuery(filter) === "")) setFilter(fromQuery(wanted));
  }
  const { data: core, error } = useData("core", loadCore);
  const { data: text } = useData("text", loadText);
  const late = useDeferredValue(filter);
  const found = useMemo(() => (core ? search(core, text, late) : []), [core, text, late]);
  const change = (part: Partial<Filter>) => {
    setFilter((old) => ({ ...old, ...part }));
    setShown(PAGE);
  };
  useEffect(() => {
    const timer = setTimeout(() => {
      const query = toQuery(filter);
      if (query !== location.search) history.replaceState(null, "", `${location.pathname}${query}`);
    }, 250);
    return () => clearTimeout(timer);
  }, [filter]);

  const months = core ? monthIndex(core.meta.epoch, (Date.parse(core.meta.snapshot) - Date.parse(core.meta.epoch)) / 86_400_000) + 1 : 0;
  const plain = toQuery({ ...filter, sort: "best" }) === "";
  const save = () => core && download("mcp-sentinel-search.csv", csv([["server", "title", "description", "status"], ...found.map((i) => [core.names[i], text?.titles[i] ?? "", text?.descriptions[i] ?? "", stateLine(core, i)])]), "text/csv");
  return (
    <>
      <PageHead title="Search">Type what a server should do, or part of its name. Results change as you type.</PageHead>
      <div className="wide search-page">
        <input type="search" className="search-box" aria-label="Search servers" placeholder="Try postgres, browser, or invoices" value={filter.q} onChange={(event) => change({ q: event.target.value })} />
        <div className="search-body">
          <details className="filters" open>
            <summary>Filters</summary>
            <Pick label="What the checks found" value={filter.state} options={STATES.slice(0, 4).map((s) => ({ key: s.key, label: s.label }))} onChange={(state) => change({ state })} />
            <Pick label="Worst known vulnerability" value={filter.severity} options={[4, 3, 2, 1].map((s) => ({ key: String(s), label: SEVERITIES[s].label }))} onChange={(severity) => change({ severity })} />
            <Pick label="Where it runs" value={filter.runs} options={DEPLOYMENTS.map((d) => ({ key: d.key, label: d.label }))} onChange={(runs) => change({ runs })} />
            <Pick label="Package type" value={filter.ecosystem} options={ECOSYSTEMS.map((e) => ({ key: e.key, label: e.label }))} onChange={(ecosystem) => change({ ecosystem })} />
            <Pick label="Hosted address, when contacted" value={filter.endpoint} options={ENDPOINTS.slice(1).map((e) => ({ key: e.key, label: e.label }))} onChange={(endpoint) => change({ endpoint })} />
            <Pick label="Last published" value={filter.month} options={core ? Array.from({ length: months }, (_, m) => ({ key: String(months - 1 - m), label: monthLabel(core.meta.epoch, months - 1 - m, true) })) : []} onChange={(month) => change({ month })} />
            <fieldset>
              <legend>Only servers that match</legend>
              {NEEDS.map((need) => (
                <label key={need.key} className="check">
                  <input type="checkbox" checked={filter.needs.includes(need.key)} onChange={(event) => change({ needs: event.target.checked ? [...filter.needs, need.key] : filter.needs.filter((n) => n !== need.key) })} />
                  {need.label}
                </label>
              ))}
            </fieldset>
          </details>
          <section aria-label="Results">
            <div className="result-bar">
              <p aria-live="polite">{core ? <><strong>{num(found.length)}</strong> {found.length === 1 ? "server" : "servers"}</> : null}</p>
              <label className="field is-inline"><span>Sort by</span>
                <select value={filter.sort} onChange={(event) => change({ sort: event.target.value as Filter["sort"] })}>
                  <option value="best">{filter.q ? "Best match" : "Most serious"}</option>
                  {filter.q ? <option value="findings">Most serious</option> : null}
                  <option value="newest">Newest</option>
                  <option value="name">Name</option>
                </select>
              </label>
              {plain ? null : <button type="button" className="quiet" onClick={() => change(EMPTY)}>Clear</button>}
              <button type="button" className="button" onClick={save} disabled={!found.length || !text}>Download CSV</button>
            </div>
            {!core ? <Loading error={error} what="50,019 servers" /> : found.length ? (
              <>
                <ul className="server-list">{found.slice(0, shown).map((i) => <ServerRow key={i} core={core} i={i} description={text?.descriptions[i]} />)}</ul>
                {found.length > shown ? <button type="button" className="button more-rows" onClick={() => setShown(shown + PAGE)}>Show {Math.min(PAGE, found.length - shown)} more</button> : null}
              </>
            ) : text ? <p className="empty">No server matches. Remove a filter or try a shorter word.</p> : <Loading what="descriptions" />}
          </section>
        </div>
      </div>
    </>
  );
}
