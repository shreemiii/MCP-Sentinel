"use client";

import { useRouter } from "next/navigation";
import { useDeferredValue, useId, useMemo, useState } from "react";

import { loadAdvisories, loadCore, loadPackages } from "@/data/store";
import { useData } from "@/data/use-data";
import { EMPTY, exploreHref, search } from "@/lib/filter";
import { ecosystemLabel, num, packageHref, plural, serverHref, splitName } from "@/lib/words";

type Hit = { key: string; title: string; note: string; href: string; kind: string };

/** One box for servers, packages and vulnerability numbers. */
export function Finder({ label = "Search a server, package or CVE number", autoFocus = false }: { label?: string; autoFocus?: boolean }) {
  const router = useRouter();
  const id = useId();
  const [value, setValue] = useState("");
  const [used, setUsed] = useState(false);
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  const query = useDeferredValue(value.trim());
  const { data } = useData(used ? "finder" : null, () => Promise.all([loadCore(), loadPackages(), loadAdvisories()]));

  const hits = useMemo((): Hit[] => {
    if (!data || query.length < 2) return [];
    const [core, packages, advisories] = data;
    const q = query.toLowerCase();
    const out: Hit[] = [];
    if (/^(cve|ghsa|pysec)-/.test(q)) {
      for (const [at, item] of advisories.entries()) {
        if (out.length === 5) break;
        if ([item.id, ...(item.ids ?? [])].some((name) => name.toLowerCase().startsWith(q))) out.push({ key: `a${at}`, kind: "Vulnerability", title: item.id, note: item.t ?? "", href: `/ask/?q=${encodeURIComponent(item.id)}` });
      }
      return out;
    }
    for (const i of search(core, undefined, { ...EMPTY, q }).slice(0, 5)) out.push({ key: `s${i}`, kind: "Server", title: splitName(core.names[i]).title, note: `by ${splitName(core.names[i]).owner}`, href: serverHref(core.names[i]) });
    const starts: number[] = [];
    for (let at = 0; at < packages.n.length && starts.length < 3; at++) {
      const name = packages.n[at].slice(packages.n[at].indexOf("|") + 1).toLowerCase();
      if (name.startsWith(q) || name.includes(`/${q}`)) starts.push(at);
    }
    const exact = packages.n.findIndex((name) => name.slice(name.indexOf("|") + 1).toLowerCase() === q);
    for (const at of exact >= 0 ? [exact, ...starts.filter((s) => s !== exact)].slice(0, 3) : starts) {
      const [ecosystem, name] = packages.n[at].split("|");
      out.push({ key: `p${at}`, kind: "Package", title: name, note: `${ecosystemLabel(ecosystem)} · in ${plural(packages.c[at], "server")}`, href: packageHref(packages.n[at]) });
    }
    return out;
  }, [data, query]);

  const show = open && query.length >= 2;
  const go = (href: string) => {
    setOpen(false);
    router.push(href);
  };
  return (
    <form
      className="finder"
      role="search"
      onSubmit={(event) => {
        event.preventDefault();
        if (active >= 0 && hits[active]) go(hits[active].href);
        else if (value.trim()) go(/^(cve|ghsa|pysec)-/i.test(value.trim()) ? `/ask/?q=${encodeURIComponent(value.trim())}` : exploreHref({ q: value.trim() }));
      }}
      onBlur={(event) => !event.currentTarget.contains(event.relatedTarget) && setOpen(false)}
    >
      <svg viewBox="0 0 20 20" width="20" height="20" aria-hidden="true"><circle cx="8.500" cy="8.500" r="5.500" fill="none" stroke="currentColor" strokeWidth="1.700" /><path d="m12.800 12.800 4.700 4.700" stroke="currentColor" strokeWidth="1.700" strokeLinecap="round" /></svg>
      <input
        type="text"
        role="combobox"
        aria-label={label}
        aria-expanded={show && hits.length > 0}
        aria-controls={id}
        aria-activedescendant={active >= 0 && show ? `${id}-${active}` : undefined}
        aria-autocomplete="list"
        autoComplete="off"
        spellCheck={false}
        autoFocus={autoFocus}
        placeholder={label}
        value={value}
        onFocus={() => {
          setUsed(true);
          setOpen(true);
        }}
        onChange={(event) => {
          setValue(event.target.value);
          setActive(-1);
          setOpen(true);
        }}
        onKeyDown={(event) => {
          if (event.key === "Escape") setOpen(false);
          if (!hits.length || (event.key !== "ArrowDown" && event.key !== "ArrowUp")) return;
          event.preventDefault();
          setActive((at) => (event.key === "ArrowDown" ? (at + 1) % hits.length : (at <= 0 ? hits.length : at) - 1));
        }}
      />
      <button type="submit" className="button is-primary">Search</button>
      {show ? (
        <div className="finder-list">
          <ul id={id} role="listbox" aria-label="Suggestions">
            {hits.map((hit, at) => (
              <li key={hit.key} id={`${id}-${at}`} role="option" aria-selected={at === active} onPointerDown={(event) => event.preventDefault()} onClick={() => go(hit.href)}>
                <span><strong>{hit.title}</strong> <span>{hit.note}</span></span>
                <small>{hit.kind}</small>
              </li>
            ))}
          </ul>
          {!hits.length ? <p>{data ? `Nothing starts with “${query}”. Press Search to look in descriptions too.` : `Loading ${num(50019)} servers`}</p> : null}
        </div>
      ) : null}
    </form>
  );
}
