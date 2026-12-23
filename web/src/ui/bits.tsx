"use client";

import Link from "next/link";

import type { Core } from "@/data/store";
import { colorOf } from "@/lib/layouts";
import { DEPLOYMENTS, num, percent, plural, serverHref, SEVERITIES, shortDay, dayToDate, splitName, STATE, STATES } from "@/lib/words";

export type Bar = { key: string; label: string; value: number; color?: string; help?: string; href?: string };

/** A bar list. With onPick each row is a filter button; with href it is a link. */
export function Bars({ rows, total, picked, onPick, label }: { rows: Bar[]; total?: number; picked?: string | string[]; onPick?: (key: string) => void; label: string }) {
  const most = Math.max(1, ...rows.map((row) => row.value));
  const on = (key: string) => (Array.isArray(picked) ? picked.includes(key) : picked === key);
  const any = Array.isArray(picked) ? picked.length > 0 : Boolean(picked);
  return (
    <ul className="bars" aria-label={label}>
      {rows.map((row) => {
        const body = (
          <>
            <span className="bar-name">{row.label}</span>
            <span className="bar-value">{num(row.value)}{total ? <small>{percent(row.value, total)}</small> : null}</span>
            <span className="bar-track"><i style={{ width: `${Math.max(row.value ? 0.6 : 0, (100 * row.value) / most)}%`, background: row.color }} /></span>
          </>
        );
        return (
          <li key={row.key} data-off={any && !on(row.key) ? "" : undefined} title={row.help}>
            {onPick ? <button type="button" aria-pressed={on(row.key)} onClick={() => onPick(row.key)}>{body}</button> : row.href ? <Link href={row.href}>{body}</Link> : <div>{body}</div>}
          </li>
        );
      })}
    </ul>
  );
}

export function StateDot({ core, i }: { core: Core; i: number }) {
  return <i className="dot" style={{ background: colorOf(core, i) }} />;
}

export function stateLine(core: Core, i: number): string {
  if (core.state[i] !== STATE.found) return STATES[core.state[i]].label;
  return `${plural(core.advisories[i], "known vulnerability", "known vulnerabilities")}, ${SEVERITIES[core.severity[i]].label.toLowerCase()} at worst`;
}

export function ServerRow({ core, i, description, extra }: { core: Core; i: number; description?: string; extra?: React.ReactNode }) {
  const { title, owner } = splitName(core.names[i]);
  return (
    <li className="server-row">
      <Link href={serverHref(core.names[i])}>
        <span className="server-title"><strong>{title}</strong> <span>by {owner}</span></span>
        {description ? <span className="server-about">{description}</span> : null}
        <span className="server-facts">
          <span><StateDot core={core} i={i} />{stateLine(core, i)}</span>
          {core.kev[i] ? <span className="alarm">Used in attacks</span> : null}
          <span>{DEPLOYMENTS[core.deployment[i]].label}</span>
          <span>{shortDay(dayToDate(core.meta.epoch, core.day[i]).toISOString().slice(0, 10))}</span>
        </span>
      </Link>
      {extra}
    </li>
  );
}

export function Loading({ error, what = "the data" }: { error?: string; what?: string }) {
  return error ? (
    <div className="notice" role="alert"><p>{error}</p><button type="button" className="button" onClick={() => location.reload()}>Try again</button></div>
  ) : (
    <p className="loading" role="status"><i />Loading {what}</p>
  );
}

export function PageHead({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <header className="page-head wide">
      <h1>{title}</h1>
      {children ? <p>{children}</p> : null}
    </header>
  );
}
