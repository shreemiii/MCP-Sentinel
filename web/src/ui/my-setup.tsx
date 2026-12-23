"use client";

import Link from "next/link";
import { useMemo, useState } from "react";

import { loadCore, loadIdentify, loadProfile } from "@/data/store";
import { useData } from "@/data/use-data";
import { csv, download } from "@/lib/sbom";
import { decide, type Entry, matchSetup, parseSetup, type RuleKey, RULES } from "@/lib/setup";
import { plural, serverHref, splitName } from "@/lib/words";
import { Loading, PageHead, StateDot, stateLine } from "@/ui/bits";

const EXAMPLE = `{
  "mcpServers": {
    "serena": { "command": "uvx", "args": ["--from", "serena-agent", "serena", "start-mcp-server"] },
    "openbrowser": { "command": "uvx", "args": ["openbrowser-ai@latest", "--mcp"] },
    "joplin": { "command": "npx", "args": ["-y", "joplin-mcp-server"], "env": { "JOPLIN_TOKEN": "never leaves this page" } },
    "our-internal-tool": { "command": "npx", "args": ["-y", "@acme/internal-tool@2.1.0"] }
  }
}`;
const RESULT = { block: "Block", review: "Review", pass: "Pass" } as const;

/** Says when the version in the person's settings is not the one that was checked. */
function Version({ entry }: { entry: Entry }) {
  const { data } = useData(entry.server, () => loadProfile(entry.server!));
  const checked = data?.pk?.find((p) => p.i.toLowerCase() === entry.value.toLowerCase())?.v;
  if (!checked || entry.kind !== "package") return null;
  if (!entry.version || entry.version === "latest") return <p className="note">Checked version: {checked}. Yours may be newer.</p>;
  return entry.version === checked ? <p className="note">Your version, {checked}, is the one that was checked.</p> : <p className="note">You use {entry.version}. The one that was checked is {checked}, so the findings may differ.</p>;
}

export function SetupPage() {
  const [source, setSource] = useState("");
  const [rules, setRules] = useState<ReadonlySet<RuleKey>>(() => new Set(RULES.map((rule) => rule.key)));
  const parsed = useMemo(() => parseSetup(source), [source]);
  const { data, error } = useData(source.trim() ? "setup" : null, () => Promise.all([loadCore(), loadIdentify()]));
  const rows = useMemo(() => {
    if (!data) return [];
    const order = { block: 0, review: 1, pass: 2 };
    return matchSetup(data[0], data[1], parsed.entries).map((entry) => ({ entry, decision: decide(data[0], entry, rules) })).sort((a, b) => order[a.decision.result] - order[b.decision.result]);
  }, [data, parsed, rules]);
  const count = (result: keyof typeof RESULT) => rows.filter((row) => row.decision.result === result).length;
  const save = () => data && download("mcp-setup-review.csv", csv([["entry", "registry_server", "decision", "reasons"], ...rows.map(({ entry, decision }) => [entry.label, entry.server === null ? "not found" : data[0].names[entry.server], RESULT[decision.result], decision.reasons.join("; ")])]), "text/csv");
  return (
    <>
      <PageHead title="My setup">Paste the settings file of Claude, Cursor, VS Code or Codex. It is read in this browser tab and sent nowhere.</PageHead>
      <div className="wide setup">
        <div>
          <label className="field"><span>Settings file, or one server per line</span>
            <textarea rows={13} spellCheck={false} value={source} onChange={(event) => setSource(event.target.value)} placeholder={'{ "mcpServers": { ... } }'} />
          </label>
          <div className="actions">
            <button type="button" className="button" onClick={() => setSource(EXAMPLE)}>Try an example</button>
            <label className="button">Open a file<input type="file" accept=".json,.toml,.txt,.jsonc" className="hidden-input" onChange={async (event) => {
              const file = event.target.files?.[0];
              if (file && file.size < 2_000_000) setSource(await file.text());
              event.target.value = "";
            }} /></label>
            {source ? <button type="button" className="quiet" onClick={() => setSource("")}>Clear</button> : null}
          </div>
          <fieldset className="rules"><legend>Your rules</legend>
            {RULES.map((rule) => (
              <label key={rule.key} className="check"><input type="checkbox" checked={rules.has(rule.key)} onChange={(event) => {
                const next = new Set(rules);
                if (event.target.checked) next.add(rule.key);
                else next.delete(rule.key);
                setRules(next);
              }} />{rule.label}</label>
            ))}
          </fieldset>
        </div>
        <section aria-label="Decisions" aria-live="polite">
          {!source.trim() ? <div className="empty-setup"><h2>Your servers appear here</h2><p>Each one gets a decision from your rules: pass, review or block, with the reasons.</p><p className="note">Keys and passwords in the file are ignored.</p></div>
            : parsed.problem ? <p className="notice">{parsed.problem}</p>
              : !data ? <Loading error={error} what="the registry" /> : (
                <>
                  <div className="result-bar">
                    <p><strong>{plural(rows.length, "server")}</strong></p>
                    <ul className="tally">{(["block", "review", "pass"] as const).map((key) => <li key={key} data-result={key}><b>{count(key)}</b> {RESULT[key].toLowerCase()}</li>)}</ul>
                    <button type="button" className="button" onClick={save}>Download CSV</button>
                  </div>
                  <ul className="decisions">
                    {rows.map(({ entry, decision }) => (
                      <li key={`${entry.label}|${entry.value}`} data-result={decision.result}>
                        <span className="stamp">{RESULT[decision.result]}</span>
                        <div>
                          <h3>{entry.label}</h3>
                          {entry.server === null ? <p className="note">{entry.value} is not in the registry snapshot.</p> : (
                            <>
                              <p><Link href={serverHref(data[0].names[entry.server])}>{splitName(data[0].names[entry.server]).title} by {splitName(data[0].names[entry.server]).owner}</Link></p>
                              <p className="server-facts"><span><StateDot core={data[0]} i={entry.server} />{stateLine(data[0], entry.server)}</span></p>
                              <Version entry={entry} />
                              {entry.others ? <p className="note">{plural(entry.others, "other registry record")} name the same package. This is the most recent.</p> : null}
                            </>
                          )}
                          {decision.reasons.length ? <ul className="reasons">{decision.reasons.map((reason) => <li key={reason}>{reason}</li>)}</ul> : <p className="note">No rule applies. That is not proof of safety.</p>}
                        </div>
                      </li>
                    ))}
                  </ul>
                </>
              )}
        </section>
      </div>
    </>
  );
}
