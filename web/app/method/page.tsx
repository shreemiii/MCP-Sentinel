import type { Metadata } from "next";

import meta from "../../public/data/meta.json";
import { REPOSITORY, TEAM } from "@/lib/project";
import { longDay, num } from "@/lib/words";
import { PageHead } from "@/ui/bits";

export const metadata: Metadata = { title: "How it works", description: "Where the data comes from, how servers were checked, and what this cannot tell you." };

const STEPS = [
  ["Collect", `The full Official MCP Registry was saved on ${longDay(meta.snapshot)}: ${num(meta.rows.servers)} records, with every package, address and setting they declare.`],
  ["Unfold", `deps.dev gave the full dependency list of each npm, PyPI and Cargo package it knows. That is ${num(meta.rows.dependency_edges)} links between packages.`],
  ["Match", "Every package version was looked up in OSV.dev. Scores came from NVD and CVE.org, attack chances from FIRST EPSS, and proof of use in attacks from CISA."],
  ["Record", `${num(meta.rows.assessment_checks)} checks are stored with their source, date and outcome, including the ones that could not be done.`],
];
const LIMITS = [
  "The registry changes daily. This is one snapshot, not a live feed.",
  "Dependency findings show what a fresh install would bring in on the lookup date. They do not prove that anyone has it installed, or that the weak code is ever reached.",
  "Hosted servers were never scanned. Whether they answered comes from Agora's records, not from a test of ours.",
  "Docker images and MCPB files have no vulnerability lookup here, and deps.dev has no dependency lists for NuGet.",
  "Tool names and descriptions exist for a small share of servers, because most sources do not publish them.",
  "A clean result means that nothing is known, not that a server is safe.",
];

export default function Page() {
  return (
    <>
      <PageHead title="How it works">Public records, joined in one database. No server was contacted, installed or run to make this.</PageHead>
      <div className="wide method">
        <section><h2>From registry to review sheet</h2><ol className="pipeline">{STEPS.map(([name, text]) => <li key={name}><h3>{name}</h3><p>{text}</p></li>)}</ol></section>
        <section><h2>What it cannot tell you</h2><ul className="plain">{LIMITS.map((limit) => <li key={limit}>{limit}</li>)}</ul></section>
        <section><h2>How it is built</h2>
          <div className="built">
            <p>A PostgreSQL database with {meta.tables.tables} tables and {meta.tables.views} views holds the records. A FastAPI service, a Streamlit console, Spark analytics and an optional AI assistant with pgvector search run on top of it, on your own machine.</p>
            <p>This website is the public view. The whole database is packed into compact files that your browser reads by itself, so there is no database server to slow down or break into. What you paste into My setup stays in your browser.</p>
            <p><a href={REPOSITORY}>Read the source code</a></p>
          </div>
        </section>
        <section><h2>Sources and licences</h2>
          <div className="scroll"><table className="table"><thead><tr><th>Source</th><th>Licence or terms</th><th>Credit</th></tr></thead>
            <tbody>{meta.sources.map((source) => <tr key={source.key}><td>{source.url ? <a href={source.url}>{source.name}</a> : source.name}</td><td>{source.license ?? "Not stated"}</td><td>{source.attribution ?? ""}</td></tr>)}</tbody></table></div>
          <p className="note">This product uses data from the NVD API but is not endorsed or certified by the NVD.</p>
        </section>
        <section><h2>The team</h2><p className="team">{TEAM.slice(0, -1).join(", ")} and {TEAM.at(-1)} made MCP Sentinel together as a group project.</p></section>
      </div>
    </>
  );
}
