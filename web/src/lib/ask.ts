import {
  type Advisory, type Core, hasFlag, indexOfName, isDeleted, loadAdvisories, loadCore, loadFindings, loadPackages, loadProfile, loadText, loadUsage, UNKNOWN,
} from "@/data/store";
import { EMPTY, exploreHref, type Filter, matches, search } from "@/lib/filter";
import { Planner } from "@/lib/plan";
import { review } from "@/lib/review";
import {
  DEPLOYMENTS, ECOSYSTEMS, ecosystemLabel, longDay, monthIndex, monthLabel, num, packageHref, percent, plural, serverHref, SEVERITIES, shortDay, splitName, STATE, STATES,
} from "@/lib/words";

/** Answers questions with fixed rules over the stored data. No AI model is called, so an answer can never contain a made-up fact. */
export type Source = { label: string; detail: string; href?: string };
export type Row = { label: string; value?: string; note?: string; href?: string; color?: string };
export type Answer = { title: string; text: string[]; bars?: { label: string; value: number; color?: string; href?: string }[]; rows?: Row[]; sources: Source[]; link?: { label: string; href: string }; next?: string[] };
/** What the last answer was about, so "which of them are critical?" works. */
export type Context = { filter?: Filter; server?: number };

export const STARTERS = [
  "What should be fixed first?",
  "Which servers have vulnerabilities used in attacks?",
  "Who uses axios?",
  "How many npm servers have critical vulnerabilities?",
  "Find Postgres servers with nothing known against them",
  "What does \"not checked\" mean?",
];

const registry = (core: Core): Source => ({ label: "Official MCP Registry", detail: `Snapshot of ${longDay(core.meta.snapshot)}`, href: "https://registry.modelcontextprotocol.io" });
const osv = (core: Core): Source => ({ label: "OSV.dev and deps.dev", detail: `Every declared package looked up by ${longDay(core.meta.checked)}`, href: "https://osv.dev" });
const kevList: Source = { label: "CISA Known Exploited Vulnerabilities", detail: "Vulnerabilities the US government has seen used in attacks", href: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" };

const MEANINGS: { test: RegExp; title: string; text: string[] }[] = [
  { test: /\bnot (been )?(checked|assessed)\b|\bunchecked\b|nothing to check/, title: "“Not checked” never means safe", text: [
    "It means nobody looked, or there was nothing to look at. A hosted server runs on someone else's computer and declares no package, so no vulnerability lookup is possible.",
    "MCP Sentinel keeps this apart from “checked, none known”, which means the lookups finished and found nothing."] },
  { test: /\bkev\b|known exploited|used in attacks\b.*\bmean/, title: "Vulnerabilities used in attacks", text: [
    "The US cyber agency CISA keeps a list of vulnerabilities that attackers are known to have used. It is called KEV. A listed vulnerability is no longer a theory, so it goes to the top of the queue."] },
  { test: /\bepss\b/, title: "EPSS: the chance of an attack", text: ["EPSS estimates how likely it is that someone tries to use a vulnerability in the next 30 days. It describes the vulnerability in general, not one particular server."] },
  { test: /\bcvss\b/, title: "CVSS: how bad it could be", text: ["CVSS scores a vulnerability from 0 to 10 by the harm it could do. It says nothing about how likely an attack is. That is what EPSS is for."] },
  { test: /\bsbom\b|bill of materials/, title: "SBOM: the ingredient list", text: ["An SBOM lists every component a piece of software contains. When a new vulnerability appears, you can search the list instead of guessing. You can download one from the page of each server that has a dependency list."] },
  { test: /\bprovenance\b|\bslsa\b|\battestation/, title: "Provenance: proof of who built it", text: ["A signed record that ties a published package to the source code and build that made it. Without one, you trust whoever holds the publishing password."] },
  { test: /\bprompt injection\b|hidden instruction/, title: "Hidden instructions in tool text", text: ["An AI reads the description of each tool. A bad description can carry orders meant for the AI, not for you. MCP Sentinel searches tool text for phrases like that. A match means a person should read it, not that the server is hostile."] },
  { test: /\bwhat('s| is| are)\b.*\b(an? )?mcp( servers?)?\b(?!.*sentinel)/, title: "What an MCP server is", text: ["MCP is a common plug between AI assistants and other software. An MCP server is what sits on the other end: it lets an assistant read files, query a database, send a message or make a payment.", "That makes each one a supplier with access to your systems, and worth a check before you connect it."] },
];

const STATE_WORDS: [RegExp, string][] = [
  [/\b(nothing|none|no|without|zero)\b[^.?]{0,24}\b(known|vulnerabilit|finding|issue|problem|against)|\bclean\b/, "clear"],
  [/\b(hosted|remote)[- ]?only\b|\bnothing to check\b/, "nopackage"],
  [/\b(could not|couldn't|unfinished|incomplete|failed)\b/, "blocked"],
  [/\bvulnerab|\bfindings?\b|\baffected\b|\bat risk\b|\bcves?\b|\badvisor|\binsecure\b|\bdangerous\b/, "found"],
];
const STOP = new Set(("a an and any are as at be by can do does for from get give has have how i in is it its list many me most much my number of on or show some that the their them there these they "
  + "this those to total use used uses using what when where which who with without server servers mcp find search all known vulnerable vulnerability vulnerabilities finding findings critical high "
  + "moderate medium low severity package packages checked against nothing none no not hosted remote only local runs run secret secrets tools tool newest latest recent biggest largest top worst first "
  + "ones registry percent percentage share compare than about please tell between versus vs and/or attacks attack exploited pinned provenance source code link links needs need require requires ask asks "
  + "password key keys anything published added one new good best safe were was active attackers being out other more same also just risky issues problems issue problem clean cve cves affected serious "
  + "available recently oldest you your look should would could if up down login works work connect works").split(" "));

const names: [RegExp, Partial<Filter>][] = [
  [/\bnpm\b|\bnode(\.?js)?\b|\bjavascript\b|\btypescript\b/, { ecosystem: "npm" }],
  [/\bpypi\b|\bpython\b/, { ecosystem: "pypi" }],
  [/\bdocker\b|\boci\b|\bcontainers?\b/, { ecosystem: "oci" }],
  [/\bnuget\b|\bdotnet\b|\.net\b|\bc#/, { ecosystem: "nuget" }],
  [/\bcargo\b|\brust\b/, { ecosystem: "cargo" }],
  [/\bmcpb\b/, { ecosystem: "mcpb" }],
];

export function readFilter(core: Core, question: string): { filter: Filter; said: boolean } {
  const q = question.toLowerCase();
  const filter: Filter = { ...EMPTY, needs: [] };
  for (const [test, part] of names) if (test.test(q)) Object.assign(filter, part);
  if (/\bcritical\b/.test(q)) filter.severity = "4";
  else if (/\bhigh\b/.test(q)) filter.severity = "3";
  else if (/\b(moderate|medium)\b/.test(q)) filter.severity = "2";
  else if (/\blow\b/.test(q)) filter.severity = "1";
  if (!filter.severity) for (const [test, state] of STATE_WORDS) if (test.test(q)) {
    filter.state = state;
    break;
  }
  const need = (test: RegExp, key: string) => test.test(q) && filter.needs.push(key);
  need(/\bexploited\b|\bkev\b|(used|using|use) in (the )?(wild|attacks?)|attackers? (are |is )?(using|use)|being attacked|(used|using) by attackers/, "exploited");
  need(/\b(passwords?|secrets?|api keys?|credentials?|tokens?)\b/, "secret");
  need(/\bdestructive\b|\bdelete\b|\bmove money\b|\bpayments? tools?\b|\brisky tools?\b/, "destructive_tool");
  need(/\bpinned\b/, "pinned");
  need(/\bprovenance\b|\bsigned\b/, "provenance");
  need(/\b(open source|source code|repositor(y|ies))\b/, "repository");
  if (filter.needs.includes("exploited")) filter.state = "";
  if (/\bhosted\b|\bremote\b/.test(q) && filter.state !== "nopackage") filter.runs = "hosted";
  else if (/\b(local(ly)?|on my (machine|computer|laptop))\b/.test(q)) filter.runs = "package";
  if (/\banswer(ed|ing|s)?\b|\bonline\b/.test(q)) filter.endpoint = "answers";
  else if (/\boffline\b|\bdown\b|\bdead\b/.test(q)) filter.endpoint = "down";
  const months = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];
  const month = months.findIndex((m) => new RegExp(`\\b(in|since|during) ${m}\\b|\\b${m} 20\\d\\d\\b`).test(q));
  if (month >= 0) {
    const year = Number(/\b(20\d\d)\b/.exec(q)?.[1] ?? (month >= 10 ? 2025 : 2026));
    const at = (year - 2025) * 12 + month - 8;
    if (at >= 0) filter.month = String(at);
  }
  if (/\bnewest\b|\blatest\b|\bmost recent\b/.test(q)) filter.sort = "newest";
  const said = JSON.stringify(filter) !== JSON.stringify(EMPTY);
  filter.q = (q.match(/[\p{L}\p{N}][\p{L}\p{N}._@/-]*/gu) ?? []).map((word) => word.replace(/[._-]+$/, "")).filter((word) => word.length > 1 && !STOP.has(word) && !months.includes(word) && !/^20\d\d$/.test(word)
    && !names.some(([test]) => test.test(word)) && !["answered", "answering", "answers", "online", "offline", "dead", "locally", "unfinished", "incomplete", "failed", "destructive", "delete", "money", "move",
      "payment", "payments", "signed", "open", "repository", "repositories", "credentials", "credential", "token", "tokens", "api", "advisories", "wild", "kev", "risk", "insecure", "dangerous", "machine",
      "computer", "laptop", "zero", "since", "during", "finish", "contain", "contains", "containing", "called", "named", "related", "thing", "things", "stuff", "people", "someone", "files", "image", "images"].includes(word)).join(" ");
  void core;
  return { filter, said };
}

/** The filter in plain words, so a person can see how the question was understood. */
export function describe(core: Core, filter: Filter): string {
  const parts: string[] = [];
  if (filter.q) parts.push(`matching “${filter.q}”`);
  if (filter.ecosystem) parts.push({ oci: "published as a Docker image", mcpb: "published as an MCPB file" }[filter.ecosystem] ?? `on ${ecosystemLabel(filter.ecosystem)}`);
  if (filter.runs) parts.push(filter.runs === "hosted" ? "hosted elsewhere" : filter.runs === "package" ? "that run on your machine" : `(${DEPLOYMENTS.find((d) => d.key === filter.runs)!.label.toLowerCase()})`);
  if (filter.severity) parts.push(`whose worst known vulnerability is ${SEVERITIES[Number(filter.severity)].label.toLowerCase()}`);
  if (filter.state) parts.push({ found: "with known vulnerabilities", clear: "checked, with none known", blocked: "whose check could not finish", nopackage: "with no package to check", none: "not checked" }[filter.state]!);
  if (filter.needs.includes("exploited")) parts.push("with a vulnerability used in attacks");
  if (filter.needs.includes("secret")) parts.push("that ask for a password or key");
  if (filter.needs.includes("destructive_tool")) parts.push("with tools that delete, run code or move money");
  if (filter.needs.includes("pinned")) parts.push("that pin exact versions");
  if (filter.needs.includes("provenance")) parts.push("with signed provenance");
  if (filter.needs.includes("repository")) parts.push("that link their source code");
  if (filter.endpoint) parts.push(filter.endpoint === "answers" ? "that answered when contacted" : "that did not answer when contacted");
  if (filter.month) parts.push(`published in ${monthLabel(core.meta.epoch, Number(filter.month), true)}`);
  return parts.join(", ");
}

const stateText = (core: Core, i: number) =>
  core.state[i] === STATE.found ? `${plural(core.advisories[i], "known vulnerability", "known vulnerabilities")}, ${SEVERITIES[core.severity[i]].label.toLowerCase()} at worst` : STATES[core.state[i]].label;

const serverRow = (core: Core, i: number): Row => ({
  label: splitName(core.names[i]).title, note: `${splitName(core.names[i]).owner} · ${stateText(core, i)}`, href: serverHref(core.names[i]),
  color: core.state[i] === STATE.found ? SEVERITIES[core.severity[i]].color : STATES[core.state[i]].color,
});

function findPackage(list: string[], question: string): number {
  const q = question.toLowerCase();
  const said = /\b(npm|pypi|nuget|cargo)[: ]([@\w./-]+)/.exec(q);
  const words = (q.match(/@?[a-z0-9][\w./-]*/g) ?? []).map((w) => w.replace(/[.?]+$/, ""));
  const lower = list.map((name) => name.toLowerCase());
  if (said) {
    const at = lower.indexOf(`${said[1]}|${said[2]}`);
    if (at >= 0) return at;
  }
  const after = /\b(?:uses?|using|on|contains?|includes?|installs?|package|library|in)\s+(@?[a-z0-9][\w./-]*)/g;
  const candidates = [...[...q.matchAll(after)].map((m) => m[1].replace(/[.?]+$/, "")), ...words.filter((w) => w.length > 2 && !STOP.has(w))];
  for (const word of candidates) {
    if (["a", "it", "the", "this", "that", "them", "npm", "python"].includes(word)) continue;
    // The list runs from most to least used, so the lowest position is the one people mean.
    const hits = ["npm", "pypi", "cargo", "nuget"].map((eco) => lower.indexOf(`${eco}|${word}`)).filter((at) => at >= 0);
    if (hits.length) return Math.min(...hits);
  }
  return -1;
}

async function aboutServer(core: Core, i: number): Promise<Answer> {
  const profile = await loadProfile(i);
  const items = review(core, i, profile);
  const { title, owner } = splitName(core.names[i]);
  const watch = items.filter((item) => item.verdict === "attention" || item.verdict === "missing");
  return {
    title: `${title}, by ${owner}`,
    text: [
      watch.length ? `${plural(watch.length, "point")} to look at before you approve it. MCP Sentinel shows evidence; it does not call a server safe or unsafe.` : "Nothing in the stored evidence stands out. That is not proof of safety: see what was not checked on its page.",
      ...(isDeleted(core, i) ? ["This server was removed from the registry."] : []),
    ],
    rows: items.map((item) => ({ label: item.label, note: item.detail, color: { good: "#3cb089", attention: "#ff7a5c", missing: "#ffb08e", unknown: "#a184dc", na: "#c08d28" }[item.verdict] })),
    sources: [registry(core), osv(core), ...(profile.tl ? [{ label: "Tool catalogs", detail: [...new Set(profile.tl.map((t) => t.src))].join(", ") }] : [])],
    link: { label: "Open the full review", href: serverHref(core.names[i]) },
  };
}

async function aboutAdvisory(core: Core, advisories: Advisory[], at: number): Promise<Answer> {
  const [findings, packages] = await Promise.all([loadFindings(), loadPackages()]);
  const item = advisories[at];
  const servers = new Set<number>();
  const pkgs = new Map<number, number>();
  for (let i = 0; i < findings.server.length; i++) if (findings.advisory[i] === at) {
    servers.add(findings.server[i]);
    pkgs.set(findings.pkg[i], (pkgs.get(findings.pkg[i]) ?? 0) + 1);
  }
  const top = [...servers].sort((a, b) => core.day[b] - core.day[a]);
  return {
    title: item.id,
    text: [
      `${item.t ?? "No summary is recorded."}`,
      `${SEVERITIES[item.s ?? 0].label} severity. It reaches ${plural(servers.size, "server")} through ${[...pkgs].sort((a, b) => b[1] - a[1]).map(([p]) => packages.n[p].split("|")[1]).slice(0, 3).join(", ")}.`
      + (item.kev ? " It is on the US government's list of vulnerabilities used in attacks." : "") + (item.epss ? ` The estimated chance of an attack attempt in the next 30 days is ${percent(item.epss * 1000, 1000)}.` : ""),
    ],
    rows: top.slice(0, 8).map((i) => serverRow(core, i)),
    sources: [{ label: "OSV.dev", detail: item.id, href: `https://osv.dev/vulnerability/${item.id}` }, ...(item.kev ? [kevList] : []), registry(core)],
    link: pkgs.size ? { label: "See everyone who uses the package", href: packageHref(packages.n[[...pkgs].sort((a, b) => b[1] - a[1])[0][0]]) } : undefined,
  };
}

async function aboutPackage(core: Core, at: number, list: string[]): Promise<Answer> {
  const usage = await loadUsage(at);
  const servers = usage.servers.filter((u) => !isDeleted(core, u.server));
  const [ecosystem, name] = list[at].split("|");
  const direct = servers.filter((u) => u.how > 0).length;
  return {
    title: `${plural(servers.length, "server")} would install ${name}`,
    text: [
      servers.length === direct ? "All of them name it directly." : `${num(direct)} name it directly. The other ${num(servers.length - direct)} get it through another package, so their owners may not know it is there.`,
      "This is what a fresh install would bring in on the lookup date, not a scan of running systems.",
    ],
    bars: usage.versions.slice().sort((a, b) => b[1] - a[1]).slice(0, 6).map(([version, count]) => ({ label: version, value: count })),
    sources: [{ label: "deps.dev", detail: `Dependency lists of ${longDay(core.meta.checked)}`, href: "https://deps.dev" }, registry(core)],
    link: { label: "See the blast radius", href: packageHref(`${ecosystem}|${name}`) },
  };
}

async function firstFixes(core: Core): Promise<Answer> {
  const [findings, packages] = await Promise.all([loadFindings(), loadPackages()]);
  const planner = new Planner(findings, (server) => !isDeleted(core, server));
  const total = planner.servers.length;
  const plan = planner.plan(5);
  const name = (pkg: number) => packages.n[pkg].split("|")[1];
  return {
    title: `Start with ${name(plan[0].pkg)}`,
    text: [
      `Upgrading that one library clears every known vulnerability from ${num(plan[0].clears)} of ${plural(total, "affected server")} (${percent(plan[0].clears, total)}).`,
      `Five upgrades together clear ${num(total - plan[4].remaining)}.`,
    ],
    bars: plan.map((step) => ({ label: name(step.pkg), value: step.clears, href: packageHref(packages.n[step.pkg]) })),
    sources: [osv(core), registry(core)],
    link: { label: "Plan it step by step", href: "/fix-first/" },
  };
}

export async function ask(question: string, context: Context = {}): Promise<{ answer: Answer; context: Context }> {
  const q = question.toLowerCase().trim().slice(0, 300);
  const core = await loadCore();
  const keep = (answer: Answer, next: Context = {}) => ({ answer, context: next });

  const id = /\b(cve-\d{4}-\d{4,}|ghsa(-[a-z0-9]{4}){3}|pysec-\d{4}-\d+)\b/i.exec(q)?.[0].toUpperCase();
  if (id) {
    const advisories = await loadAdvisories();
    const at = advisories.findIndex((a) => a.id.toUpperCase() === id || a.ids?.some((other) => other.toUpperCase() === id));
    if (at >= 0) return keep(await aboutAdvisory(core, advisories, at));
    return keep({ title: `${id} is not in this data`, text: ["No server in the snapshot is matched to it. That can mean nobody is affected, or that it was published after the lookups."], sources: [osv(core)] });
  }

  const meaning = /\bmean|\bwhat('s| is| are| does)\b|\bexplain\b|\bdefine\b/.test(q) ? MEANINGS.find((m) => m.test.test(q)) : undefined;
  if (meaning) return keep({ title: meaning.title, text: meaning.text, sources: [{ label: "How it works", detail: "Method, sources and limits", href: "/method/" }], next: STARTERS.slice(0, 3) });

  if (/\b(fix|upgrade|patch|start|priorit)/.test(q) && /\b(first|start|priorit|most|biggest|should)\b/.test(q)) return keep(await firstFixes(core));

  const named = q.match(/[a-z0-9][\w.-]*\/[\w.-]+/g)?.map((name) => name.replace(/[.?]+$/, "")).map((name) => indexOfName(core, name)).find((i) => i >= 0);
  if (named !== undefined) return keep(await aboutServer(core, named), { server: named });
  if (context.server !== undefined && /\b(it|its|this server|that server)\b/.test(q)) return keep(await aboutServer(core, context.server), context);

  if (/\b(who|which|what|how many)\b.*\b(uses?|using|depends?|installs?|contains?|includes?|affected by|exposed to)\b/.test(q) || /\bblast radius\b/.test(q)) {
    const packages = await loadPackages();
    const at = findPackage(packages.n, q);
    if (at >= 0) return keep(await aboutPackage(core, at, packages.n));
  }

  const safe = /\b(is|are|can i trust|should i (use|install|trust))\b\s+(?:the\s+)?([\w@./-]+)/.exec(q);
  if (safe && /\b(safe|trust|secure|ok|okay|install)\b/.test(q)) {
    const target = safe[3];
    const hits = search(core, undefined, { ...EMPTY, q: target }).filter((i) => splitName(core.names[i]).title.toLowerCase() === target || core.names[i].toLowerCase().includes(target));
    if (hits.length === 1) return keep(await aboutServer(core, hits[0]), { server: hits[0] });
    if (hits.length > 1) return keep({
      title: `${plural(hits.length, "server")} match “${target}”`, text: ["Pick the exact one. Names look alike, and the publisher is what tells them apart."],
      rows: hits.slice(0, 8).map((i) => serverRow(core, i)), sources: [registry(core)], link: { label: "See all of them", href: exploreHref({ q: target }) },
    }, { filter: { ...EMPTY, q: target } });
  }

  if (/\b(grow|growth|per month|each month|over time|trend)/.test(q)) {
    const months = new Map<number, number>();
    for (let i = 0; i < core.n; i++) if (!isDeleted(core, i)) months.set(monthIndex(core.meta.epoch, core.day[i]), (months.get(monthIndex(core.meta.epoch, core.day[i])) ?? 0) + 1);
    const rows = [...months].sort((a, b) => a[0] - b[0]);
    const [, last] = rows[rows.length - 2];
    const [, before] = rows[rows.length - 3];
    return keep({
      title: "The registry is filling fast", text: [`${num(last)} of today's servers were last published in ${monthLabel(core.meta.epoch, rows[rows.length - 2][0], true)}, against ${num(before)} the month before. The last bar stops at ${shortDay(core.meta.snapshot)}, when the snapshot was taken.`],
      bars: rows.slice(-8).map(([m, value]) => ({ label: monthLabel(core.meta.epoch, m), value, href: exploreHref({ month: String(m) }) })), sources: [registry(core)],
    });
  }

  const read = readFilter(core, q);
  let filter = read.filter;
  const follow = /^(and|but|only|just|what about|how about)\b|\b(of (them|those|these)|(which|those|these) ones)\b/.test(q);
  if (follow && context.filter && (read.said || filter.q)) {
    const last = context.filter;
    filter = { ...last, ...Object.fromEntries(Object.entries(filter).filter(([, value]) => (Array.isArray(value) ? value.length : value && value !== "best"))), needs: [...new Set([...last.needs, ...filter.needs])] } as Filter;
    if (filter.severity && last.state === "found") filter.state = "found";
  }

  if (!read.said && !filter.q) {
    if (/\bhow many\b|\btotal\b|\bservers\b/.test(q)) return keep(overview(core));
    return keep(unsure());
  }

  const text = filter.q ? await loadText() : undefined;
  const found = search(core, text, { ...filter, sort: filter.sort === "best" && !filter.q ? "findings" : filter.sort });
  const about = describe(core, filter);
  if (!found.length) return keep({
    title: "No server matches", text: [`Nothing is ${about || "stored for that"}. Try fewer words, or a package name.`], sources: [registry(core)], next: STARTERS.slice(0, 3),
  }, { filter });

  const pool = filter.q || filter.ecosystem || filter.runs || filter.month ? { ...filter, state: "", severity: "", needs: [] } : EMPTY;
  const base = pool === EMPTY ? live(core) : search(core, text, pool).length;
  const share = found.length < base ? ` That is ${percent(found.length, base)} of ${pool === EMPTY ? "all" : "the"} ${num(base)} ${pool === EMPTY ? "listed" : "matching"} servers.` : "";
  const byState = STATES.map((state, s) => ({ label: state.label, value: found.reduce((sum, i) => sum + Number(core.state[i] === s), 0), color: state.color as string, href: exploreHref({ ...filter, state: state.key }) })).filter((bar) => bar.value);
  return keep({
    title: `${plural(found.length, "server")} ${about}`, text: [`${filter.state === "clear" ? "“None known” is not proof of safety." : ""}${share}`.trim()].filter(Boolean),
    bars: byState.length > 1 ? byState : undefined, rows: found.slice(0, 6).map((i) => serverRow(core, i)),
    sources: [registry(core), ...(filter.state || filter.severity || filter.needs.length || byState.length > 1 ? [osv(core)] : []), ...(filter.needs.includes("exploited") ? [kevList] : [])],
    link: { label: found.length > 6 ? `See all ${num(found.length)}` : "Open in search", href: exploreHref(filter) },
    next: filter.state === "found" || filter.severity ? ["Which of them are used in attacks?", "What should be fixed first?"] : ["Which of them have critical vulnerabilities?", "Which of them ask for a password?"],
  }, { filter });
}

function live(core: Core) {
  let count = 0;
  for (let i = 0; i < core.n; i++) count += Number(matches(core, i, EMPTY));
  return count;
}

function overview(core: Core): Answer {
  const bars = STATES.map((state, s) => ({ label: state.label as string, value: 0, color: state.color as string, href: exploreHref({ state: state.key }), s }));
  for (let i = 0; i < core.n; i++) if (!isDeleted(core, i)) bars[core.state[i]].value++;
  return { title: `${num(live(core))} servers are listed`, text: [`The registry held ${num(core.n)} records in all. The rest were deleted by their owners or the registry.`], bars: bars.filter((bar) => bar.value), sources: [registry(core), osv(core)], link: { label: "Open the dashboard", href: "/dashboard/" } };
}

const unsure = (): Answer => ({
  title: "I did not understand that one", text: ["I answer from the stored data with fixed rules, so I need a server, a package, a vulnerability number, or words like npm, critical, hosted or password."],
  sources: [{ label: "How it works", detail: "What the data covers, and what it does not", href: "/method/" }], next: STARTERS.slice(0, 4),
});

export const toolsKnown = (core: Core, i: number) => core.tools[i] !== UNKNOWN && !hasFlag(core, i, "tool_hints");
export const ecosystemsOf = (core: Core, i: number) => ECOSYSTEMS.filter((_, bit) => core.ecosystems[i] & (1 << bit));
