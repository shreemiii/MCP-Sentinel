import { type Core, hasFlag, type Text } from "@/data/store";
import { DEPLOYMENTS, ECOSYSTEMS, ENDPOINTS, monthIndex, STATES } from "@/lib/words";

export type Filter = {
  q: string;
  state: string;
  severity: string;
  ecosystem: string;
  runs: string;
  month: string;
  endpoint: string;
  needs: string[];
  sort: "best" | "findings" | "newest" | "name";
};

export const EMPTY: Filter = { q: "", state: "", severity: "", ecosystem: "", runs: "", month: "", endpoint: "", needs: [], sort: "best" };

/** Yes/no filters. `flag` names a bit written by the exporter. */
export const NEEDS = [
  { key: "exploited", label: "Has a vulnerability attackers are using" },
  { key: "direct", label: "Its own package is affected" },
  { key: "repository", label: "Links its source code" },
  { key: "pinned", label: "Pins exact versions" },
  { key: "provenance", label: "Published with signed provenance" },
  { key: "secret", label: "Asks for a password or key" },
  { key: "tools", label: "Tool list available" },
  { key: "destructive_tool", label: "Has tools that change, run or pay" },
  { key: "tool_hints", label: "Tool text needs a closer look" },
] as const;

export function matches(core: Core, i: number, filter: Filter): boolean {
  if (core.status[i] === 2) return false;
  if (filter.state && STATES[core.state[i]].key !== filter.state) return false;
  if (filter.severity && String(core.severity[i]) !== filter.severity) return false;
  if (filter.ecosystem && !(core.ecosystems[i] & (1 << ECOSYSTEMS.findIndex((e) => e.key === filter.ecosystem)))) return false;
  if (filter.runs && DEPLOYMENTS[core.deployment[i]].key !== filter.runs) return false;
  if (filter.endpoint && ENDPOINTS[core.endpoint[i]].key !== filter.endpoint) return false;
  if (filter.month && String(monthIndex(core.meta.epoch, core.day[i])) !== filter.month) return false;
  for (const need of filter.needs) {
    if (need === "exploited" ? !core.kev[i] : need === "direct" ? !core.direct[i] : need === "tools" ? core.tools[i] === 65535
      : need === "secret" ? !(hasFlag(core, i, "secret_setting") || hasFlag(core, i, "secret_header")) : !hasFlag(core, i, need)) return false;
  }
  return true;
}

export const words = (query: string) => query.toLowerCase().split(/[^\p{L}\p{N}@._/-]+/u).filter(Boolean);

let lowered: { core: Core; names: string[] } | undefined;
let loweredText: { text: Text; rows: string[] } | undefined;

/** Names first, then titles and descriptions. Every word must appear somewhere. */
export function search(core: Core, text: Text | undefined, filter: Filter): number[] {
  // Most names start with "io.github.", which would make every search for GitHub match all of them.
  if (lowered?.core !== core) lowered = { core, names: core.names.map((name) => name.toLowerCase().replace(/^(io|com)\.github\./, "")) };
  if (text && loweredText?.text !== text) loweredText = { text, rows: text.titles.map((title, i) => `${title}\n${text.descriptions[i]}`.toLowerCase()) };
  const terms = words(filter.q.replace(/\b(io|com)\.github\./gi, ""));
  const names = lowered.names;
  const rows = text ? loweredText!.rows : undefined;
  const found: number[] = [];
  const score = terms.length ? new Map<number, number>() : undefined;
  for (let i = 0; i < core.n; i++) {
    if (!matches(core, i, filter)) continue;
    let total = 0;
    let all = true;
    for (const term of terms) {
      const at = names[i].indexOf(term);
      const slash = names[i].indexOf("/");
      const inText = rows ? rows[i].indexOf(term) : -1;
      if (at < 0 && inText < 0) {
        all = false;
        break;
      }
      if (at >= 0) total += names[i].slice(slash + 1) === term ? 12 : at === slash + 1 ? 7 : /[./_-]/.test(names[i][at - 1] ?? "/") ? 5 : 3;
      if (inText >= 0) total += inText === 0 || /\W/.test(rows![i][inText - 1]) ? 2 : 0.5;
    }
    if (!all) continue;
    found.push(i);
    score?.set(i, total - names[i].length / 200);
  }
  return order(core, found, filter.sort === "best" && !score ? "findings" : filter.sort, score);
}

const advisoryCount = (core: Core, i: number) => (core.advisories[i] === 65535 ? -1 : core.advisories[i]);

export function order(core: Core, rows: number[], sort: Filter["sort"], score?: Map<number, number>): number[] {
  if (sort === "best" && score) return rows.sort((a, b) => score.get(b)! - score.get(a)! || a - b);
  if (sort === "findings" || sort === "best")
    return rows.sort((a, b) => core.kev[b] - core.kev[a] || core.severity[b] - core.severity[a] || advisoryCount(core, b) - advisoryCount(core, a) || a - b);
  if (sort === "newest") return rows.sort((a, b) => core.day[b] - core.day[a] || a - b);
  return rows.sort((a, b) => a - b);
}

export function toQuery(filter: Filter): string {
  const params = new URLSearchParams();
  for (const key of ["q", "state", "severity", "ecosystem", "runs", "month", "endpoint"] as const) if (filter[key]) params.set(key, filter[key]);
  if (filter.needs.length) params.set("needs", filter.needs.join(","));
  if (filter.sort !== "best") params.set("sort", filter.sort);
  const out = params.toString();
  return out ? `?${out}` : "";
}

export function fromQuery(query: string): Filter {
  const params = new URLSearchParams(query);
  const pick = (key: string) => params.get(key) ?? "";
  const known = new Set<string>(NEEDS.map((need) => need.key));
  const sort = pick("sort");
  return {
    q: pick("q").slice(0, 200),
    state: STATES.some((s) => s.key === pick("state")) ? pick("state") : "",
    severity: /^[0-4]$/.test(pick("severity")) ? pick("severity") : "",
    ecosystem: ECOSYSTEMS.some((e) => e.key === pick("ecosystem")) ? pick("ecosystem") : "",
    runs: DEPLOYMENTS.some((d) => d.key === pick("runs")) ? pick("runs") : "",
    month: /^\d{1,2}$/.test(pick("month")) ? pick("month") : "",
    endpoint: ENDPOINTS.some((e) => e.key && e.key === pick("endpoint")) ? pick("endpoint") : "",
    needs: pick("needs").split(",").filter((need) => known.has(need)),
    sort: sort === "findings" || sort === "newest" || sort === "name" ? sort : "best",
  };
}

export const exploreHref = (filter: Partial<Filter>) => `/search/${toQuery({ ...EMPTY, ...filter })}`;
