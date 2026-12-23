import type { Core, Identify } from "@/data/store";
import { hasFlag, indexOfName, isDeleted } from "@/data/store";
import { STATE } from "@/lib/words";

/** One server from a person's own configuration. `server` is its position in the registry data, or null when it is not there. */
export type Entry = { label: string; kind: "package" | "url" | "name"; ecosystem?: string; value: string; version?: string; server: number | null; others?: number };
export type Parsed = { entries: Omit<Entry, "server">[]; problem?: string };

const RUNNERS: Record<string, string> = { npx: "npm", bunx: "npm", pnpx: "npm", uvx: "pypi", pipx: "pypi", docker: "oci", podman: "oci", dnx: "nuget" };
/** Options followed by a value, which must not be mistaken for the package. */
const TAKES_VALUE = new Set(["-e", "--env", "-v", "--volume", "--mount", "--name", "--network", "-p", "--publish", "-w", "--workdir", "--env-file", "--python", "--with",
  "--index-url", "--entrypoint", "--platform", "-u", "--user", "--add-host"]);

function splitVersion(value: string, ecosystem: string): { value: string; version?: string } {
  if (ecosystem === "oci") {
    const digest = value.indexOf("@sha256:");
    if (digest > 0) return { value: value.slice(0, digest), version: value.slice(digest + 1) };
    const colon = value.lastIndexOf(":");
    return colon > value.lastIndexOf("/") ? { value: value.slice(0, colon), version: value.slice(colon + 1) } : { value };
  }
  const plain = value.replace(/\[.*?\]/, "");
  const match = /^(@?[^@=<>~!]+?)(?:@|==)([^@]+)$/.exec(plain);
  return match ? { value: match[1], version: match[2] } : { value: plain };
}

/** Reads a start command such as `npx -y some-package@1.2.3`. Settings and keys in it are ignored. */
export function fromCommand(label: string, command: string, args: string[]): Omit<Entry, "server"> | null {
  let parts = [command, ...args].filter((part) => typeof part === "string" && part !== "");
  if (/^(cmd|cmd\.exe)$/i.test(parts[0]) && /^\/c$/i.test(parts[1] ?? "")) parts = parts.slice(2);
  const base = (parts[0] ?? "").split(/[\\/]/).pop()!.replace(/\.(cmd|exe)$/i, "").toLowerCase();
  let rest = parts.slice(1);
  let ecosystem = RUNNERS[base];
  if (base === "npm" && (rest[0] === "exec" || rest[0] === "x")) [ecosystem, rest] = ["npm", rest.slice(1)];
  if ((base === "pnpm" || base === "yarn") && rest[0] === "dlx") [ecosystem, rest] = ["npm", rest.slice(1)];
  if (base === "uv" && rest[0] === "tool" && rest[1] === "run") [ecosystem, rest] = ["pypi", rest.slice(2)];
  if (base === "pipx" || base === "docker" || base === "podman") rest = rest.filter((part) => part !== "run");
  if (!ecosystem) return null;
  for (let i = 0; i < rest.length; i++) {
    const part = rest[i];
    if (part === "--from" || part === "--package" || part === "-p" && ecosystem === "npm") {
      if (rest[i + 1]) return { label, kind: "package", ecosystem, ...splitVersion(rest[i + 1], ecosystem) };
    } else if (part.startsWith("--from=") || part.startsWith("--package=")) return { label, kind: "package", ecosystem, ...splitVersion(part.split("=").slice(1).join("="), ecosystem) };
    else if (part.startsWith("-")) {
      if (TAKES_VALUE.has(part)) i++;
    } else return { label, kind: "package", ecosystem, ...splitVersion(part, ecosystem) };
  }
  return null;
}

type Loose = Record<string, unknown>;
const isObject = (value: unknown): value is Loose => typeof value === "object" && value !== null && !Array.isArray(value);

function collect(node: Loose, out: Omit<Entry, "server">[], depth = 0) {
  for (const key of ["mcpServers", "mcp_servers", "servers", "context_servers"]) {
    const servers = node[key];
    if (!isObject(servers)) continue;
    for (const [label, raw] of Object.entries(servers)) {
      if (!isObject(raw)) continue;
      const address = raw.url ?? raw.serverUrl ?? raw.httpUrl;
      if (typeof address === "string") {
        out.push({ label, kind: "url", value: address.split("?")[0] });
        continue;
      }
      const command = isObject(raw.command) ? raw.command.path : raw.command;
      const args = isObject(raw.command) ? raw.command.args : raw.args;
      if (typeof command !== "string") continue;
      const list = Array.isArray(args) ? args.filter((item): item is string => typeof item === "string") : [];
      const words = list.length ? [command, ...list] : command.split(/\s+/);
      out.push(fromCommand(label, words[0], words.slice(1)) ?? { label, kind: "name", value: label });
    }
  }
  if (depth < 4) for (const value of Object.values(node)) if (isObject(value)) collect(value, out, depth + 1);
}

/** Removes comments and trailing commas, which editors allow in their settings files. Text in quotes is left alone. */
function relaxed(source: string): string {
  const bare = source.replace(/"(?:\\.|[^"\\])*"|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (part) => (part[0] === '"' ? part : ""));
  return bare.replace(/"(?:\\.|[^"\\])*"|,(?=\s*[}\]])/g, (part) => (part[0] === '"' ? part : ""));
}

function fromToml(source: string): Omit<Entry, "server">[] {
  const out: Omit<Entry, "server">[] = [];
  for (const block of source.split(/^\s*\[/m).slice(1)) {
    const head = /^(?:mcp_servers|mcpServers)\.("[^"]+"|[\w-]+)\]/.exec(block);
    if (!head) continue;
    const label = head[1].replaceAll('"', "");
    const url = /^\s*url\s*=\s*["']([^"']+)["']/m.exec(block);
    const command = /^\s*command\s*=\s*["']([^"']+)["']/m.exec(block);
    const args = /^\s*args\s*=\s*\[([\s\S]*?)\]/m.exec(block);
    if (url) out.push({ label, kind: "url", value: url[1].split("?")[0] });
    else if (command) out.push(fromCommand(label, command[1], [...(args?.[1] ?? "").matchAll(/["']([^"']*)["']/g)].map((m) => m[1])) ?? { label, kind: "name", value: label });
  }
  return out;
}

/** Accepts Claude, Cursor, VS Code, Windsurf, Zed or Codex settings, or one server, package, command or address per line. */
export function parseSetup(source: string): Parsed {
  // Editors allow comments before the first bracket.
  const trimmed = source.trim().replace(/^(?:\/\/[^\n]*\n\s*|\/\*[\s\S]*?\*\/\s*)+(?=[{[])/, "");
  if (!trimmed) return { entries: [] };
  if (/^[{[]/.test(trimmed) && !/^\[[\w."-]+\]/.test(trimmed)) {
    try {
      let value: unknown = JSON.parse(relaxed(trimmed));
      if (isObject(value) && !["mcpServers", "mcp_servers", "servers", "context_servers"].some((key) => JSON.stringify(value).includes(`"${key}"`))) value = { mcpServers: value };
      const entries: Omit<Entry, "server">[] = [];
      if (isObject(value)) collect(value, entries);
      return entries.length ? { entries: unique(entries) } : { entries, problem: "This is valid JSON, but it has no list of MCP servers. Paste the part that starts with \"mcpServers\"." };
    } catch {
      return { entries: [], problem: "This JSON is not complete. Copy the whole file, from the first { to the last }." };
    }
  }
  if (/^\s*\[(mcp_servers|mcpServers)\./m.test(trimmed)) return { entries: unique(fromToml(trimmed)) };
  const entries = trimmed.split("\n").map((line) => line.trim().replace(/^[-*]\s+/, "").replace(/,$/, "")).filter((line) => line && !line.startsWith("#")).slice(0, 200).map((line) => {
    const parts = line.split(/\s+/);
    if (/^https?:\/\//i.test(line)) return { label: line.replace(/^https?:\/\//i, "").split("?")[0], kind: "url" as const, value: line.split("?")[0] };
    const command = parts.length > 1 ? fromCommand(line, parts[0], parts.slice(1)) : null;
    if (command) return { ...command, label: command.value };
    return { label: line, kind: "name" as const, value: line };
  });
  return { entries: unique(entries) };
}

function unique(entries: Omit<Entry, "server">[]) {
  const seen = new Set<string>();
  return entries.filter((entry) => {
    const key = `${entry.kind}|${entry.ecosystem ?? ""}|${entry.value}|${entry.label}`;
    return !seen.has(key) && seen.add(key);
  });
}

function find(list: string[], key: string): number {
  let low = 0;
  let high = list.length - 1;
  while (low <= high) {
    const middle = (low + high) >> 1;
    if (list[middle] === key) return middle;
    if (list[middle] < key) low = middle + 1;
    else high = middle - 1;
  }
  return -1;
}

/** Matches each entry to a registry record by package, address or name. It never guesses from similar names. */
export function matchSetup(core: Core, identify: Identify, entries: Omit<Entry, "server">[]): Entry[] {
  const best = (servers: number[]) => [...servers].sort((a, b) => core.status[a] - core.status[b] || core.day[b] - core.day[a])[0];
  const packageOf = (ecosystem: string, value: string) => {
    const at = find(identify.p, `${ecosystem}|${value.toLowerCase()}`);
    return at < 0 ? [] : identify.ps[at];
  };
  return entries.map((entry) => {
    let servers: number[] = [];
    if (entry.kind === "package") servers = packageOf(entry.ecosystem!, entry.value);
    else if (entry.kind === "url") {
      const at = find(identify.u, entry.value.replace(/^https?:\/\//i, "").replace(/\/+$/, "").toLowerCase());
      servers = at < 0 ? [] : identify.us[at];
    } else {
      const exact = indexOfName(core, entry.value);
      if (exact >= 0) servers = [exact];
      else for (const ecosystem of ["npm", "pypi"]) if (!servers.length) servers = packageOf(ecosystem, splitVersion(entry.value, ecosystem).value);
    }
    return { ...entry, server: servers.length ? best(servers) : null, others: Math.max(0, servers.length - 1) || undefined };
  });
}

export const RULES = [
  { key: "exploited", label: "Block vulnerabilities already used in attacks", level: "block" },
  { key: "critical", label: "Block critical vulnerabilities", level: "block" },
  { key: "high", label: "Review high-severity vulnerabilities", level: "review" },
  { key: "unchecked", label: "Review servers that could not be checked", level: "review" },
  { key: "unlisted", label: "Review servers that are not in the registry", level: "review" },
  { key: "source", label: "Review servers without public source code", level: "review" },
  { key: "pinned", label: "Review versions that can change after approval", level: "review" },
  { key: "tools", label: "Review tools that delete, run code or move money", level: "review" },
  { key: "retired", label: "Block servers removed from the registry", level: "block" },
] as const;
export type RuleKey = (typeof RULES)[number]["key"];
export type Decision = { result: "block" | "review" | "pass"; reasons: string[] };

export function decide(core: Core, entry: Entry, rules: ReadonlySet<RuleKey>): Decision {
  const hits: { level: "block" | "review"; reason: string }[] = [];
  const hit = (key: RuleKey, reason: string) => rules.has(key) && hits.push({ level: RULES.find((rule) => rule.key === key)!.level, reason });
  const i = entry.server;
  if (i === null) hit("unlisted", "Not in the registry snapshot, so nothing is known about it");
  else {
    if (core.kev[i]) hit("exploited", "Has a vulnerability that attackers are using");
    if (core.severity[i] === 4) hit("critical", "Has a critical vulnerability");
    else if (core.severity[i] === 3) hit("high", "Has a high-severity vulnerability");
    if (core.state[i] !== STATE.found && core.state[i] !== STATE.clear) hit("unchecked", core.state[i] === STATE.noPackage ? "Hosted elsewhere, so there is no package to check" : "The vulnerability check could not finish");
    if (!hasFlag(core, i, "repository")) hit("source", "Declares no source code");
    else if (hasFlag(core, i, "repository_missing")) hit("source", "Its source repository cannot be found");
    if (entry.kind === "package" && !entry.version) hit("pinned", "Your setup does not pin a version");
    else if (entry.version === "latest") hit("pinned", "Your setup installs the latest version each time");
    if (hasFlag(core, i, "destructive_tool")) hit("tools", "Has tools that can delete, run code or move money");
    if (isDeleted(core, i)) hit("retired", "Was removed from the registry");
    else if (core.status[i] === 1) hit("retired", "Is marked deprecated in the registry");
  }
  return { result: hits.some((h) => h.level === "block") ? "block" : hits.length ? "review" : "pass", reasons: hits.map((h) => h.reason) };
}
