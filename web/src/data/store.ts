/** Reads the files written by scripts/export_site.py. Each file is fetched once and kept. */

export type Meta = {
  servers: number;
  snapshot: string;
  checked: string;
  epoch: string;
  shard: number;
  usageShards: number;
  columns: Record<string, ["B" | "H" | "I", number]>;
  states: string[];
  deployments: string[];
  statuses: string[];
  ecosystems: string[];
  endpoints: (string | null)[];
  flags: string[];
  rows: Record<string, number>;
  tables: { tables: number; views: number };
  checks: Record<string, Record<string, number>>;
  sources: { key: string; name: string; attribution: string | null; license: string | null; url: string | null }[];
};

export type Core = {
  meta: Meta;
  n: number;
  names: string[];
  id: Uint32Array;
  state: Uint8Array;
  severity: Uint8Array;
  deployment: Uint8Array;
  status: Uint8Array;
  ecosystems: Uint8Array;
  day: Uint16Array;
  advisories: Uint16Array;
  direct: Uint8Array;
  epss: Uint16Array;
  kev: Uint8Array;
  tools: Uint16Array;
  endpoint: Uint8Array;
  flags: Uint16Array;
};

export type Advisory = { id: string; t?: string; s?: number; at?: string; ids?: string[]; cwe?: string[]; epss?: number; cvss?: number; kev?: string };
export type Packages = { n: string[]; c: number[] };
export type Findings = { server: Uint32Array; pkg: Uint32Array; advisory: Uint32Array; fixable: Uint8Array };
export type Text = { titles: string[]; descriptions: string[] };
export type Identify = { p: string[]; ps: number[][]; u: string[]; us: number[][] };

export type Finding = { a: number; p: string; v: string; d?: boolean; root: string; path?: string[]; fx?: string[] };
export type Package = {
  r: string;
  i: string;
  v?: string;
  x?: boolean;
  pub?: string;
  old?: boolean;
  yank?: boolean;
  g?: [number | null, string, string];
  pr?: [number, number, number];
};
export type Repository = { u: string; l?: string; a?: boolean; s?: number; lic?: string; p?: string };
export type Remote = { u: string; t: string; sec?: boolean; o?: { c?: string; r?: string; n?: number; at?: string } };
export type Tool = { n: string; d?: string; src: string; sc: string; c?: string; s?: string; ds?: boolean };
export type Profile = {
  v?: string;
  w?: string;
  pub?: string;
  upd?: string;
  msg?: string;
  at?: string;
  repo?: Repository[];
  pk?: Package[];
  env?: [string, boolean, boolean][];
  hd?: [string, boolean][];
  rm?: Remote[];
  tl?: Tool[];
  tat?: string;
  td?: number;
  fp?: string;
  h?: [string, string, string, string][];
  f?: Finding[];
  /** How many different package versions a fresh install brings in. */
  nd?: number;
  ck?: Record<string, Record<string, number>>;
};

export type Usage = { server: number; how: 0 | 1 | 2; versions: string[] };

export const UNKNOWN = 65535;
const KINDS = { B: Uint8Array, H: Uint16Array, I: Uint32Array } as const;

let read = async (path: string): Promise<ArrayBuffer> => {
  const response = await fetch(`/data/${path}`);
  if (!response.ok) throw new Error(`Could not load ${path} (${response.status})`);
  return response.arrayBuffer();
};

/** Tests read the same files from disk. */
export function setReader(reader: typeof read) {
  read = reader;
  cache.clear();
}

async function unpack(path: string): Promise<ArrayBuffer> {
  const buffer = await read(`${path}.pack`);
  const bytes = new Uint8Array(buffer, 0, 2);
  // A host may already have removed the gzip layer.
  if (bytes[0] !== 0x1f || bytes[1] !== 0x8b) return buffer;
  return new Response(new Blob([buffer]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer();
}

const text = async (path: string) => new TextDecoder().decode(await unpack(path));
const json = async <T,>(path: string) => JSON.parse(await text(path)) as T;

const cache = new Map<string, Promise<unknown>>();
function once<T>(key: string, load: () => Promise<T>): Promise<T> {
  let found = cache.get(key) as Promise<T> | undefined;
  if (!found) {
    found = load();
    cache.set(key, found);
    found.catch(() => cache.delete(key));
  }
  return found;
}

export function undelta(values: number[]): number[] {
  let last = 0;
  return values.map((value) => (last += value));
}

export const loadMeta = () => once("meta", async () => JSON.parse(new TextDecoder().decode(await read("meta.json"))) as Meta);

export const loadCore = () =>
  once("core", async (): Promise<Core> => {
    const [meta, names, blob] = await Promise.all([loadMeta(), text("names"), unpack("columns")]);
    const column = (name: string) => {
      const [kind, offset] = meta.columns[name];
      return new KINDS[kind](blob, offset, meta.servers);
    };
    const columns = Object.fromEntries(Object.keys(meta.columns).map((name) => [name, column(name)]));
    return { meta, n: meta.servers, names: names.split("\n"), ...columns } as Core;
  });

export const loadText = () =>
  once("text", async (): Promise<Text> => {
    const titles: string[] = [];
    const descriptions: string[] = [];
    for (const line of (await text("text")).split("\n")) {
      const cut = line.indexOf("\t");
      titles.push(line.slice(0, cut));
      descriptions.push(line.slice(cut + 1));
    }
    return { titles, descriptions };
  });

export const loadAdvisories = () => once("advisories", () => json<Advisory[]>("advisories"));
export const loadPackages = () => once("packages", () => json<Packages>("packages"));
export const loadVersions = () => once("versions", () => json<string[]>("versions"));
export const loadIdentify = () => once("identify", () => json<Identify>("identify"));

export const loadFindings = () =>
  once("findings", async (): Promise<Findings> => {
    const raw = await json<{ s: number[]; p: number[]; a: number[]; k: number[] }>("findings");
    return { server: Uint32Array.from(undelta(raw.s)), pkg: Uint32Array.from(raw.p), advisory: Uint32Array.from(raw.a), fixable: Uint8Array.from(raw.k) };
  });

export const loadProfile = async (index: number): Promise<Profile> => {
  const { shard } = await loadMeta();
  const number = Math.floor(index / shard);
  return (await once(`servers/${number}`, () => json<Profile[]>(`servers/${number}`)))[index % shard];
};

/** Every package version a fresh install of this server would bring in, as "ecosystem|name|version". */
export const loadDependencies = async (index: number): Promise<string[]> => {
  const { shard } = await loadMeta();
  const number = Math.floor(index / shard);
  const [lists, versions] = await Promise.all([once(`lists/${number}`, () => json<Record<string, number[]>>(`lists/${number}`)), loadVersions()]);
  return undelta(lists[index % shard] ?? []).map((at) => versions[at]);
};

/** Who uses a package. how: 0 through another package, 1 directly, 2 the server is this package. */
export const loadUsage = async (packageIndex: number): Promise<{ versions: [string, number][]; servers: Usage[] }> => {
  const { usageShards } = await loadMeta();
  const shard = packageIndex % usageShards;
  const table = (await once(`usage/${shard}`, () => json<Record<string, [string, number[]][]>>(`usage/${shard}`)))[packageIndex] ?? [];
  const servers = new Map<number, Usage>();
  const versions: [string, number][] = [];
  for (const [version, packed] of table) {
    const rows = undelta(packed);
    versions.push([version, rows.length]);
    for (const row of rows) {
      const server = Math.floor(row / 3);
      const how = (row % 3) as Usage["how"];
      const known = servers.get(server);
      if (known) {
        known.versions.push(version);
        known.how = Math.max(known.how, how) as Usage["how"];
      } else servers.set(server, { server, how, versions: [version] });
    }
  }
  return { versions, servers: [...servers.values()] };
};

export const hasFlag = (core: Core, index: number, flag: string) => (core.flags[index] & (1 << core.meta.flags.indexOf(flag))) !== 0;
export const isDeleted = (core: Core, index: number) => core.status[index] === 2;

export function indexOfName(core: Core, name: string): number {
  const exact = core.names.indexOf(name);
  if (exact >= 0) return exact;
  const lower = name.toLowerCase();
  return core.names.findIndex((candidate) => candidate.toLowerCase() === lower);
}
