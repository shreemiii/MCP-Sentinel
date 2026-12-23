import { beforeAll, describe, expect, test } from "vitest";

import { type Core, hasFlag, type Identify, indexOfName, isDeleted, loadCore, loadDependencies, loadFindings, loadIdentify, loadPackages, loadProfile, loadUsage } from "@/data/store";
import { ask } from "@/lib/ask";
import { EMPTY, fromQuery, matches, search, toQuery } from "@/lib/filter";
import { listed, place } from "@/lib/layouts";
import { Planner } from "@/lib/plan";
import { review } from "@/lib/review";
import { csv, purl, sbom } from "@/lib/sbom";
import { decide, matchSetup, parseSetup, type RuleKey, RULES } from "@/lib/setup";
import { percent, STATE } from "@/lib/words";

import { useDisk } from "./data";

let core: Core;
let identify: Identify;
beforeAll(async () => {
  useDisk();
  [core, identify] = await Promise.all([loadCore(), loadIdentify()]);
});
const all = () => Array.from({ length: core.n }, (_, i) => i);

describe("data", () => {
  test("every column has one value per server and the states add up", () => {
    expect(core.names).toHaveLength(core.meta.servers);
    expect(core.state).toHaveLength(core.n);
    expect(all().filter((i) => core.status[i] !== 2)).toHaveLength(48_673);
    expect(all().filter((i) => core.state[i] === STATE.found)).toHaveLength(6_048);
  });
  test("a profile belongs to the server at its position", async () => {
    const i = indexOfName(core, "io.github.oraios/serena");
    const profile = await loadProfile(i);
    expect(profile.pk?.[0].i).toBe("serena-agent");
    expect(new Set(profile.f?.map((f) => f.a)).size).toBe(core.advisories[i]);
  });
  test("a server's dependency list and a package's user list agree", async () => {
    const packages = await loadPackages();
    const i = indexOfName(core, "io.github.oraios/serena");
    const list = await loadDependencies(i);
    expect(list.length).toBeGreaterThan(10);
    for (const entry of list.slice(0, 8)) {
      const [ecosystem, name, version] = entry.split("|");
      const usage = await loadUsage(packages.n.indexOf(`${ecosystem}|${name}`));
      expect(usage.servers.find((u) => u.server === i)?.versions).toContain(version);
    }
  });
});

describe("search and filters", () => {
  test("an exact name comes first", () => {
    expect(core.names[search(core, undefined, { ...EMPTY, q: "serena" })[0]]).toBe("io.github.oraios/serena");
  });
  test("deleted servers never appear", () => {
    expect(search(core, undefined, EMPTY).some((i) => isDeleted(core, i))).toBe(false);
  });
  test("the word github does not match every io.github name", () => {
    expect(search(core, undefined, { ...EMPTY, q: "github" }).length).toBeLessThan(2_000);
  });
  test("a filter survives the trip through the address bar", () => {
    const filter = { ...EMPTY, q: "sql & co", state: "found", severity: "4", ecosystem: "npm", month: "3", needs: ["pinned", "secret"], sort: "newest" as const };
    expect(fromQuery(toQuery(filter))).toEqual(filter);
  });
  test("unknown values in an address are dropped", () => {
    expect(fromQuery("?state=evil&severity=9&needs=constructor&sort=x&ecosystem=__proto__")).toEqual(EMPTY);
  });
  test("a severity filter returns only that severity", () => {
    const rows = search(core, undefined, { ...EMPTY, severity: "4" });
    expect(rows).toHaveLength(192);
    expect(rows.every((i) => core.severity[i] === 4 && matches(core, i, EMPTY))).toBe(true);
  });
});

describe("upgrade planner", () => {
  test("clears only what a full recount confirms", async () => {
    const findings = await loadFindings();
    const planner = new Planner(findings, (i) => !isDeleted(core, i));
    const steps = planner.plan(3);
    const done = new Set(steps.map((s) => s.pkg));
    const left = new Set<number>();
    findings.server.forEach((server, at) => {
      if (!isDeleted(core, server) && (!findings.fixable[at] || !done.has(findings.pkg[at]))) left.add(server);
    });
    expect(steps[2].remaining).toBe(left.size);
    expect(planner.remaining(new Set())).toBe(6_048);
  });
  test("a finding without a fix is never cleared", () => {
    const one = { server: Uint32Array.of(1, 2, 2), pkg: Uint32Array.of(7, 7, 8), advisory: Uint32Array.of(0, 0, 1), fixable: Uint8Array.of(1, 1, 0) };
    const planner = new Planner(one, () => true);
    expect(planner.remaining(new Set([7, 8]))).toBe(1);
    expect(planner.withoutFix).toBe(1);
    expect(planner.next(new Set()).map((row) => row.pkg)).toEqual([7]);
  });
});

describe("review sheet", () => {
  test("a hosted server is never shown as clean", async () => {
    const i = all().find((at) => core.state[at] === STATE.noPackage && !isDeleted(core, at))!;
    const item = review(core, i, await loadProfile(i)).find((row) => row.key === "vulnerabilities")!;
    expect(item.verdict).toBe("na");
  });
  test("each state gets its own verdict", async () => {
    const verdict = async (state: number) => {
      const i = all().find((at) => core.state[at] === state)!;
      return review(core, i, await loadProfile(i)).find((row) => row.key === "vulnerabilities")!.verdict;
    };
    expect(await Promise.all([0, 1, 2, 3, 4].map(verdict))).toEqual(["attention", "good", "missing", "na", "unknown"]);
  });
  test("a declared secret is always pointed out", async () => {
    const i = all().find((at) => hasFlag(core, at, "secret_setting"))!;
    expect(review(core, i, await loadProfile(i)).find((row) => row.key === "secrets")!.verdict).toBe("attention");
  });
});

describe("my setup", () => {
  const parse = (text: string) => parseSetup(text).entries.map(({ kind, ecosystem, value, version }) => [kind, ecosystem, value, version]);
  test("reads the common settings files", () => {
    expect(parse('{"mcpServers":{"a":{"command":"npx","args":["-y","@scope/pkg@1.2.3"]},"b":{"url":"https://x.dev/mcp?key=secret"}}}')).toEqual([["package", "npm", "@scope/pkg", "1.2.3"], ["url", undefined, "https://x.dev/mcp", undefined]]);
    expect(parse('// VS Code\n{"servers":{"a":{"command":"docker","args":["run","-i","--rm","-e","TOKEN","ghcr.io/o/i:2.0"],},}}')).toEqual([["package", "oci", "ghcr.io/o/i", "2.0"]]);
    expect(parse('[mcp_servers.demo]\ncommand = "uvx"\nargs = ["--from", "tool==1.0", "run-it"]')).toEqual([["package", "pypi", "tool", "1.0"]]);
    expect(parse("npx -y some-tool\nhttps://a.b/mcp\nio.github.a/b")).toEqual([["package", "npm", "some-tool", undefined], ["url", undefined, "https://a.b/mcp", undefined], ["name", undefined, "io.github.a/b", undefined]]);
    expect(parse('{"mcpServers":{"w":{"command":"cmd","args":["/c","npx","-y","win-tool@latest"]}}}')).toEqual([["package", "npm", "win-tool", "latest"]]);
  });
  test("never keeps a secret", () => {
    const text = '{"mcpServers":{"a":{"command":"npx","args":["-y","pkg","--key","sk-12345"],"env":{"TOKEN":"hunter2"}},"b":{"url":"https://x.dev/mcp?token=hunter2"}}}';
    expect(JSON.stringify(parseSetup(text))).not.toMatch(/hunter2|sk-12345/);
  });
  test("explains input it cannot read", () => {
    expect(parseSetup('{"mcpServers": {').problem).toMatch(/not complete/);
    expect(parseSetup('{"theme": "dark"}').problem).toMatch(/no list/);
  });
  test("matches by package and applies the rules", () => {
    const every = new Set<RuleKey>(RULES.map((rule) => rule.key));
    const [serena, unknown] = matchSetup(core, identify, parseSetup("uvx --from serena-agent serena\nnpx -y @acme/not-real-at-all").entries);
    expect(core.names[serena.server!]).toBe("io.github.oraios/serena");
    expect(decide(core, serena, every).result).toBe("block");
    expect(decide(core, serena, new Set()).result).toBe("pass");
    expect(unknown.server).toBeNull();
    expect(decide(core, unknown, every)).toMatchObject({ result: "review" });
  });
});

describe("questions", () => {
  const title = async (question: string, context = {}) => (await ask(question, context)).answer.title;
  test("answers with real numbers", async () => {
    expect(await title("What should be fixed first?")).toBe("Start with zod");
    expect(await title("Which servers have vulnerabilities used in attacks?")).toMatch(/^17 servers/);
    expect(await title("how many servers are there")).toBe("48,673 servers are listed");
    expect(await title("Is serena safe?")).toBe("serena, by oraios");
  });
  test("a follow-up keeps the last filter and a new question drops it", async () => {
    const first = await ask("How many npm servers have critical vulnerabilities?");
    const next = await ask("which of them ask for a password?", first.context);
    expect(next.context.filter).toMatchObject({ ecosystem: "npm", severity: "4", needs: ["secret"] });
    const fresh = await ask("Find Postgres servers with nothing known against them", next.context);
    expect(fresh.context.filter).toMatchObject({ ecosystem: "", state: "clear", q: "postgres" });
  });
  test("says so when it does not know", async () => {
    expect(await title("CVE-1999-99999")).toMatch(/not in this data/);
    expect(await title("hello")).toMatch(/No server matches|did not understand|match/);
  });
});

describe("files and pictures", () => {
  test("a spreadsheet cannot run a cell as a formula", () => {
    expect(csv([["=HYPERLINK(1)", "a,b", -5]])).toBe(`'=HYPERLINK(1),"a,b",-5`);
  });
  test("package addresses follow the purl rules", () => {
    expect(purl("npm", "@scope/pkg", "1.0.0")).toBe("pkg:npm/%40scope/pkg@1.0.0");
    expect(purl("pypi", "My_Pkg", "2")).toBe("pkg:pypi/my-pkg@2");
    expect(sbom("a/b", "1", "2026-11-15", ["npm|zod|3.0.0"]).components[0]).toMatchObject({ name: "zod", purl: "pkg:npm/zod@3.0.0" });
  });
  test("every layout places every dot inside the frame", () => {
    const rows = listed(core);
    for (const [width, height] of [[3.4, 1.4], [0.9, 1.1]]) for (const layout of ["state", "growth", "runs", "disc"] as const) {
      const { positions, labels } = place(core, rows, layout, { left: -width / 2, right: width / 2, top: height / 2, bottom: -height / 2 });
      let worst = 0;
      for (let at = 0; at < rows.length; at++) worst = Math.max(worst, Math.abs(positions[at * 3]) - width / 2, Math.abs(positions[at * 3 + 1]) - height / 2);
      expect(worst, `${layout} at ${width}`).toBeLessThan(0.01);
      expect(positions.some(Number.isNaN)).toBe(false);
      if (layout !== "disc") expect(labels.length).toBeGreaterThan(2);
    }
  });
  test("small shares are never rounded to nothing", () => {
    expect([percent(0, 10), percent(17, 48_673), percent(9_999, 10_000), percent(1, 2)]).toEqual(["0%", "<0.1%", "99.9%", "50%"]);
  });
});
