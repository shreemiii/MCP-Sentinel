import type { Core, Profile } from "@/data/store";
import { ecosystemLabel, num, plural, shortDay, splitName, STATE } from "@/lib/words";

export type Verdict = "good" | "attention" | "missing" | "unknown" | "na";
export type Item = { key: string; label: string; verdict: Verdict; detail: string; source: string };

/** The evidence a third-party risk review asks for. Follows backend/app/review.py; each item says what is known, not whether the server is safe. */
export function review(core: Core, index: number, profile: Profile): Item[] {
  const name = core.names[index];
  const space = name.split("/")[0];
  const packages = profile.pk ?? [];
  const items: Item[] = [];
  const add = (key: string, label: string, verdict: Verdict, detail: string, source: string) => items.push({ key, label, verdict, detail, source });

  add("publisher", "Who publishes it", "good",
    space.startsWith("io.github.") ? `The registry confirmed the GitHub account ${space.slice(10)}.` : `The registry confirmed ownership of ${splitName(name).owner}.`,
    "MCP Registry");

  const repo = profile.repo?.[0];
  if (!repo) add("repository", "Source code", "missing", "No source repository is declared, so nobody outside can read the code.", "MCP Registry");
  else if (repo.l === "found")
    add("repository", "Source code", repo.a ? "attention" : "good",
      `${repo.p ? `Last updated ${shortDay(repo.p)}` : "Public"}${repo.s ? `, ${plural(repo.s, "star")}` : ""}.${repo.a ? " The repository is archived, so it gets no more fixes." : ""}`, "GitHub");
  else if (repo.l === "not_found") add("repository", "Source code", "missing", "The declared repository could not be found on GitHub. It may be private, moved or deleted.", "GitHub");
  else add("repository", "Source code", "unknown", "A repository is declared. Its activity was not checked.", "MCP Registry");

  const loose = packages.filter((p) => !p.x && !p.i.includes("@sha256:"));
  if (!packages.length) add("pinned", "Pinned versions", "na", "No package is declared.", "MCP Registry");
  else if (loose.length)
    add("pinned", "Pinned versions", "missing", `No exact version for ${loose.map((p) => p.i + (p.v ? `@${p.v}` : "")).join(", ")}. What installs can change after you approve it.`, "MCP Registry");
  else add("pinned", "Pinned versions", "good", packages.length === 1 ? "The package pins an exact version." : `All ${packages.length} packages pin an exact version.`, "MCP Registry");

  const state = core.state[index];
  const at = profile.at ? ` Checked ${shortDay(profile.at)}.` : "";
  if (state === STATE.found) {
    const total = core.advisories[index];
    const direct = core.direct[index];
    add("vulnerabilities", "Known vulnerabilities", "attention",
      `${plural(total, "known vulnerability", "known vulnerabilities")}${core.kev[index] ? `, ${core.kev[index]} on the US government's list of vulnerabilities used in attacks` : ""}. ` +
      `${direct ? `${num(direct)} in the server's own package.` : "All come from packages it installs."}${at}`, "OSV.dev");
  } else if (state === STATE.clear) add("vulnerabilities", "Known vulnerabilities", "good", `The lookups found none. That is not proof of safety.${at}`, "OSV.dev");
  else if (state === STATE.blocked)
    add("vulnerabilities", "Known vulnerabilities", "missing",
      packages.every((p) => p.r === "oci" || p.r === "mcpb")
        ? `${ecosystemLabel(packages[0].r)}s have no vulnerability database to look in. Scan it yourself before you approve it.`
        : "Some packages could not be checked: no exact version, or no dependency list.", "OSV.dev");
  else if (state === STATE.noPackage) add("vulnerabilities", "Known vulnerabilities", "na", "Nothing to look up. Ask the host for its own security evidence.", "OSV.dev");
  else add("vulnerabilities", "Known vulnerabilities", "unknown", "No lookup was recorded for this server.", "OSV.dev");

  const graphs = packages.filter((p) => p.g);
  if (!packages.length) add("sbom", "List of everything it installs", "na", "No package is declared.", "deps.dev");
  else if (graphs.length)
    add("sbom", "List of everything it installs", "good", profile.nd ? `A fresh install brings in ${plural(profile.nd, "package")}. The full list can be downloaded as an SBOM.` : "It installs no other package.", "deps.dev");
  else if (profile.ck?.dependency_resolution) add("sbom", "List of everything it installs", "missing", "No dependency list is available for this package.", "deps.dev");
  else add("sbom", "List of everything it installs", "unknown", "No lookup was recorded.", "deps.dev");

  const proofs = packages.flatMap((p) => (p.pr ? [p.pr] : []));
  if (!packages.length) add("provenance", "Proof of who built it", "na", "No package is declared.", "deps.dev");
  else if (!proofs.length) add("provenance", "Proof of who built it", "unknown", "No lookup was recorded.", "deps.dev");
  else {
    const signed = proofs.some((p) => p[0] + p[1] + p[2] > 0);
    add("provenance", "Proof of who built it", signed ? "good" : "missing",
      signed ? "Published with signed build records, so you can trace the package to its source." : "The package carries no signed build record.", "deps.dev");
  }

  const tools = profile.tl ?? [];
  const names = new Set(tools.map((tool) => tool.n));
  if (!tools.length) {
    const shook = core.tools[index];
    add("tools", "What its tools can do", "unknown", shook !== 65535 && shook > 0 ? `It reported ${plural(shook, "tool")} when contacted, but no list of names is available.` : "No tool list is available from the sources used.", "Tool catalogs");
    add("wording", "Hidden instructions in tool text", "unknown", "There is no tool text to read.", "MCP Sentinel");
  } else {
    const risky = new Set(tools.filter((t) => t.ds || t.c === "Destructive" || t.c === "Execute" || t.c === "Financial").map((t) => t.n));
    const listed = [...risky].slice(0, 4).join(", ") + (risky.size > 4 ? ` and ${risky.size - 4} more` : "");
    add("tools", "What its tools can do", risky.size ? "attention" : tools.some((t) => t.c) ? "good" : "unknown",
      risky.size ? `${num(risky.size)} of ${plural(names.size, "tool")} can delete, run code or move money: ${listed}.`
        : tools.some((t) => t.c) ? `${plural(names.size, "tool")}, none marked as able to delete, run code or move money.` : `${plural(names.size, "tool")} listed. None has been classified.`, "PolicyLayer, ToolHive");
    add("wording", "Hidden instructions in tool text", !profile.td ? "unknown" : profile.h?.length ? "attention" : "good",
      !profile.td ? "The listed tools have no descriptions." : profile.h?.length
        ? `${plural(profile.h.length, "phrase")} worth reading. Most turn out harmless.` : `No suspicious phrase in ${plural(profile.td, "description")}. A text search cannot prove it is safe.`, "MCP Sentinel");
  }

  const secrets = [...new Set([...(profile.env ?? []).filter((e) => e[1]).map((e) => e[0]), ...(profile.hd ?? []).filter((h) => h[1]).map((h) => h[0])])];
  add("secrets", "Passwords and keys it asks for", secrets.length ? "attention" : "good",
    secrets.length ? `You hand it ${secrets.slice(0, 5).join(", ")}${secrets.length > 5 ? ` and ${secrets.length - 5} more` : ""}. Give it the narrowest access that works.` : "It declares no secret settings.", "MCP Registry");
  return items;
}
