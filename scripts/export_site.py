"""Export the full database as small static files for the public site.

The site has no server and no database. Every page reads the files written here, so the numbers a visitor sees are
the numbers in PostgreSQL. Files are gzip-compressed and end in ".pack" so that no host tries to decode them itself.

Usage: DATABASE_URL=postgresql://user:password@localhost:5432/mcp_sentinel python scripts/export_site.py web/public/data
"""
import argparse
import array
import gzip
import hashlib
import json
import shutil
import sys
from collections import Counter, defaultdict, deque
from datetime import date, datetime, timezone
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sentinel_common import database_url  # noqa: E402

SHARD = 100
USAGE_SHARDS = 128
EPOCH = date(2025, 9, 1)
UNKNOWN = 65535
STATES = ["findings_recorded", "no_known_findings_in_completed_checks", "checks_could_not_complete", "no_package_vulnerability_path", "not_assessed"]
SEVERITIES = {None: 0, "LOW": 1, "MODERATE": 2, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
DEPLOYMENTS = ["packages_only", "remote_only", "packages_and_remotes", "neither"]
STATUSES = ["active", "deprecated", "deleted"]
ECOSYSTEMS = ["npm", "pypi", "mcpb", "oci", "nuget", "cargo"]
ENDPOINTS = [None, "answers", "gated", "down", "unknown"]
FLAGS = ["repository", "github", "secret_setting", "secret_header", "pinned", "sbom", "tool_hints", "provenance", "destructive_tool", "archived",
         "repository_missing"]
RISKY_TOOLS = {"Destructive", "Execute", "Financial"}


def day(value):
    return value.date().isoformat() if isinstance(value, datetime) else None


def clean(value):
    return " ".join((value or "").split())


def compact(item):
    """Drop empty values. The reader treats a missing key as empty, never as zero."""
    return {key: value for key, value in item.items() if value not in (None, "", [], {}, False)}


def fingerprint(tools):
    """Same digest as backend/app/review.py, so both apps show the same value."""
    canonical = sorted({(t["tool_name"], t["description"] or "", json.dumps(t["input_schema"], sort_keys=True) if t["input_schema"] is not None else "")
                        for t in tools})
    return hashlib.sha256(json.dumps(canonical, ensure_ascii=False).encode()).hexdigest()


def deltas(values):
    out, last = [], 0
    for value in values:
        out.append(value - last)
        last = value
    return out


def shortest_paths(edges, wanted):
    """Shortest chain from the declared package (node 0) to each wanted package version."""
    children, label = defaultdict(list), {}
    for source, target, name in edges:
        children[source].append(target)
        label[target] = name
    parent, queue, found = {0: None}, deque([0]), {}
    while queue and len(found) < len(wanted):
        node = queue.popleft()
        if node and label[node] in wanted and label[node] not in found:
            chain, step = [], node
            while step:
                chain.append(label[step])
                step = parent[step]
            found[label[node]] = chain[::-1]
        for child in children[node]:
            if child not in parent:
                parent[child] = node
                queue.append(child)
    return found


class Export:
    def __init__(self, conn, out):
        self.conn, self.out, self.bytes = conn, out, 0

    def rows(self, sql, params=None):
        with self.conn.cursor(row_factory=dict_row) as cur:
            return cur.execute(sql, params).fetchall()

    def pack(self, name, data):
        raw = data if isinstance(data, bytes) else data.encode() if isinstance(data, str) else json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
        path = self.out / f"{name}.pack"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(gzip.compress(raw, 9, mtime=0))
        self.bytes += path.stat().st_size

    def load(self):
        self.servers = self.rows(
            """SELECT p.*, sv.registry_record -> 'server' -> '$schema' AS schema_url, s.status_message, ss.vulnerability_assessment_state AS state,
                      ss.highest_advisory_severity AS severity, ss.distinct_advisories AS advisories, ss.direct_advisories, ss.max_epss_score AS epss,
                      ss.kev_listed_cves AS kev, ss.latest_check_at
               FROM server_profiles p JOIN servers s USING (server_id) JOIN server_versions sv ON sv.server_version_id = p.server_version_id
               JOIN server_security_summary ss ON ss.server_id = p.server_id ORDER BY lower(p.registry_name), p.registry_name""")
        self.index = {s["server_version_id"]: i for i, s in enumerate(self.servers)}
        by_server = lambda sql: self.group(self.rows(sql))
        self.repositories = by_server(
            """SELECT sr.server_version_id, r.canonical_url AS u, r.host, r.lookup_status AS l, r.is_archived AS a, r.stars AS s, r.license AS lic, r.pushed_at
               FROM server_repositories sr JOIN repositories r USING (repository_id) ORDER BY r.canonical_url""")
        self.packages = by_server(
            """SELECT d.server_version_id, d.registry_type AS r, d.declared_identifier AS i, d.declared_version AS v, d.version_is_exact AS x,
                      d.package_version_id, d.config, pv.published_at, pv.is_deprecated, pv.is_yanked, g.status, g.node_count, g.resolution_id, g.resolved_at
               FROM server_package_declarations d LEFT JOIN package_versions pv USING (package_version_id)
               LEFT JOIN LATERAL (SELECT * FROM dependency_resolutions x WHERE x.root_package_version_id = d.package_version_id
                                  ORDER BY x.resolved_at DESC LIMIT 1) g ON true ORDER BY d.server_version_id, d.position""")
        self.remotes = by_server("SELECT server_version_id, endpoint_id, url, transport_type, declares_secret_header, config FROM remote_endpoints ORDER BY server_version_id, position")
        self.observations = by_server(
            """SELECT server_version_id, endpoint_id, check_result, availability_class, auth_gated, observed_tool_count, observed_at
               FROM endpoint_observations ORDER BY observed_at DESC""")
        self.tools = by_server(
            """SELECT t.server_version_id, t.tool_name, t.description, t.input_schema, t.input_schema_state, t.annotations, t.classification, t.observed_at,
                      ds.name AS source FROM tool_observations t JOIN evidence_observations e USING (observation_id) JOIN data_sources ds USING (source_id)
               WHERE ds.redistribution <> 'restricted' ORDER BY ds.name, t.tool_position""")
        self.hints = by_server("SELECT server_version_id, tool_name, flag, explanation, matched_text FROM tool_review_flags ORDER BY tool_name, flag")
        self.checks = by_server(
            """SELECT server_version_id, check_type, outcome, count(*) AS n FROM assessment_checks GROUP BY 1, 2, 3 ORDER BY 1, 2, 3""")
        self.provenance = defaultdict(lambda: [0, 0, 0, False])
        for row in self.rows("""SELECT package_version_id AS id, observation_kind AS kind, payload FROM evidence_observations
                                WHERE observation_kind IN ('deps_dev_package_version', 'pypi_provenance') AND package_version_id IS NOT NULL"""):
            entry, payload = self.provenance[row["id"]], row["payload"]
            entry[3] = True
            if row["kind"] == "pypi_provenance":
                entry[2] += str(payload.get("has_provenance")) == "True"
            else:
                entry[0] += int(payload.get("slsa_provenance_count") or 0)
                entry[1] += int(payload.get("attestation_count") or 0)

    @staticmethod
    def group(rows):
        grouped = defaultdict(list)
        for row in rows:
            grouped[row.pop("server_version_id")].append(row)
        return grouped

    def advisories(self):
        rows = self.rows(
            """SELECT a.advisory_id, a.canonical_id, a.summary, a.severity_label, a.published_at, a.cwe_ids, a.cvss_vectors,
                      (SELECT array_agg(identifier ORDER BY identifier) FROM advisory_identifiers i WHERE i.advisory_id = a.advisory_id) AS ids
               FROM advisories a WHERE EXISTS (SELECT 1 FROM security_findings f WHERE f.advisory_id = a.advisory_id AND f.finding_status <> 'withdrawn')
               ORDER BY a.canonical_id""")
        context = defaultdict(list)
        for row in self.rows("SELECT * FROM advisory_cve_context ORDER BY cve_id"):
            context[row["advisory_id"]].append(row)
        self.advisory_index = {row["advisory_id"]: i for i, row in enumerate(rows)}
        fixed = self.rows(
            """SELECT aap.advisory_id, p.ecosystem || '|' || p.normalized_name AS package, array_agg(DISTINCT v) AS versions
               FROM advisory_affected_packages aap JOIN packages p USING (package_id), unnest(aap.fixed_versions) v GROUP BY 1, 2""")
        self.fixed = {(row["advisory_id"], row["package"]): sorted(row["versions"], key=version_key) for row in fixed}
        self.pack("advisories", [compact({
            "id": row["canonical_id"], "t": clean(row["summary"]), "s": SEVERITIES.get((row["severity_label"] or "").upper() or None, 0),
            "at": day(row["published_at"]), "ids": [i for i in row["ids"] or [] if i != row["canonical_id"]], "cwe": row["cwe_ids"],
            "epss": max((float(c["epss_score"]) for c in context[row["advisory_id"]] if c["epss_score"] is not None), default=None),
            "cvss": max((float(c["nvd_cvss_v31_score"]) for c in context[row["advisory_id"]] if c["nvd_cvss_v31_score"] is not None), default=None),
            "kev": next((c["kev_date_added"].isoformat()[:10] if c["kev_date_added"] else "listed" for c in context[row["advisory_id"]] if c["kev_listed"]), None),
        }) for row in rows])

    def graphs(self):
        """Walk every dependency list once: who uses which package, each server's list, and the path to each finding."""
        findings = self.rows(
            """SELECT f.server_version_id, f.advisory_id, f.finding_category, f.resolution_id, p.ecosystem || '|' || p.normalized_name AS package,
                      p.ecosystem, p.display_name, pv.version, d.registry_type || '|' || d.declared_identifier AS declared
               FROM security_findings f JOIN package_versions pv ON pv.package_version_id = f.affected_package_version_id JOIN packages p USING (package_id)
               JOIN server_package_declarations d USING (declaration_id) WHERE f.finding_status <> 'withdrawn' ORDER BY f.server_version_id, f.advisory_id""")
        wanted = defaultdict(set)
        for f in findings:
            if f["resolution_id"]:
                wanted[f["resolution_id"]].add((f["ecosystem"].lower(), f["display_name"].lower(), f["version"]))
        owners = defaultdict(list)
        for version_id, packages in self.packages.items():
            for package in packages:
                if package["resolution_id"]:
                    owners[package["resolution_id"]].append(self.index[version_id])
        usage = defaultdict(lambda: defaultdict(dict))
        lists = defaultdict(set)
        versions, names, paths = {}, {}, {}

        def finish(resolution, edges):
            if resolution in wanted:
                chains = shortest_paths([(a, b, (eco, name.lower(), version)) for a, b, eco, name, version, _ in edges], wanted[resolution])
                for target, chain in chains.items():
                    paths[resolution, target] = [f"{names[eco, name]}@{version}" for eco, name, version in chain]
            seen = {}
            for _, _, eco, name, version, relation in edges:
                key = (eco, name.lower(), version)
                seen[key] = seen.get(key, False) or relation == "DIRECT"
            for (eco, name, version), direct in seen.items():
                number = versions.setdefault((eco, name, version), len(versions))
                for server in owners[resolution]:
                    lists[server].add(number)
                    entry = usage[eco, name][version]
                    entry[server] = entry.get(server, 0) or int(direct)

        with self.conn.cursor(name="edges") as cur:
            cur.itersize = 50_000
            cur.execute("""SELECT resolution_id, from_node, to_node, lower(to_ecosystem), to_name, coalesce(to_version, ''), to_relation FROM dependency_edges
                           ORDER BY resolution_id, edge_id""")
            current, edges = None, []
            for resolution, source, target, eco, name, version, relation in cur:
                if resolution != current:
                    if edges and owners.get(current):
                        finish(current, edges)
                    current, edges = resolution, []
                names[eco, name.lower()] = name
                edges.append((source, target, eco, name, version, relation))
            if edges and owners.get(current):
                finish(current, edges)
        for version_id, packages in self.packages.items():
            for p in packages:
                eco = p["r"].lower()
                if eco in ("npm", "pypi", "nuget", "cargo"):
                    names.setdefault((eco, p["i"].lower()), p["i"])
                    usage[eco, p["i"].lower()][p["v"] or "any version"].setdefault(self.index[version_id], 2)
                    usage[eco, p["i"].lower()][p["v"] or "any version"][self.index[version_id]] = 2
        order = sorted(usage, key=lambda k: (-len(set().union(*usage[k].values())), k))
        self.package_index = {key: i for i, key in enumerate(order)}
        self.pack("packages", {"n": [f"{eco}|{names[eco, name]}" for eco, name in order], "c": [len(set().union(*usage[k].values())) for k in order]})
        shards = defaultdict(dict)
        for i, key in enumerate(order):
            table = sorted(usage[key].items(), key=lambda kv: version_key(kv[0]), reverse=True)
            shards[i % USAGE_SHARDS][i] = [[version, deltas(sorted(server * 3 + how for server, how in users.items()))] for version, users in table]
        for shard, content in shards.items():
            self.pack(f"usage/{shard}", content)
        self.pack("versions", [f"{eco}|{names[eco, name]}|{version}" for eco, name, version in versions])
        self.lists, self.findings = lists, defaultdict(list)
        pairs = set()
        for f in findings:
            server = self.index[f["server_version_id"]]
            eco, name = f["ecosystem"].lower(), f["display_name"].lower()
            advisory, fixed = self.advisory_index[f["advisory_id"]], self.fixed.get((f["advisory_id"], f["package"]))
            self.findings[server].append(compact({
                "p": f"{eco}|{f['display_name']}", "v": f["version"], "d": f["finding_category"] == "direct_package", "root": f["declared"],
                "path": paths.get((f["resolution_id"], (eco, name, f["version"]))), "fx": fixed}) | {"a": advisory})
            pairs.add((server, self.package_index[eco, name], advisory, int(bool(fixed))))
        ordered = sorted(pairs)
        self.pack("findings", {"s": deltas([row[0] for row in ordered]), "p": [row[1] for row in ordered], "a": [row[2] for row in ordered],
                               "k": [row[3] for row in ordered]})

    def profiles(self):
        columns = {name: array.array(kind) for name, kind in (
            ("id", "I"), ("state", "B"), ("severity", "B"), ("deployment", "B"), ("status", "B"), ("ecosystems", "B"), ("day", "H"), ("advisories", "H"),
            ("direct", "B"), ("epss", "H"), ("kev", "B"), ("tools", "H"), ("endpoint", "B"), ("flags", "H"))}
        shard, lists, text = [], {}, []
        for i, s in enumerate(self.servers):
            version_id = s["server_version_id"]
            repositories, packages, remotes = self.repositories[version_id], self.packages[version_id], self.remotes[version_id]
            tools, hints, observations = self.tools[version_id], self.hints[version_id], self.observations[version_id]
            env = [[v.get("name"), bool(v.get("isSecret")), bool(v.get("isRequired"))] for p in packages for v in (p["config"] or {}).get("environmentVariables") or []]
            headers = [[h.get("name"), bool(h.get("isSecret"))] for r in remotes for h in (r["config"] or {}).get("headers") or [] if h.get("name")]
            loose = [p for p in packages if not p["x"] and "@sha256:" not in p["i"]]
            graphs = [p for p in packages if p["resolution_id"]]
            proof = [self.provenance[p["package_version_id"]] for p in packages if p["package_version_id"] in self.provenance]
            destructive = [t for t in tools if (t["annotations"] or {}).get("destructiveHint") is True]
            risky = [t for t in tools if (t["classification"] or {}).get("category") in RISKY_TOOLS]
            names = {t["tool_name"] for t in tools}
            handshake = max((o["observed_tool_count"] for o in observations if o["observed_tool_count"] is not None), default=None)
            flags = {
                "repository": repositories, "github": s["has_github_repository"], "secret_setting": any(e[1] for e in env),
                "secret_header": any(r["declares_secret_header"] for r in remotes), "pinned": packages and not loose, "sbom": i in self.lists,
                "tool_hints": hints, "provenance": any(sum(p[:3]) for p in proof), "destructive_tool": destructive or risky,
                "archived": any(r["a"] for r in repositories), "repository_missing": any(r["l"] == "not_found" for r in repositories)}
            row = {
                "id": s["server_id"], "state": STATES.index(s["state"]), "severity": SEVERITIES[s["severity"]],
                "deployment": DEPLOYMENTS.index(s["deployment_type"]), "status": STATUSES.index(s["registry_status"]),
                "ecosystems": sum(1 << ECOSYSTEMS.index(e) for e in s["ecosystems"]), "day": max(0, (s["published_at"].date() - EPOCH).days),
                "advisories": UNKNOWN if s["advisories"] is None else s["advisories"], "direct": min(255, s["direct_advisories"] or 0),
                "epss": round(float(s["epss"] or 0) * 10000), "kev": s["kev"] or 0,
                "tools": len(names) if names else UNKNOWN if handshake is None else min(handshake, UNKNOWN - 1),
                "endpoint": ENDPOINTS.index(observations[0]["availability_class"]) if observations and observations[0]["availability_class"] in ENDPOINTS else 0,
                "flags": sum(1 << bit for bit, name in enumerate(FLAGS) if flags[name])}
            for key, value in row.items():
                columns[key].append(value)
            text.append(f"{clean(s['title'])}\t{clean(s['description'])}")
            seen = {o["endpoint_id"]: o for o in reversed(observations)}
            shard.append(compact({
                "v": s["version"], "w": s["website_url"], "pub": day(s["published_at"]), "upd": day(s["updated_at"]), "msg": s["status_message"],
                "at": day(s["latest_check_at"]),
                "repo": [compact({**{k: r[k] for k in ("u", "l", "a", "s", "lic")}, "p": day(r["pushed_at"])}) for r in repositories],
                "pk": [compact({"r": p["r"], "i": p["i"], "v": p["v"], "x": p["x"], "pub": day(p["published_at"]), "old": p["is_deprecated"], "yank": p["is_yanked"],
                                "g": [p["node_count"], p["status"], day(p["resolved_at"])] if p["resolution_id"] else None,
                                "pr": self.provenance[p["package_version_id"]][:3] if p["package_version_id"] in self.provenance else None}) for p in packages],
                "env": env, "hd": headers,
                "rm": [compact({"u": r["url"], "t": r["transport_type"], "sec": r["declares_secret_header"], "o": compact({
                    "c": seen[r["endpoint_id"]]["availability_class"], "r": seen[r["endpoint_id"]]["check_result"], "n": seen[r["endpoint_id"]]["observed_tool_count"],
                    "at": day(seen[r["endpoint_id"]]["observed_at"])}) if r["endpoint_id"] in seen else None}) for r in remotes],
                "tl": [compact({"n": t["tool_name"], "d": clean(t["description"])[:420], "src": t["source"], "sc": t["input_schema_state"],
                                "c": (t["classification"] or {}).get("category"), "s": (t["classification"] or {}).get("severity"),
                                "ds": (t["annotations"] or {}).get("destructiveHint") is True}) for t in tools],
                "tat": day(max((t["observed_at"] for t in tools if t["observed_at"]), default=None)),
                "td": sum(1 for t in tools if t["description"]), "fp": fingerprint(tools) if tools else None,
                "h": [[h["tool_name"], h["flag"], h["explanation"], h["matched_text"]] for h in hints],
                "f": self.findings.get(i), "nd": len(self.lists[i]) if i in self.lists else None, "ck": self.check_totals(version_id)}))
            if i in self.lists:
                lists[i % SHARD] = deltas(sorted(self.lists[i]))
            if len(shard) == SHARD or i == len(self.servers) - 1:
                number = i // SHARD
                self.pack(f"servers/{number}", shard)
                if lists:
                    self.pack(f"lists/{number}", lists)
                shard, lists = [], {}
        layout, blob = {}, b""
        for name, values in columns.items():
            blob += b"\0" * (-len(blob) % 4)
            layout[name] = [values.typecode, len(blob)]
            blob += values.tobytes()
        self.layout = layout
        self.pack("columns", blob)
        self.pack("names", "\n".join(s["registry_name"] for s in self.servers))
        self.pack("text", "\n".join(text))
        declared, urls = defaultdict(set), defaultdict(set)
        for version_id, packages in self.packages.items():
            for p in packages:
                declared[f"{p['r']}|{p['i'].lower()}"].add(self.index[version_id])
        for version_id, remotes in self.remotes.items():
            for remote in remotes:
                urls[remote["url"].split("://")[-1].rstrip("/").lower()].add(self.index[version_id])
        self.pack("identify", {"p": sorted(declared), "ps": [sorted(declared[k]) for k in sorted(declared)], "u": sorted(urls), "us": [sorted(urls[k]) for k in sorted(urls)]})

    def check_totals(self, version_id):
        totals = defaultdict(dict)
        for row in self.checks[version_id]:
            totals[row["check_type"]][row["outcome"]] = row["n"]
        return totals

    def meta(self):
        table_rows = {t: self.rows(f"SELECT count(*) AS n FROM {t}")[0]["n"] for t in
                      ("servers", "server_package_declarations", "repositories", "remote_endpoints", "dependency_edges", "dependency_resolutions", "assessment_checks",
                       "security_findings", "evidence_observations", "tool_observations", "cve_observations", "advisory_identifiers")}
        tables = self.rows("SELECT count(*) FILTER (WHERE table_type = 'BASE TABLE') AS tables, count(*) FILTER (WHERE table_type = 'VIEW') AS views "
                           "FROM information_schema.tables WHERE table_schema = 'public'")[0]
        sources = self.rows("SELECT source_key AS key, name, attribution, license, homepage_url AS url FROM data_sources WHERE redistribution <> 'restricted' ORDER BY name")
        outcomes = defaultdict(Counter)
        for row in self.rows("SELECT check_type, outcome, count(*) AS n FROM assessment_checks GROUP BY 1, 2"):
            outcomes[row["check_type"]][row["outcome"]] = row["n"]
        snapshot = max(s["snapshot_observed_at"] for s in self.servers)
        checked = max(s["latest_check_at"] for s in self.servers if s["latest_check_at"])
        (self.out / "meta.json").write_text(json.dumps({
            "version": 1, "servers": len(self.servers), "snapshot": day(snapshot), "checked": day(checked), "epoch": EPOCH.isoformat(), "shard": SHARD,
            "usageShards": USAGE_SHARDS, "columns": self.layout, "states": STATES, "deployments": DEPLOYMENTS, "statuses": STATUSES, "ecosystems": ECOSYSTEMS,
            "endpoints": ENDPOINTS, "flags": FLAGS, "rows": table_rows, "tables": tables, "checks": outcomes, "sources": sources}, indent=1) + "\n")


def version_key(version):
    """Order versions for display only. Range checks were done by OSV, not here."""
    parts = []
    for piece in version.replace("-", ".").replace("+", ".").split("."):
        digits = "".join(c for c in piece if c.isdigit())
        parts.append((1, int(digits), piece) if digits and piece[0].isdigit() else (0, 0, piece))
    return parts


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    connection = psycopg.connect(database_url())
    if args.out.exists():
        if any(args.out.iterdir()) and not (args.out / "meta.json").exists():
            raise SystemExit(f"{args.out} holds other files; choose an empty folder")
        # The folder itself stays, because it can be a Docker mount.
        for child in args.out.iterdir():
            shutil.rmtree(child) if child.is_dir() else child.unlink()
    with connection:
        args.out.mkdir(parents=True, exist_ok=True)
        export = Export(connection, args.out)
        export.load()
        export.advisories()
        export.graphs()
        export.profiles()
        export.meta()
    print(f"{len(export.servers):,} servers, {sum(len(f) for f in export.findings.values()):,} findings, {export.bytes / 1e6:.1f} MB, "
          f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC")


if __name__ == "__main__":
    main()
