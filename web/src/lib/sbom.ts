const PURL: Record<string, string> = { npm: "npm", pypi: "pypi", nuget: "nuget", cargo: "cargo", go: "golang", maven: "maven" };

export function purl(ecosystem: string, name: string, version: string): string {
  const kind = PURL[ecosystem] ?? ecosystem;
  const plain = kind === "pypi" ? name.toLowerCase().replaceAll("_", "-") : name;
  return `pkg:${kind}/${plain.split("/").map(encodeURIComponent).join("/")}@${encodeURIComponent(version)}`;
}

/** CycloneDX 1.5, the format security tools import. */
export function sbom(server: string, version: string, checked: string, dependencies: string[]) {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    version: 1,
    metadata: {
      timestamp: `${checked}T00:00:00Z`,
      component: { type: "application", "bom-ref": server, name: server, version },
      properties: [
        { name: "mcp-sentinel:source", value: "deps.dev (Google Open Source Insights)" },
        { name: "mcp-sentinel:scope", value: "What a fresh install would bring in on the lookup date, not what is installed anywhere" },
      ],
    },
    components: dependencies.map((entry) => {
      const [ecosystem, name, number] = entry.split("|");
      const ref = purl(ecosystem, name, number);
      return { type: "library", "bom-ref": ref, name, version: number, purl: ref };
    }),
  };
}

export function download(name: string, content: string, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Text that starts like a formula runs as one in a spreadsheet, so it gets a leading quote. */
export const csv = (rows: (string | number)[][]) =>
  rows.map((row) => row.map((cell) => {
    const value = String(cell);
    const safe = typeof cell === "string" && /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
    return /[",\n]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
  }).join(",")).join("\n");
