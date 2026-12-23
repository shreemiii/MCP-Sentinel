/** The words and colors the whole site uses for each state. */

export const STATE = {
  found: 0,
  clear: 1,
  blocked: 2,
  noPackage: 3,
  none: 4,
} as const;

export const STATES = [
  { key: "found", label: "Known vulnerabilities", short: "Vulnerable", color: "#f3604f", help: "At least one known vulnerability is recorded in the server's package or in a package it installs." },
  { key: "clear", label: "Checked, none known", short: "None known", color: "#3cb089", help: "The lookups finished and found no known vulnerability. This is not proof of safety." },
  { key: "blocked", label: "Check could not finish", short: "Unfinished", color: "#a184dc", help: "A package has no exact version, or its type (Docker image, MCPB file) has no vulnerability database." },
  { key: "nopackage", label: "Hosted, nothing to check", short: "Hosted", color: "#c08d28", help: "The server runs on someone else's computer. It declares no package, so there is nothing to look up." },
  { key: "none", label: "Not checked", short: "Not checked", color: "#7d5662", help: "No lookup was recorded. In this data these are the servers deleted from the registry." },
] as const;

export const SEVERITIES = [
  { label: "Unrated", color: "#cbb0a6" },
  { label: "Low", color: "#ffd9c4" },
  { label: "Moderate", color: "#ffb08e" },
  { label: "High", color: "#ff7a5c" },
  { label: "Critical", color: "#ff3d4a" },
] as const;

export const DEPLOYMENTS = [
  { key: "package", label: "Runs on your machine", help: "Installed as a package" },
  { key: "hosted", label: "Hosted elsewhere", help: "Reached over the internet" },
  { key: "both", label: "Both", help: "Offers a package and a hosted address" },
  { key: "neither", label: "Neither declared", help: "The record names no package and no address" },
] as const;

export const ECOSYSTEMS = [
  { key: "npm", label: "npm" },
  { key: "pypi", label: "PyPI" },
  { key: "mcpb", label: "MCPB file" },
  { key: "oci", label: "Docker image" },
  { key: "nuget", label: "NuGet" },
  { key: "cargo", label: "Cargo" },
] as const;

export const ENDPOINTS = [
  { key: "", label: "Not observed" },
  { key: "answers", label: "Answered" },
  { key: "gated", label: "Asked for a login" },
  { key: "down", label: "Did not answer" },
  { key: "unknown", label: "Unclear" },
] as const;

export const ecosystemLabel = (key: string) => ECOSYSTEMS.find((item) => item.key === key)?.label ?? key;

const whole = new Intl.NumberFormat("en-US");
export const num = (value: number) => whole.format(value);
export const plural = (count: number, one: string, many = `${one}s`) => `${num(count)} ${count === 1 ? one : many}`;

/** A share in words that never rounds a real value to 0% or 100%. */
export function percent(part: number, total: number): string {
  if (!total || !part) return "0%";
  const value = (100 * part) / total;
  if (value < 1) return value < 0.1 ? "<0.1%" : `${value.toFixed(1)}%`;
  if (value > 99 && part < total) return `${Math.min(99.9, value).toFixed(1)}%`;
  return `${Math.round(value)}%`;
}

const longDate = new Intl.DateTimeFormat("en-US", { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" });
const shortDate = new Intl.DateTimeFormat("en-US", { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
export const longDay = (iso: string) => longDate.format(new Date(`${iso}T00:00:00Z`));
export const shortDay = (iso: string) => shortDate.format(new Date(`${iso}T00:00:00Z`));

/** "io.github.oraios/serena" reads as serena, by oraios. */
export function splitName(name: string): { title: string; owner: string } {
  const cut = name.indexOf("/");
  const space = cut < 0 ? "" : name.slice(0, cut);
  const owner = /^(io|com)\.github\./.test(space) ? space.replace(/^(io|com)\.github\./, "") : space.split(".").reverse().join(".");
  return { title: name.slice(cut + 1), owner };
}

export const serverHref = (name: string) => `/server/?name=${encodeURIComponent(name)}`;
export const packageHref = (key: string) => `/blast-radius/?package=${encodeURIComponent(key.replace("|", ":"))}`;

const day = 86_400_000;
export const dayToDate = (epoch: string, offset: number) => new Date(Date.parse(`${epoch}T00:00:00Z`) + offset * day);
export const monthIndex = (epoch: string, offset: number) => {
  const start = new Date(`${epoch}T00:00:00Z`);
  const date = dayToDate(epoch, offset);
  return (date.getUTCFullYear() - start.getUTCFullYear()) * 12 + date.getUTCMonth() - start.getUTCMonth();
};
export const monthLabel = (epoch: string, month: number, long = false) => {
  const start = new Date(`${epoch}T00:00:00Z`);
  return new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth() + month, 1)).toLocaleDateString("en-US", {
    month: long ? "long" : "short",
    year: long ? "numeric" : undefined,
    timeZone: "UTC",
  });
};
