import type { Findings } from "@/data/store";

export type Upgrade = { pkg: number; servers: number; clears: number; findings: number };

/**
 * One row per server and vulnerable package. A server is cleared when every package that affects it has been upgraded,
 * so the order of upgrades matters. Findings without a published fix can never be cleared.
 */
export class Planner {
  readonly servers: number[];
  private readonly packagesOf = new Map<number, Set<number>>();
  private readonly serversOf = new Map<number, Set<number>>();
  private readonly findingsOf = new Map<number, number>();
  private readonly stuck = new Set<number>();
  /** Packages where at least one finding has no published fix, with the servers it affects. */
  private readonly unfixed = new Map<number, Set<number>>();

  constructor(findings: Findings, include: (server: number) => boolean) {
    for (let i = 0; i < findings.server.length; i++) {
      const server = findings.server[i];
      if (!include(server)) continue;
      const pkg = findings.pkg[i];
      add(this.packagesOf, server, pkg);
      add(this.serversOf, pkg, server);
      this.findingsOf.set(pkg, (this.findingsOf.get(pkg) ?? 0) + 1);
      if (!findings.fixable[i]) {
        this.stuck.add(server);
        add(this.unfixed, pkg, server);
      }
    }
    this.servers = [...this.packagesOf.keys()];
  }

  get withoutFix() {
    return this.stuck.size;
  }

  affected(pkg: number) {
    return this.serversOf.get(pkg)?.size ?? 0;
  }

  /** Servers that still have a finding after these upgrades. */
  remaining(done: ReadonlySet<number>): number {
    let left = 0;
    for (const server of this.servers) if (!this.isClear(server, done)) left++;
    return left;
  }

  isClear(server: number, done: ReadonlySet<number>): boolean {
    if (this.stuck.has(server)) return false;
    for (const pkg of this.packagesOf.get(server) ?? []) if (!done.has(pkg)) return false;
    return true;
  }

  /** What each remaining upgrade would clear next, best first. */
  next(done: ReadonlySet<number>, limit = 12): Upgrade[] {
    const clears = new Map<number, number>();
    for (const server of this.servers) {
      if (this.stuck.has(server)) continue;
      let only = -1;
      for (const pkg of this.packagesOf.get(server)!) {
        if (done.has(pkg)) continue;
        if (only >= 0) {
          only = -2;
          break;
        }
        only = pkg;
      }
      if (only >= 0) clears.set(only, (clears.get(only) ?? 0) + 1);
    }
    const rows: Upgrade[] = [];
    for (const [pkg, servers] of this.serversOf) {
      if (done.has(pkg) || (this.unfixed.get(pkg)?.size ?? 0) === servers.size) continue;
      rows.push({ pkg, servers: servers.size, clears: clears.get(pkg) ?? 0, findings: this.findingsOf.get(pkg) ?? 0 });
    }
    return rows.sort((a, b) => b.clears - a.clears || b.servers - a.servers || a.pkg - b.pkg).slice(0, limit);
  }

  /** Greedy plan: take the best next upgrade each time. */
  plan(steps: number, start: Iterable<number> = []): { pkg: number; clears: number; remaining: number }[] {
    const done = new Set(start);
    const out: { pkg: number; clears: number; remaining: number }[] = [];
    let left = this.remaining(done);
    for (let step = 0; step < steps; step++) {
      const best = this.next(done, 1)[0];
      if (!best) break;
      done.add(best.pkg);
      const remaining = this.remaining(done);
      out.push({ pkg: best.pkg, clears: left - remaining, remaining });
      left = remaining;
    }
    return out;
  }
}

function add(map: Map<number, Set<number>>, key: number, value: number) {
  const set = map.get(key);
  if (set) set.add(value);
  else map.set(key, new Set([value]));
}
