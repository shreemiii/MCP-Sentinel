import type { Core } from "@/data/store";
import { DEPLOYMENTS, monthLabel, num, percent, SEVERITIES, STATE, STATES } from "@/lib/words";

/** Where every server stands in the scene. One dot is one server that is still listed. */
export type Layout = "rings" | "state" | "growth" | "runs" | "disc";
export type Label = { x: number; y: number; title: string; value: string; key: string };
export type Placed = { positions: Float32Array; labels: Label[]; size: number; flat: boolean };

/** World units: the view is 2 high and 2 x aspect wide, with (0, 0) in the middle. */
export type Frame = { left: number; right: number; top: number; bottom: number };

const GOLDEN = Math.PI * (3 - Math.sqrt(5));

export function listed(core: Core): Uint32Array {
  const rows: number[] = [];
  for (let i = 0; i < core.n; i++) if (core.status[i] !== 2) rows.push(i);
  // The worst are drawn last, so they lie on top.
  return Uint32Array.from(rows.sort((a, b) => rank(core, a) - rank(core, b) || a - b));
}

const rank = (core: Core, i: number) => (core.state[i] === STATE.found ? 10 + core.severity[i] + core.kev[i] * 5 : core.state[i] === STATE.clear ? 2 : core.state[i] === STATE.blocked ? 1 : 0);

export function hex(color: string): [number, number, number] {
  const value = parseInt(color.slice(1), 16);
  return [value >> 16, (value >> 8) & 255, value & 255];
}

export function colorOf(core: Core, i: number): string {
  return core.state[i] === STATE.found ? SEVERITIES[core.severity[i]].color : STATES[core.state[i]].color;
}

export function place(core: Core, rows: Uint32Array, layout: Layout, frame: Frame): Placed {
  if (layout === "growth") return growth(core, rows, frame);
  if (layout === "state") return groups(core, rows, frame, STATES.slice(0, 4).map((state, s) => ({ key: state.key, title: state.label, has: (i: number) => core.state[i] === s })));
  if (layout === "runs") return groups(core, rows, frame, DEPLOYMENTS.map((kind, d) => ({ key: kind.key, title: kind.label, has: (i: number) => core.deployment[i] === d })));
  const positions = new Float32Array(rows.length * 3);
  // Oldest in the middle, newest at the rim, like the rings of a tree.
  const byAge = Uint32Array.from(rows.keys()).sort((a, b) => core.day[rows[a]] - core.day[rows[b]] || rows[a] - rows[b]);
  const flat = layout === "disc";
  const width = frame.right - frame.left;
  const height = frame.top - frame.bottom;
  const outer = flat ? Math.min(width, height) / 2 : 1;
  byAge.forEach((at, order) => {
    const share = Math.sqrt((order + 0.5) / rows.length);
    const angle = order * GOLDEN;
    const lift = flat ? 0 : (((order * 7919) % 1000) / 1000 - 0.5) * 0.05 * (1.15 - share);
    positions[at * 3] = Math.cos(angle) * share * outer + (flat ? (frame.left + frame.right) / 2 : 0);
    positions[at * 3 + 1] = Math.sin(angle) * share * outer + (flat ? (frame.top + frame.bottom) / 2 : 0);
    positions[at * 3 + 2] = lift;
  });
  return { positions, labels: [], size: flat ? (outer / Math.sqrt(rows.length)) * 1.5 : 0.0046, flat };
}

type Group = { key: string; title: string; has: (server: number) => boolean };

function groups(core: Core, rows: Uint32Array, frame: Frame, list: Group[]): Placed {
  const members = list.map((group) => Array.from(rows.keys()).filter((at) => group.has(rows[at])).reverse());
  const width = frame.right - frame.left;
  const height = frame.top - frame.bottom - 0.17;
  const tall = width < 1.3;
  const roots = members.map((m) => Math.sqrt(m.length));
  const columns = tall ? 2 : list.length;
  const lines = Math.ceil(list.length / columns);
  const gap = tall ? 0.1 : 0.16;
  // Discs share one scale, so their areas can be compared.
  const across = Math.max(...Array.from({ length: lines }, (_, line) => roots.slice(line * columns, (line + 1) * columns).reduce((sum, r) => sum + r * 2, 0)));
  const down = Array.from({ length: lines }, (_, line) => Math.max(...roots.slice(line * columns, (line + 1) * columns)) * 2).reduce((sum, d) => sum + d, 0);
  const scale = Math.min((width - gap * (columns + 1)) / across, (height - (lines - 1) * 0.2) / down);
  const positions = new Float32Array(rows.length * 3);
  const labels: Label[] = [];
  let top = frame.top - Math.max(0, height - down * scale - (lines - 1) * 0.2) / 2;
  for (let line = 0; line < lines; line++) {
    const from = line * columns;
    const line_ = roots.slice(from, from + columns);
    const tallest = Math.max(...line_) * scale;
    const least = 0.3;
    const widths = line_.map((r) => Math.max(least, r * 2 * scale));
    const free = width - widths.reduce((sum, w) => sum + w, 0);
    const space = Math.max(0, free) / (line_.length + 1);
    let x = frame.left + space;
    line_.forEach((root, offset) => {
      const g = from + offset;
      const cx = x + widths[offset] / 2;
      const cy = top - tallest;
      members[g].forEach((at, order) => {
        const radius = Math.sqrt(order + 0.5) * scale;
        positions[at * 3] = cx + Math.cos(order * GOLDEN) * radius;
        positions[at * 3 + 1] = cy + Math.sin(order * GOLDEN) * radius;
      });
      labels.push({ key: list[g].key, title: list[g].title, value: `${num(members[g].length)} · ${percent(members[g].length, rows.length)}`, x: cx, y: cy - Math.max(root * scale, tallest) - 0.05 });
      x += widths[offset] + space;
    });
    top -= tallest * 2 + 0.2;
  }
  return { positions, labels, size: scale * 1.55, flat: true };
}

function growth(core: Core, rows: Uint32Array, frame: Frame): Placed {
  const start = new Date(`${core.meta.epoch}T00:00:00Z`);
  const monthOf = (day: number) => {
    const date = new Date(start.getTime() + day * 86_400_000);
    return (date.getUTCFullYear() - start.getUTCFullYear()) * 12 + date.getUTCMonth() - start.getUTCMonth();
  };
  const cache = new Map<number, number>();
  const months: number[][] = [];
  for (let at = rows.length - 1; at >= 0; at--) {
    const day = core.day[rows[at]];
    let month = cache.get(day);
    if (month === undefined) cache.set(day, (month = monthOf(day)));
    (months[month] ??= []).push(at);
  }
  const count = months.length;
  const width = frame.right - frame.left;
  const height = frame.top - frame.bottom - 0.16;
  const slot = width / count;
  const most = Math.max(...months.map((m) => m?.length ?? 0));
  const step = Math.sqrt((slot * 0.8 * height) / most);
  const perRow = Math.max(3, Math.floor((slot * 0.8) / step));
  const pitch = Math.min(step, height / Math.ceil(most / perRow));
  const positions = new Float32Array(rows.length * 3);
  const base = frame.bottom + 0.16;
  const labels: Label[] = [];
  const every = width < 1.4 ? 3 : 1;
  for (let month = 0; month < count; month++) {
    const list = months[month] ?? [];
    const middle = frame.left + slot * (month + 0.5);
    list.forEach((at, order) => {
      positions[at * 3] = middle + ((order % perRow) - (perRow - 1) / 2) * pitch;
      positions[at * 3 + 1] = base + (Math.floor(order / perRow) + 0.5) * pitch;
    });
    if ((count - 1 - month) % every === 0) labels.push({ key: String(month), title: monthLabel(core.meta.epoch, month), value: num(list.length), x: middle, y: base - 0.03 });
  }
  return { positions, labels, size: pitch * 0.92, flat: true };
}
