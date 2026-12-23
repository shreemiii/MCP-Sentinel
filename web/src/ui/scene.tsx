"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import type { Core } from "@/data/store";
import { colorOf, type Frame, hex, type Label, type Layout, listed, place, type Placed } from "@/lib/layouts";
import { plural, SEVERITIES, splitName, STATE, STATES } from "@/lib/words";

const VERTEX = `#version 300 es
layout(location=0) in vec3 a_from; layout(location=1) in vec3 a_to;
layout(location=2) in vec4 a_was; layout(location=3) in vec4 a_now;
layout(location=4) in vec2 a_info;
uniform float u_move, u_tint, u_tilt, u_spin, u_size, u_height, u_aspect, u_flat, u_boost; uniform vec3 u_shift;
out vec4 v_color; out float v_glow;
void main() {
  float late = a_info.y * 0.45;
  float t = clamp((u_move - late) / 0.55, 0.0, 1.0);
  t = t * t * (3.0 - 2.0 * t);
  vec3 p = mix(a_from, a_to, t);
  p.z += sin(t * 3.14159) * (a_info.y - 0.5) * 0.7;
  float c = cos(u_spin), s = sin(u_spin);
  p.xy = mat2(c, s, -s, c) * p.xy;
  float ct = cos(u_tilt), st = sin(u_tilt);
  p = vec3(p.x, p.y * ct - p.z * st, p.y * st + p.z * ct);
  p.xy *= u_shift.z;
  float depth = 2.6 / (2.6 + p.z * u_shift.z);
  vec2 at = p.xy * depth + u_shift.xy;
  gl_Position = vec4(at.x / u_aspect, at.y, 0.0, 1.0);
  float strong = a_info.x;
  v_glow = strong;
  gl_PointSize = max(1.4, u_size * u_shift.z * u_height * 0.5 * depth * (1.0 + strong * (u_flat > 0.5 ? 0.9 : 2.6)));
  if (a_now.a > 0.95) gl_PointSize *= u_boost;
  v_color = mix(a_was, a_now, clamp(u_tint * 1.6 - a_info.y * 0.6, 0.0, 1.0));
  v_color.a *= mix(0.55 + 0.45 * depth * depth * depth, 1.0, u_flat);
}`;
const FRAGMENT = `#version 300 es
precision mediump float; in vec4 v_color; in float v_glow; out vec4 color;
void main() {
  float d = length(gl_PointCoord - 0.5) * 2.0;
  float core = 1.0 - smoothstep(0.72, 1.0, d * (1.0 + v_glow * 0.9));
  float halo = v_glow * 0.42 * pow(max(0.0, 1.0 - d), 2.0);
  float a = clamp(core + halo, 0.0, 1.0) * v_color.a;
  if (a < 0.01) discard;
  color = vec4(v_color.rgb * a, a);
}`;

type Props = {
  core: Core;
  layout: Layout;
  /** Servers to light up. Everything else dims. */
  lit?: ReadonlyMap<number, string>;
  /** Space for the flat layouts, as shares of the canvas: left, right, top, bottom. */
  inset?: [number, number, number, number];
  /** Center (in world units) and scale of the tilted rings. */
  rings?: { x: number; y: number; scale: number };
  onPick?: (server: number) => void;
  onLabel?: (key: string) => void;
  label: string;
};
type Tip = { x: number; y: number; server: number; flip: boolean };

const still = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

export function Scene({ core, layout, lit, inset = [0.02, 0.02, 0.02, 0.02], rings = { x: 0, y: 0, scale: 1 }, onPick, onLabel, label }: Props) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const rows = useMemo(() => listed(core), [core]);
  const [labels, setLabels] = useState<(Label & { left: number; up: number })[]>([]);
  const [tip, setTip] = useState<Tip | null>(null);
  const [broken, setBroken] = useState(false);
  const api = useRef<{ go: (layout: Layout) => void; paint: (lit?: ReadonlyMap<number, string>) => void; near: (x: number, y: number) => number } | null>(null);
  const [insetLeft, insetRight, insetTop, insetBottom] = inset;
  const { x: ringX, y: ringY, scale: ringScale } = rings;
  const wanted = useRef({ layout, lit });

  useEffect(() => {
    wanted.current = { layout, lit };
  });

  useEffect(() => {
    const element = canvas.current!;
    const gl = element.getContext("webgl2", { antialias: true, premultipliedAlpha: true, alpha: true });
    if (!gl) {
      queueMicrotask(() => setBroken(true));
      return;
    }
    const compile = (type: number, source: string) => {
      const shader = gl.createShader(type)!;
      gl.shaderSource(shader, source);
      gl.compileShader(shader);
      return shader;
    };
    const program = gl.createProgram();
    const shaders = [compile(gl.VERTEX_SHADER, VERTEX), compile(gl.FRAGMENT_SHADER, FRAGMENT)];
    shaders.forEach((shader) => gl.attachShader(program, shader));
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
      queueMicrotask(() => setBroken(true));
      return;
    }
    gl.useProgram(program);
    const uniform = Object.fromEntries(["move", "tint", "tilt", "spin", "size", "height", "aspect", "flat", "boost", "shift"].map((name) => [name, gl.getUniformLocation(program, `u_${name}`)]));
    const count = rows.length;
    const buffers = Array.from({ length: 5 }, () => gl.createBuffer());
    const bind = (slot: number, size: number, type: number, normal: boolean, data: AllowSharedBufferSource) => {
      gl.bindBuffer(gl.ARRAY_BUFFER, buffers[slot]);
      gl.bufferData(gl.ARRAY_BUFFER, data, gl.DYNAMIC_DRAW);
      gl.enableVertexAttribArray(slot);
      gl.vertexAttribPointer(slot, size, type, normal, 0, 0);
    };
    const info = new Float32Array(count * 2);
    for (let at = 0; at < count; at++) {
      const i = rows[at];
      info[at * 2] = core.state[i] === STATE.found ? (core.kev[i] ? 1 : core.severity[i] === 4 ? 0.75 : 0.12) : 0;
      info[at * 2 + 1] = ((at * 2654435761) >>> 0) / 4294967296;
    }
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);

    let aspect = 1;
    let placed: Placed = { positions: new Float32Array(count * 3), labels: [], size: 0.006, flat: false };
    let from = placed.positions;
    let was = new Uint8Array(count * 4);
    let now = new Uint8Array(count * 4);
    let current: Layout = "rings";
    let move = 1;
    let tint = 1;
    let size = 0.006;
    let spin = 0;
    let tilt = 0;
    let shift = [0, 0, 1];
    let boost = 1;
    let settled = false;
    let frame = 0;
    let last = 0;
    let visible = true;
    const calm = still();

    const goal = () => (placed.flat ? { tilt: 0, shift: [0, 0, 1] } : { tilt: 1.04, shift: [ringX * aspect, ringY, Math.min(ringScale, aspect * 1.45)] });
    const box = (): Frame => ({ left: aspect * (2 * insetLeft - 1), right: aspect * (1 - 2 * insetRight), top: 1 - 2 * insetTop, bottom: 2 * insetBottom - 1 });
    const ease = (t: number) => t * t * (3 - 2 * t);
    const blend = (at: number) => ease(Math.min(1, Math.max(0, (move - info[at * 2 + 1] * 0.45) / 0.55)));

    const showLabels = () => setLabels(placed.labels.map((item) => ({ ...item, left: (item.x / aspect + 1) * 50, up: (1 - item.y) * 50 })));
    const go = (next: Layout, instant = false) => {
      const mixed = new Float32Array(count * 3);
      for (let at = 0; at < count; at++) {
        const t = blend(at);
        for (let axis = 0; axis < 3; axis++) mixed[at * 3 + axis] = from[at * 3 + axis] * (1 - t) + placed.positions[at * 3 + axis] * t;
      }
      from = mixed;
      placed = place(core, rows, next, box());
      current = next;
      const skip = instant || calm || !visible;
      move = skip ? 1 : 0;
      if (skip) {
        const target = goal();
        tilt = target.tilt;
        shift = target.shift;
        size = placed.size;
        if (placed.flat) spin = 0;
      }
      bind(0, 3, gl.FLOAT, false, from);
      bind(1, 3, gl.FLOAT, false, placed.positions);
      setTip(null);
      setLabels([]);
      settled = false;
      wake();
    };
    const paint = (next?: ReadonlyMap<number, string>, instant = false) => {
      was = now;
      // A handful of lit dots would be lost among 48,000, so they grow.
      boost = next ? Math.min(3.4, Math.max(1, Math.sqrt(5000 / Math.max(1, next.size)))) : 1;
      now = new Uint8Array(count * 4);
      for (let at = 0; at < count; at++) {
        const i = rows[at];
        const chosen = next?.get(i);
        const [r, g, b] = hex(chosen ?? colorOf(core, i));
        const quiet = core.state[i] === STATE.found ? 255 : core.state[i] === STATE.clear ? 235 : 215;
        now.set([r, g, b, next ? (chosen ? 255 : 34) : quiet], at * 4);
      }
      tint = instant || calm || !visible ? 1 : 0;
      bind(2, 4, gl.UNSIGNED_BYTE, true, was);
      bind(3, 4, gl.UNSIGNED_BYTE, true, now);
      wake();
    };
    const near = (x: number, y: number) => {
      const wx = (x * 2 - 1) * aspect;
      const wy = 1 - y * 2;
      const [cs, sn, ct, st] = [Math.cos(spin), Math.sin(spin), Math.cos(tilt), Math.sin(tilt)];
      let best = -1;
      let closest = 0.0011;
      for (let at = 0; at < count; at++) {
        if (now[at * 4 + 3] < 60) continue;
        const px = placed.positions[at * 3];
        const py = placed.positions[at * 3 + 1];
        const pz = placed.positions[at * 3 + 2];
        const rx = cs * px - sn * py;
        const ry = sn * px + cs * py;
        const depth = 2.6 / (2.6 + (ry * st + pz * ct) * shift[2]);
        const dx = rx * shift[2] * depth + shift[0] - wx;
        const dy = (ry * ct - pz * st) * shift[2] * depth + shift[1] - wy;
        const distance = dx * dx + dy * dy;
        if (distance < closest) {
          closest = distance;
          best = rows[at];
        }
      }
      return move < 1 ? -1 : best;
    };

    const draw = (time: number) => {
      frame = 0;
      const step = Math.min(0.05, last ? (time - last) / 1000 : 0.016);
      last = time;
      const target = goal();
      const pull = 1 - Math.exp(-step * 4.2);
      move = Math.min(1, move + step / 1.7);
      tint = Math.min(1, tint + step / 0.7);
      size += (placed.size - size) * pull;
      tilt += (target.tilt - tilt) * pull;
      shift = shift.map((value, axis) => value + (target.shift[axis] - value) * pull);
      if (placed.flat) {
        const rest = Math.round(spin / (2 * Math.PI)) * 2 * Math.PI;
        spin += (rest - spin) * pull;
      } else if (!calm) spin += step * 0.035;
      gl.viewport(0, 0, element.width, element.height);
      gl.clearColor(0, 0, 0, 0);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.uniform1f(uniform.move, move);
      gl.uniform1f(uniform.tint, tint);
      gl.uniform1f(uniform.tilt, tilt);
      gl.uniform1f(uniform.spin, spin);
      gl.uniform1f(uniform.size, size);
      gl.uniform1f(uniform.height, element.height);
      gl.uniform1f(uniform.aspect, aspect);
      gl.uniform1f(uniform.flat, placed.flat ? 1 : 0);
      gl.uniform1f(uniform.boost, boost);
      gl.uniform3f(uniform.shift, shift[0], shift[1], shift[2]);
      gl.drawArrays(gl.POINTS, 0, count);
      if (move === 1 && !settled) {
        settled = true;
        showLabels();
      }
      const moving = move < 1 || tint < 1 || Math.abs(target.tilt - tilt) > 0.001 || Math.abs(target.shift[2] - shift[2]) > 0.001 || Math.abs(placed.size - size) > 1e-5;
      if (visible && (moving || (!placed.flat && !calm))) wake();
      else last = 0;
    };
    const wake = () => {
      if (!frame) frame = requestAnimationFrame(draw);
    };
    const resize = () => {
      const bounds = element.getBoundingClientRect();
      if (!bounds.width || !bounds.height) return;
      const ratio = Math.min(2, window.devicePixelRatio || 1);
      element.width = Math.round(bounds.width * ratio);
      element.height = Math.round(bounds.height * ratio);
      aspect = bounds.width / bounds.height;
      go(current, true);
    };

    bind(4, 2, gl.FLOAT, false, info);
    current = wanted.current.layout;
    paint(wanted.current.lit, true);
    resize();
    const watcher = new ResizeObserver(resize);
    watcher.observe(element);
    const seen = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting;
      if (visible) wake();
    });
    seen.observe(element);
    api.current = { go: (next) => {
        if (next !== current) go(next);
      }, paint, near };
    return () => {
      cancelAnimationFrame(frame);
      watcher.disconnect();
      seen.disconnect();
      buffers.forEach((buffer) => gl.deleteBuffer(buffer));
      shaders.forEach((shader) => gl.deleteShader(shader));
      gl.deleteProgram(program);
      api.current = null;
    };
  }, [core, rows, insetLeft, insetRight, insetTop, insetBottom, ringX, ringY, ringScale]);

  useEffect(() => {
    api.current?.go(layout);
  }, [layout]);
  const first = useRef(true);
  useEffect(() => {
    if (first.current) first.current = false;
    else api.current?.paint(lit);
  }, [lit]);

  const point = useCallback((event: React.PointerEvent | React.MouseEvent) => {
    const bounds = canvas.current!.getBoundingClientRect();
    const x = event.clientX - bounds.left;
    const y = event.clientY - bounds.top;
    const server = api.current?.near(x / bounds.width, y / bounds.height) ?? -1;
    return server < 0 ? null : { x, y, server, flip: x > bounds.width - 280 };
  }, []);

  const name = tip ? splitName(core.names[tip.server]) : null;
  return (
    <div className="scene">
      <canvas
        ref={canvas}
        role="img"
        aria-label={label}
        style={{ cursor: tip ? "pointer" : "default" }}
        onPointerMove={(event) => event.pointerType === "mouse" && setTip(point(event))}
        onPointerLeave={() => setTip(null)}
        onClick={(event) => {
          const hit = point(event);
          if (hit) onPick?.(hit.server);
        }}
      />
      {broken ? <p className="scene-note">This browser cannot draw the live picture. Every number is also in the dashboard.</p> : null}
      {labels.map((item) =>
        onLabel ? (
          <button key={item.key} type="button" className="scene-label" style={{ left: `${item.left}%`, top: `${item.up}%` }} onClick={() => onLabel(item.key)}>
            <strong>{item.title}</strong>
            <span>{item.value}</span>
          </button>
        ) : (
          <span key={item.key} className="scene-label" style={{ left: `${item.left}%`, top: `${item.up}%` }}>
            <strong>{item.title}</strong>
            <span>{item.value}</span>
          </span>
        ),
      )}
      {tip && name ? (
        <div className="scene-tip" style={{ left: tip.x, top: tip.y }} data-flip={tip.flip ? "" : undefined}>
          <strong>{name.title}</strong>
          <span>by {name.owner}</span>
          <span className="scene-tip-state">
            <i style={{ background: colorOf(core, tip.server) }} />
            {core.state[tip.server] === STATE.found
              ? `${plural(core.advisories[tip.server], "known vulnerability", "known vulnerabilities")}, ${SEVERITIES[core.severity[tip.server]].label.toLowerCase()} at worst`
              : STATES[core.state[tip.server]].label}
          </span>
        </div>
      ) : null}
    </div>
  );
}
