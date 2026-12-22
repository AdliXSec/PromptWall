import { AnimatePresence, animate, motion, useMotionValue, useMotionValueEvent, useReducedMotion, useTransform } from "motion/react";
import { useEffect, useId, useRef, useState } from "react";
import { Count, EXPO, IN_OUT, CALM, cx } from "./ui";

const fillY = (v: number, max: number) => (1 - Math.min(1, max > 0 ? v / max : 0)) * 100;

// ----------------------------------------------------------------------------- tile minis

export function MiniBars({ values, delay = 0.4 }: { values: number[]; delay?: number }) {
  const max = Math.max(1, ...values);
  return (
    <span className="flex h-[42px] items-stretch gap-[5px]">
      {values.map((v, i) => (
        <span key={i} className="relative w-[11px] overflow-hidden rounded-[5px] bg-pw-well">
          <motion.span
            className="absolute inset-0 rounded-[5px]"
            style={{ background: i === values.length - 1 ? "var(--pw-primary)" : "var(--pw-c2)" }}
            initial={{ y: "100%" }}
            animate={{ y: `${fillY(v * 0.94, max)}%` }}
            transition={{ duration: 1, ease: EXPO, delay: delay + i * 0.06 }}
          />
        </span>
      ))}
    </span>
  );
}

export function Spark({ values, delay = 0.4 }: { values: number[]; delay?: number }) {
  const id = useId().replace(/:/g, "");
  const pts = values.length > 1 ? values : [0, ...values, 0];
  const lo = Math.min(...pts);
  const hi = Math.max(...pts, lo + 1);
  const step = 76 / (pts.length - 1);
  const xy = pts.map((v, i) => [4 + i * step, 34 - ((v - lo) / (hi - lo)) * 28] as const);
  const line = xy.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");
  const end = xy[xy.length - 1] ?? [80, 20];
  return (
    <svg viewBox="0 0 84 40" className="h-10 w-[84px] overflow-visible">
      <defs>
        <linearGradient id={`${id}g`} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0" style={{ stopColor: "var(--pw-c1)", stopOpacity: 0.28 }} />
          <stop offset="1" style={{ stopColor: "var(--pw-c1)", stopOpacity: 0 }} />
        </linearGradient>
      </defs>
      <motion.path d={`${line} L80 40 L4 40 Z`} fill={`url(#${id}g)`} initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.8, delay: delay + 0.5 }} />
      <motion.path d={line} fill="none" stroke="var(--pw-c1)" strokeWidth={2.2} strokeLinecap="round" strokeLinejoin="round" initial={{ pathLength: 0 }} animate={{ pathLength: 1 }} transition={{ duration: 1.2, ease: IN_OUT, delay }} />
      <motion.circle cx={end[0]} cy={end[1]} r={3.2} fill="var(--pw-float)" stroke="var(--pw-c1)" strokeWidth={2.2} initial={{ scale: 0 }} animate={{ scale: 1 }} transition={{ duration: 0.5, ease: CALM, delay: delay + 1 }} />
    </svg>
  );
}

export function MiniRing({ share, delay = 0.4 }: { share: number; delay?: number }) {
  return (
    <span className="relative h-[46px] w-[46px]">
      <svg viewBox="0 0 44 44" className="h-full w-full -rotate-90">
        <circle cx="22" cy="22" r="17" fill="none" strokeWidth={5} stroke="var(--pw-well)" />
        <motion.circle cx="22" cy="22" r="17" fill="none" strokeWidth={5} stroke="var(--pw-c3)" strokeLinecap="round" initial={{ pathLength: 0 }} animate={{ pathLength: Math.max(0.001, share) }} transition={{ duration: 1.3, ease: IN_OUT, delay }} />
      </svg>
      <b className="absolute inset-0 grid place-items-center text-[11px] font-semibold">
        <Count value={share * 100} format={(n) => `${Math.round(n)}%`} duration={1.3} delay={delay} />
      </b>
    </span>
  );
}

export function Equaliser({ values, delay = 0.4 }: { values: number[]; delay?: number }) {
  const max = Math.max(0.001, ...values);
  return (
    <span className="flex h-[42px] items-stretch gap-[3px]">
      {values.map((v, i) => (
        <span key={i} className="relative w-[5px] overflow-hidden rounded-[3px] bg-pw-well">
          <motion.span
            className="absolute inset-0 rounded-[3px]"
            style={{ background: i === values.length - 1 ? "var(--pw-primary)" : "var(--pw-c2)" }}
            initial={{ y: "100%" }}
            animate={{ y: `${fillY(v, max)}%` }}
            transition={{ duration: 0.9, ease: EXPO, delay: delay + i * 0.04 }}
          />
        </span>
      ))}
    </span>
  );
}

// ----------------------------------------------------------------------------- gauge

const TICKS = 31;
const ARC = "M30 125 A90 90 0 0 1 210 125";
const TICK_LINES = Array.from({ length: TICKS }, (_, i) => {
  const a = Math.PI - (i / (TICKS - 1)) * Math.PI;
  const r1 = 104;
  const r2 = i % 5 === 0 ? 113 : 109;
  return { x1: 120 + r1 * Math.cos(a), y1: 125 - r1 * Math.sin(a), x2: 120 + r2 * Math.cos(a), y2: 125 - r2 * Math.sin(a) };
});

/** One tweened value drives the arc, the knob, the ticks and the figure. */
export function Gauge({ value, label, caption }: { value: number; label: string; caption: string }) {
  const id = useId().replace(/:/g, "");
  const reduce = useReducedMotion();
  const v = useMotionValue(0);
  useEffect(() => {
    if (reduce) {
      v.set(value);
      return;
    }
    const c = animate(v, value, { duration: 1.6, delay: 0.35, ease: IN_OUT });
    return () => c.stop();
  }, [value, reduce, v]);
  const len = useTransform(v, (x) => Math.max(0.001, x / 100));
  // A near-zero arc with round caps renders as a stray dot; hide it until there is a value.
  const arcOpacity = useTransform(v, (x) => (x > 0.5 ? 1 : 0));
  const kx = useTransform(v, (x) => 120 + 90 * Math.cos(Math.PI - (x / 100) * Math.PI));
  const ky = useTransform(v, (x) => 125 - 90 * Math.sin(Math.PI - (x / 100) * Math.PI));
  const txt = useTransform(v, (x) => String(Math.round(x)));
  const [lit, setLit] = useState(-1);
  useMotionValueEvent(v, "change", (x) => {
    const n = x > 0.5 ? Math.round((x / 100) * (TICKS - 1)) : -1;
    setLit((p) => (p === n ? p : n));
  });
  return (
    <div className="relative mx-auto mt-0.5 w-full max-w-[290px]">
      <svg viewBox="0 0 240 136" className="block h-auto w-full overflow-visible" role="img" aria-label={`${label}: ${Math.round(value)} of 100`}>
        <defs>
          <linearGradient id={`${id}g`} x1="0" x2="1" y1="0" y2="0">
            <stop offset="0" style={{ stopColor: "var(--pw-mint)" }} />
            <stop offset=".55" style={{ stopColor: "var(--pw-lemon)" }} />
            <stop offset="1" style={{ stopColor: "var(--pw-coral)" }} />
          </linearGradient>
        </defs>
        {TICK_LINES.map((t, i) => (
          <line key={i} {...t} stroke="currentColor" strokeWidth={2} strokeLinecap="round" style={{ opacity: i <= lit ? 0.85 : 0.16, transition: "opacity .25s" }} />
        ))}
        <path d={ARC} fill="none" stroke="var(--pw-well)" strokeWidth={16} strokeLinecap="round" />
        <motion.path d={ARC} fill="none" stroke={`url(#${id}g)`} strokeWidth={16} strokeLinecap="round" style={{ pathLength: len, opacity: arcOpacity }} />
        <motion.circle r={10} cx={kx} cy={ky} fill="var(--pw-deep)" stroke="currentColor" strokeWidth={3} />
        <motion.circle r={4} cx={kx} cy={ky} fill="currentColor" />
      </svg>
      <div className="absolute inset-x-0 bottom-0 grid justify-items-center gap-0.5">
        <motion.b className="text-[36px] font-semibold leading-none tracking-[-0.035em]">{txt}</motion.b>
        <small className="text-xs text-pw-faint">{caption}</small>
      </div>
    </div>
  );
}

// ----------------------------------------------------------------------------- stacked timeline

export interface TimeBucket {
  label: string;
  detail: string;
  ALLOW: number;
  REDACT: number;
  BLOCK: number;
}

const SERIES: Array<{ key: "ALLOW" | "REDACT" | "BLOCK"; label: string; color: string }> = [
  { key: "ALLOW", label: "Allowed", color: "var(--pw-c2)" },
  { key: "REDACT", label: "Redacted", color: "var(--pw-c5)" },
  { key: "BLOCK", label: "Blocked", color: "var(--pw-c4)" },
];

export function Timeline({ buckets }: { buckets: TimeBucket[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const colsRef = useRef<HTMLDivElement>(null);
  const totals = buckets.map((b) => b.ALLOW + b.REDACT + b.BLOCK);
  const top = Math.max(4, ...totals);
  const step = Math.max(1, Math.ceil(top / 4));
  const max = step * 4;
  const n = buckets.length;
  const shown = hover ?? null;
  const b = shown !== null ? buckets[shown] : null;
  const labelEvery = n > 24 ? 4 : n > 12 ? 3 : 1;

  const pick = (clientX: number) => {
    const box = colsRef.current?.getBoundingClientRect();
    if (!box || !box.width) return null;
    return Math.max(0, Math.min(n - 1, Math.floor(((clientX - box.left) / box.width) * n)));
  };

  return (
    <div className="relative pb-7">
      <div className="relative h-[230px] max-sm:h-[200px]">
        <div className="absolute inset-0 flex flex-col justify-between" aria-hidden="true">
          {Array.from({ length: 5 }, (_, i) => (
            <div key={i} className="relative h-0 pl-9">
              <motion.i className="block origin-left border-t border-dashed border-pw-line2" initial={{ scaleX: 0 }} animate={{ scaleX: 1 }} transition={{ duration: 1.1, ease: EXPO, delay: 0.4 + i * 0.06 }} />
              <span className="absolute -top-2 left-0 w-7 text-right text-[11px] text-pw-faint">{max - i * step}</span>
            </div>
          ))}
        </div>
        <div
          ref={colsRef}
          className="absolute inset-y-0 left-9 right-0 grid"
          style={{ gridTemplateColumns: `repeat(${n}, minmax(0, 1fr))` }}
          onPointerMove={(e) => setHover(pick(e.clientX))}
          onPointerLeave={() => setHover(null)}
          role="img"
          aria-label={`Inspected events over time: ${totals.reduce((a, c) => a + c, 0)} in total, ${buckets.reduce((a, c) => a + c.BLOCK, 0)} blocked.`}
        >
          {buckets.map((bk, i) => {
            const total = totals[i] ?? 0;
            return (
              <div key={bk.label + i} className="relative flex h-full justify-center">
                <span className={cx("relative h-full w-[min(22px,62%)] overflow-hidden rounded-full transition-colors", hover === i && "bg-pw-well")}>
                  <motion.span
                    className="absolute inset-x-0 bottom-0 flex flex-col-reverse overflow-hidden rounded-full"
                    initial={{ height: 0 }}
                    animate={{ height: `${(total / max) * 100}%` }}
                    transition={{ duration: 1, ease: EXPO, delay: 0.45 + i * (0.5 / n) }}
                  >
                    {SERIES.map((s) => {
                      const v = bk[s.key];
                      return v > 0 ? <span key={s.key} style={{ height: `${(v / Math.max(1, total)) * 100}%`, background: s.color }} /> : null;
                    })}
                  </motion.span>
                </span>
                {total === 0 && <span className="absolute bottom-0 h-1.5 w-1.5 rounded-full bg-pw-line2" aria-hidden="true" />}
                {i % labelEvery === 0 && (
                  <span className={cx("absolute -bottom-[24px] whitespace-nowrap text-[11px]", hover === i ? "font-semibold" : "text-pw-faint")}>{bk.label}</span>
                )}
              </div>
            );
          })}
        </div>
        <AnimatePresence>
          {b && shown !== null && (
            <motion.div
              className="tip pointer-events-none absolute top-1 z-[3] min-w-[170px] rounded-xl px-3 py-2.5 text-xs"
              style={{ left: `calc(36px + (100% - 36px) * ${(shown + 0.5) / n})`, translateX: `-${10 + (shown / Math.max(1, n - 1)) * 80}%` }}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.2 }}
            >
              <p className="mb-1.5 font-semibold">{b.detail}</p>
              <dl className="m-0 grid gap-1">
                {SERIES.map((s) => (
                  <div key={s.key} className="flex items-center justify-between gap-4">
                    <dt className="flex items-center gap-1.5 opacity-80">
                      <i className="h-2 w-2 rounded-sm" style={{ background: s.color }} />
                      {s.label}
                    </dt>
                    <dd className="m-0 font-semibold">{b[s.key]}</dd>
                  </div>
                ))}
              </dl>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
      <div className="mt-8 flex flex-wrap gap-4 text-[12px] text-pw-muted">
        {SERIES.map((s) => (
          <span key={s.key} className="flex items-center gap-1.5">
            <i className="h-2.5 w-2.5 rounded-[3px]" style={{ background: s.color }} />
            {s.label}
          </span>
        ))}
      </div>
    </div>
  );
}

// ----------------------------------------------------------------------------- heatmap

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const PARTS = ["00–06", "06–12", "12–18", "18–24"];

export function Heatmap({ grid, unit }: { grid: number[][]; unit: string }) {
  const max = Math.max(0, ...grid.flat());
  const level = (v: number) => (v <= 0 ? 0 : Math.max(1, Math.ceil((v / Math.max(1, max)) * 4)));
  const [hot, setHot] = useState<{ r: number; c: number } | null>(null);
  return (
    <div>
      <div className="mb-3 flex items-center justify-end gap-1 text-[11px] text-pw-faint" aria-hidden="true">
        <span className="mx-[3px]">0</span>
        {[0, 1, 2, 3, 4].map((l) => (
          <i key={l} className="h-3.5 w-3.5 rounded" style={{ background: `var(--pw-heat-${l})` }} />
        ))}
        <span className="mx-[3px]">{max}</span>
      </div>
      <div className="grid grid-cols-[52px_repeat(7,minmax(0,1fr))] items-center gap-[6px]" onPointerLeave={() => setHot(null)} role="img" aria-label={`${unit} by weekday and time of day, last 7 days. Peak cell: ${max}.`}>
        <span />
        {DAYS.map((d) => (
          <span key={d} className="text-center text-[11px] text-pw-faint">
            {d}
          </span>
        ))}
        {grid.map((row, r) => (
          <div key={r} className="contents">
            <span className="whitespace-nowrap font-mono text-[10.5px] text-pw-faint">{PARTS[r]}</span>
            {row.map((v, c) => (
              <span key={c} className="relative h-8 max-md:h-[26px]" onPointerEnter={() => setHot({ r, c })}>
                <motion.i
                  className="block h-full rounded-[10px] max-md:rounded-[7px]"
                  style={{
                    background: `var(--pw-heat-${level(v)})`,
                    boxShadow: hot && hot.r === r && hot.c === c ? "0 0 0 2px var(--pw-float), 0 0 0 3.5px var(--pw-text)" : undefined,
                    transition: "box-shadow .2s",
                  }}
                  initial={{ scale: 0.3, opacity: 0 }}
                  animate={{ scale: 1, opacity: 1 }}
                  transition={{ duration: 0.6, ease: CALM, delay: 0.4 + (r * 7 + c) * 0.022 }}
                />
                {hot && hot.r === r && hot.c === c && (
                  <span className="tip pointer-events-none absolute bottom-[calc(100%+8px)] left-1/2 z-[3] -translate-x-1/2 whitespace-nowrap rounded-[10px] px-[11px] py-[7px] text-xs">
                    <b className="font-semibold">
                      {v} {unit}
                    </b>
                    <span className="block opacity-70">
                      {DAYS[c]}, {PARTS[r]}
                    </span>
                  </span>
                )}
              </span>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}

// ----------------------------------------------------------------------------- donut

const GAP = 1.6;

export function Donut({ parts, centerLabel }: { parts: Array<{ label: string; sub?: string; value: number }>; centerLabel: string }) {
  const total = parts.reduce((a, p) => a + p.value, 0);
  const [focus, setFocus] = useState(-1);
  let acc = 0;
  const segs = parts.map((p) => {
    const s = { start: acc, len: total ? (p.value / total) * 100 : 0 };
    acc += s.len;
    return s;
  });
  const big = parts.reduce((b, p, j) => (p.value > (parts[b]?.value ?? 0) ? j : b), 0);
  const k = focus < 0 ? big : focus;
  const p = parts[k];
  return (
    <div className="grid grid-cols-[minmax(0,1fr)_160px] items-center gap-[18px] max-sm:grid-cols-1">
      <ul className="m-0 grid list-none gap-0.5 p-0">
        {parts.map((part, i) => (
          <li key={part.label}>
            <button
              type="button"
              aria-pressed={focus === i}
              onPointerEnter={() => setFocus(i)}
              onPointerLeave={() => setFocus(-1)}
              onFocus={() => setFocus(i)}
              onBlur={() => setFocus(-1)}
              className={cx("-ml-2 flex w-full items-center gap-[9px] rounded-[10px] px-2 py-1.5 text-left transition-[background-color,opacity] duration-200 hover:bg-pw-well", focus >= 0 && focus !== i && "opacity-40")}
            >
              <i className="h-2.5 w-2.5 flex-none rounded-[3px]" style={{ background: `var(--pw-c${(i % 5) + 1})` }} />
              <span className="min-w-0 flex-1">
                <span className="block text-[12.5px] font-semibold">{part.label}</span>
                {part.sub && <span className="block truncate text-[11.5px] text-pw-faint">{part.sub}</span>}
              </span>
              <b className="text-[12.5px] font-semibold">
                <Count value={part.value} duration={1.1} delay={0.6} />
              </b>
            </button>
          </li>
        ))}
      </ul>
      <div className="relative aspect-square w-[160px] max-sm:row-start-1 max-sm:justify-self-center">
        <svg viewBox="0 0 160 160" className="block h-full w-full overflow-visible" aria-hidden="true">
          <circle cx="80" cy="80" r="62" fill="none" stroke="var(--pw-well)" strokeWidth={20} />
          {segs.map((s, i) => (
            <motion.circle
              key={i}
              cx="80"
              cy="80"
              r="62"
              fill="none"
              strokeWidth={20}
              stroke={`var(--pw-c${(i % 5) + 1})`}
              onPointerEnter={() => setFocus(i)}
              onPointerLeave={() => setFocus(-1)}
              initial={{ pathLength: 0, rotate: -90 }}
              animate={{
                pathLength: Math.max(0, s.len - (parts.length > 1 ? GAP : 0)) / 100,
                rotate: -90 + (s.start + (parts.length > 1 ? GAP / 2 : 0)) * 3.6,
                opacity: focus < 0 || focus === i ? 1 : 0.3,
                scale: focus === i ? 1.05 : 1,
              }}
              transition={{
                pathLength: { duration: 1.1, ease: IN_OUT, delay: 0.5 + i * 0.15 },
                rotate: { duration: 1.1, ease: IN_OUT, delay: 0.5 + i * 0.15 },
                default: { duration: 0.45, ease: CALM },
              }}
              style={{ originX: "50%", originY: "50%" }}
            />
          ))}
        </svg>
        <div className="pointer-events-none absolute inset-0 grid place-content-center text-center">
          <b className="text-[26px] font-semibold leading-[1.1] tracking-[-0.03em]">
            <Count value={p && total ? (p.value / total) * 100 : 0} format={(n) => `${Math.round(n)}%`} duration={0.6} />
          </b>
          <small className="max-w-[100px] truncate text-xs text-pw-faint">{p?.label ?? centerLabel}</small>
        </div>
      </div>
    </div>
  );
}
