import { ArrowRight, Radio, ScanSearch, ShieldAlert } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Donut, Equaliser, Gauge, Heatmap, MiniBars, MiniRing, Spark, Timeline, type TimeBucket } from "../components/Charts";
import { Card, Count, DecisionBadge, EmptyState, ErrorBanner, PageHeader, Segmented, Stat, Tag, CALM, cx } from "../components/ui";
import { api } from "../lib/api";
import { navigate, useAsync } from "../lib/hooks";
import { OWASP_LABELS, ms, pct, timeAgo, truncate } from "../lib/format";
import type { Stats, TelemetryEvent } from "../lib/types";

type Window = "24" | "168";
type Row = { ALLOW: number; REDACT: number; BLOCK: number };

/** UTC hour keys as the backend buckets them ("2026-12-22T03:00"), oldest first. */
function hourKeys(hours: number): string[] {
  const now = Date.now();
  return Array.from({ length: hours }, (_, k) => `${new Date(now - (hours - 1 - k) * 3_600_000).toISOString().slice(0, 13)}:00`);
}

function byHour(stats: Stats | undefined): Map<string, Row> {
  return new Map((stats?.timeline ?? []).map((r) => [r.hour, { ALLOW: r.ALLOW ?? 0, REDACT: r.REDACT ?? 0, BLOCK: r.BLOCK ?? 0 }]));
}

const asDate = (key: string) => new Date(`${key}:00Z`);

function buildBuckets(stats: Stats | undefined, hours: number): TimeBucket[] {
  const map = byHour(stats);
  const keys = hourKeys(hours);
  const size = hours > 24 ? 6 : 1; // 7 days -> 28 six-hour columns
  const out: TimeBucket[] = [];
  for (let i = 0; i < keys.length; i += size) {
    const group = keys.slice(i, i + size);
    const sum: Row = { ALLOW: 0, REDACT: 0, BLOCK: 0 };
    group.forEach((k) => {
      const r = map.get(k);
      if (r) (Object.keys(sum) as Array<keyof Row>).forEach((d) => (sum[d] += r[d]));
    });
    const start = asDate(group[0] ?? "");
    out.push({
      ...sum,
      label: size === 1 ? start.toLocaleTimeString(undefined, { hour: "2-digit" }) : start.toLocaleDateString(undefined, { weekday: "short" }),
      detail:
        size === 1
          ? `${start.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}, ${start.toLocaleDateString(undefined, { day: "numeric", month: "short" })}`
          : `${start.toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short" })}, ${start.toLocaleTimeString(undefined, { hour: "2-digit" })} + 6 h`,
    });
  }
  return out;
}

/** Blocked events by local weekday (Mon..Sun) and quarter of the day. */
function blockedGrid(stats: Stats | undefined): number[][] {
  const grid = Array.from({ length: 4 }, () => Array(7).fill(0) as number[]);
  for (const row of stats?.timeline ?? []) {
    const d = asDate(row.hour);
    const day = (d.getDay() + 6) % 7;
    const part = Math.floor(d.getHours() / 6);
    const r = grid[part];
    if (r) r[day] = (r[day] ?? 0) + (row.BLOCK ?? 0);
  }
  return grid;
}

function pressureNote(score: number, total: number): [string, string] {
  if (total === 0) return ["No traffic yet", "Send prompts through the analysis API or the proxy to see the threat level."];
  if (score >= 45) return ["Under active attack", "A large share of inbound prompts look hostile. Review the audit log and tighten the policy."];
  if (score >= 20) return ["Elevated", "Attack attempts are mixed in with normal traffic. Blocked prompts are in the audit log."];
  return ["Mostly clean traffic", "Inbound prompts score low on average. Keep an eye on the live feed."];
}

export function Overview({ events, subscribe }: { events: TelemetryEvent[]; subscribe: (fn: (e: TelemetryEvent) => void) => () => void }) {
  const [windowHours, setWindowHours] = useState<Window>("24");
  const stats = useAsync(() => api.stats(Number(windowHours)), [windowHours], 30_000);
  const week = useAsync(() => api.stats(168), [], 60_000);

  // Refresh aggregates shortly after live events arrive (debounced).
  const timer = useRef<number>();
  const reloadStats = stats.reload;
  const reloadWeek = week.reload;
  useEffect(
    () =>
      subscribe((e) => {
        if (e.type !== "inspection") return;
        window.clearTimeout(timer.current);
        timer.current = window.setTimeout(() => {
          reloadStats();
          reloadWeek();
        }, 1200);
      }),
    [subscribe, reloadStats, reloadWeek],
  );

  const s = stats.data;
  const hours = Number(windowHours);
  const buckets = useMemo(() => buildBuckets(s, hours), [s, hours]);
  const grid = useMemo(() => blockedGrid(week.data), [week.data]);
  const recent = useMemo(() => {
    const map = byHour(s);
    return hourKeys(Math.min(hours, 6)).map((k) => map.get(k) ?? { ALLOW: 0, REDACT: 0, BLOCK: 0 });
  }, [s, hours]);
  const owasp = useMemo(
    () =>
      Object.entries(s?.owasp ?? {})
        .sort((a, b) => b[1] - a[1])
        .map(([tag, value]) => ({ label: tag, sub: OWASP_LABELS[tag], value })),
    [s],
  );
  const latencies = events.slice(0, 12).map((e) => e.latency_ms ?? 0).reverse();
  const [noteTitle, noteBody] = pressureNote(s?.avg_risk_score ?? 0, s?.inbound_events ?? 0);
  const blockedInWeek = grid.flat().reduce((a, b) => a + b, 0);

  return (
    <>
      <PageHeader
        title="Overview"
        actions={
          <>
            <Segmented<Window>
              label="Time window"
              value={windowHours}
              onChange={setWindowHours}
              options={[
                { value: "24", label: "24 hours" },
                { value: "168", label: "7 days" },
              ]}
            />
            <button type="button" className="btn btn-ink max-sm:hidden" onClick={() => navigate("inspector")}>
              <ScanSearch size={16} aria-hidden="true" />
              Inspect a prompt
            </button>
          </>
        }
      />
      <ErrorBanner error={stats.error} onRetry={stats.reload} />

      <div className="grid grid-cols-12 gap-4 max-sm:gap-3">
        <section aria-label="Key figures" className="col-span-12 grid grid-cols-2 gap-4 max-sm:gap-2.5 xl:grid-cols-4">
          <Stat i={0} tone="sky" label="Events inspected" value={s ? <Count value={s.total_events} delay={0.35} /> : "—"} hint={s ? `${s.inbound_events} prompts · ${s.total_events - s.inbound_events} responses` : undefined}>
            <MiniBars values={recent.map((r) => r.ALLOW + r.REDACT + r.BLOCK)} />
          </Stat>
          <Stat i={1} tone="coral" label="Blocked" value={s ? <Count value={s.decisions.BLOCK} delay={0.35} /> : "—"} hint={s ? `${pct(s.block_rate)} of events` : undefined}>
            <MiniRing share={s?.block_rate ?? 0} />
          </Stat>
          <Stat i={2} tone="lemon" label="PII & secrets redacted" value={s ? <Count value={s.pii_items_redacted} delay={0.35} /> : "—"} hint={s ? `${s.decisions.REDACT} events redacted` : undefined}>
            <Spark values={recent.map((r) => r.REDACT)} />
          </Stat>
          <Stat i={3} tone="mint" label="Engine latency" value={s ? <Count value={s.avg_latency_ms} format={(n) => ms(n)} delay={0.35} /> : "—"} hint={s ? `p95 ${ms(s.p95_latency_ms)}` : undefined}>
            {latencies.length > 2 ? <Equaliser values={latencies} /> : null}
          </Stat>
        </section>

        <Card i={1} tone="deep" className="col-span-12 flex flex-col lg:col-span-5 xl:col-span-4" bodyClassName="flex flex-1 flex-col p-5">
          <h2 className="mb-3 text-[15px] font-semibold">Threat pressure</h2>
          <Gauge value={s?.avg_risk_score ?? 0} label="Average inbound risk" caption="avg. risk score of prompts" />
          <AnimatePresence mode="wait" initial={false}>
            <motion.div key={noteTitle} className="mt-4 grid gap-1" aria-live="polite" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -6 }} transition={{ duration: 0.45, ease: CALM }}>
              <h3 className="text-sm font-semibold">{noteTitle}</h3>
              <p className="text-[12.5px] text-pw-muted">{noteBody}</p>
            </motion.div>
          </AnimatePresence>
          <a href="#/logs" className="mt-auto inline-flex items-center gap-1.5 self-start pt-4 text-[12.5px] font-semibold underline decoration-pw-line2 underline-offset-[3px] hover:decoration-current">
            Review the audit log <ArrowRight size={14} aria-hidden="true" />
          </a>
        </Card>

        <Card i={2} className="col-span-12 lg:col-span-7 xl:col-span-8" title="Verdicts over time" subtitle={hours > 24 ? "Six-hour columns, last 7 days" : "Hourly, last 24 hours"}>
          <Timeline buckets={buckets} />
        </Card>

        <Card i={3} className="col-span-12 lg:col-span-7" title="When attacks arrive" subtitle={`Blocked events by weekday and time of day, last 7 days · ${blockedInWeek} in total`}>
          <Heatmap grid={grid} unit="blocked" />
        </Card>

        <Card i={4} className="col-span-12 lg:col-span-5" title="Threats by OWASP category" subtitle="LLM Top 10 tags on flagged events">
          {owasp.length === 0 ? <EmptyState icon={<ShieldAlert size={22} />} title="No threats in this window" /> : <Donut parts={owasp} centerLabel="of threats" />}
        </Card>

        <Card i={5} className="col-span-12" title="Live feed" subtitle="Streams over /ws/telemetry as requests are inspected" bodyClassName="p-0 pt-3">
          {events.length === 0 ? (
            <EmptyState icon={<Radio size={22} />} title="Waiting for traffic">
              Inspect a prompt, or point an app at <code className="font-mono">/v1/chat/completions</code>.
            </EmptyState>
          ) : (
            <ul className="m-0 list-none p-0 pb-2">
              <AnimatePresence initial={false}>
                {events.slice(0, 12).map((e) => (
                  <motion.li
                    key={`${e.log_id}-${e.timestamp}`}
                    layout
                    initial={{ opacity: 0, x: -12 }}
                    animate={{ opacity: 1, x: 0 }}
                    transition={{ duration: 0.45, ease: CALM }}
                  >
                    <a href={e.log_id ? `#/logs/${e.log_id}` : undefined} className="row-hover flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-pw-line px-5 py-3">
                      <span className="w-14 shrink-0 text-[12px] text-pw-faint">{e.timestamp ? timeAgo(e.timestamp) : ""}</span>
                      {e.verdict && <DecisionBadge decision={e.verdict} />}
                      <span className={cx("w-8 shrink-0 text-right font-semibold tabular-nums", (e.risk_score ?? 0) >= 60 ? "text-pw-bad" : "text-pw-muted")}>{e.risk_score}</span>
                      <Tag>{e.direction === "outbound" ? "Response" : "Prompt"}</Tag>
                      <span className="min-w-0 flex-1 truncate text-[13.5px]">{truncate(e.preview ?? "", 160)}</span>
                      <span className="flex gap-1">
                        {(e.owasp_tags ?? []).map((t) => (
                          <Tag key={t} tone="info" mono>
                            {t}
                          </Tag>
                        ))}
                      </span>
                    </a>
                  </motion.li>
                ))}
              </AnimatePresence>
            </ul>
          )}
        </Card>
      </div>
    </>
  );
}
