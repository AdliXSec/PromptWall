import { BrainCircuit, ChevronLeft, ChevronRight, RefreshCw, ScrollText, Search, Trash2 } from "lucide-react";
import { motion } from "motion/react";
import { useEffect, useState } from "react";
import {
  HiddenLayers,
  LearnPatternForm,
  MemoryMatches,
  OwaspTags,
  PiiFindings,
  Reasons,
  RulesTable,
  ScoreBreakdownView,
  SectionTitle,
  Timings,
} from "../components/Evidence";
import { Button, CALM, Card, DecisionBadge, EmptyState, ErrorBanner, Mono, PageHeader, Segmented, SeverityText, Sheet, Spinner, Tag, cx, inputClass, useChangeRefused, useToast } from "../components/ui";
import { api } from "../lib/api";
import { navigate, useAsync } from "../lib/hooks";
import { formatTime, ms, pct, truncate } from "../lib/format";
import type { LogDetail, MatchedRule } from "../lib/types";

const PAGE_SIZE = 25;
type VerdictFilter = "" | "ALLOW" | "REDACT" | "BLOCK";
type DirFilter = "" | "inbound" | "outbound";

export function Logs({ selectedId }: { selectedId: number | null }) {
  const toast = useToast();
  const [decision, setDecision] = useState<VerdictFilter>("");
  const [direction, setDirection] = useState<DirFilter>("");
  const [severity, setSeverity] = useState("");
  const [query, setQuery] = useState("");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(0);

  useEffect(() => setPage(0), [decision, direction, severity, search]);
  useEffect(() => {
    const id = window.setTimeout(() => setSearch(query.trim()), 300);
    return () => window.clearTimeout(id);
  }, [query]);

  const refused = useChangeRefused();
  const logs = useAsync(() => api.listLogs({ decision, direction, severity, q: search, limit: PAGE_SIZE, offset: page * PAGE_SIZE }), [decision, direction, severity, search, page]);
  const total = logs.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const purge = () => {
    if (refused()) return;
    const input = window.prompt("Delete audit log entries older than how many days? (0 deletes everything)", "30");
    if (input === null) return;
    const days = Number(input);
    if (!Number.isInteger(days) || days < 0) return;
    if (!window.confirm(`Permanently delete log entries older than ${days} day(s)? This cannot be undone.`)) return;
    api
      .purgeLogs(days)
      .then(({ deleted }) => {
        toast(`${deleted} log entr${deleted === 1 ? "y" : "ies"} deleted`);
        logs.reload();
      })
      .catch((err: Error) => toast(err.message, "bad"));
  };

  return (
    <>
      <PageHeader
        title="Audit log"
        description="Every inspected prompt and response. Prompts are stored with PII redacted unless LOG_RAW_PROMPTS is enabled on the backend."
        actions={
          <>
            <Button onClick={logs.reload} icon={<RefreshCw className="h-4 w-4" />}>
              Refresh
            </Button>
            <Button variant="danger" onClick={purge} icon={<Trash2 className="h-4 w-4" />}>
              Purge
            </Button>
          </>
        }
      />
      <ErrorBanner error={logs.error} onRetry={logs.reload} />

      <motion.div className="mb-4 grid gap-3" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.6, delay: 0.15 }}>
        <div className="noscroll -m-[3px] overflow-x-auto p-[3px]">
          <div className="min-w-max">
            <Segmented<VerdictFilter>
              label="Verdict"
              value={decision}
              onChange={setDecision}
              options={[
                { value: "", label: "All" },
                { value: "BLOCK", label: "Blocked" },
                { value: "REDACT", label: "Redacted" },
                { value: "ALLOW", label: "Allowed" },
              ]}
            />
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex flex-wrap gap-1.5" role="group" aria-label="Direction">
            {(
              [
                ["", "Both directions"],
                ["inbound", "Prompts"],
                ["outbound", "Responses"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                aria-pressed={direction === id}
                onClick={() => setDirection(id)}
                className={cx(
                  "h-8 rounded-full px-[13px] text-[12.5px] font-semibold transition-colors",
                  direction === id ? "bg-pw-pill text-pw-onpill" : "bg-pw-glass2 text-pw-muted shadow-[inset_0_0_0_1px_var(--pw-line)] hover:text-pw-text",
                )}
              >
                {label}
              </button>
            ))}
          </div>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} className={inputClass + " h-8 min-h-0 w-auto rounded-full py-0 text-[12.5px]"} aria-label="Severity">
            <option value="">Any severity</option>
            {["low", "medium", "high", "critical"].map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <label className="relative ml-auto min-w-0 flex-[1_1_240px] sm:max-w-[340px]">
            <span className="sr-only">Search logs</span>
            <Search size={16} className="pointer-events-none absolute left-[13px] top-1/2 -translate-y-1/2 text-pw-faint" aria-hidden="true" />
            <input className={inputClass + " rounded-full pl-9"} placeholder="Search prompts and reasons" value={query} onChange={(e) => setQuery(e.target.value)} />
          </label>
        </div>
      </motion.div>

      <Card i={2} bodyClassName="p-0">
        {logs.loading && !logs.data ? (
          <div className="flex justify-center py-14">
            <Spinner className="text-pw-faint" />
          </div>
        ) : logs.error && !logs.data ? (
          <p className="px-4 py-10 text-center text-[13.5px] text-pw-faint">The log could not be loaded.</p>
        ) : !logs.data || logs.data.items.length === 0 ? (
          <EmptyState icon={<ScrollText size={22} />} title="No log entries match">
            Inspect a prompt or send traffic through the proxy to populate the log.
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[52rem] border-collapse text-[13.5px]">
              <thead>
                <tr className="bg-pw-glass2 text-left text-[12px] text-pw-muted">
                  <th scope="col" className="border-b border-pw-line py-2.5 pl-5 pr-3 font-semibold">Time</th>
                  <th scope="col" className="border-b border-pw-line px-3 py-2.5 font-semibold">Verdict</th>
                  <th scope="col" className="border-b border-pw-line px-3 py-2.5 text-right font-semibold">Score</th>
                  <th scope="col" className="border-b border-pw-line px-3 py-2.5 font-semibold">Text</th>
                  <th scope="col" className="border-b border-pw-line px-3 py-2.5 font-semibold">OWASP</th>
                  <th scope="col" className="border-b border-pw-line py-2.5 pl-3 pr-5 text-right font-semibold">Latency</th>
                </tr>
              </thead>
              <tbody key={`${decision}-${direction}-${severity}-${search}-${page}`}>
                {logs.data.items.map((row, i) => (
                  <motion.tr
                    key={row.id}
                    tabIndex={0}
                    aria-label={`Log ${row.id}, ${row.decision}, score ${row.risk_score}`}
                    onClick={() => navigate("logs", row.id)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        navigate("logs", row.id);
                      }
                    }}
                    className={cx("row-hover cursor-pointer border-b border-pw-line last:border-b-0", selectedId === row.id && "bg-pw-glass2")}
                    initial={{ opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.45, ease: CALM, delay: Math.min(i, 12) * 0.03 + 0.1 }}
                  >
                    <td className="h-[52px] whitespace-nowrap py-1.5 pl-5 pr-3 text-[12.5px] text-pw-muted">{formatTime(row.created_at)}</td>
                    <td className="whitespace-nowrap px-3 py-1.5">
                      <span className="flex items-center gap-1.5">
                        <DecisionBadge decision={row.decision} />
                        {row.enforced_decision !== row.decision && <span className="text-[11px] text-pw-faint">→ {row.enforced_decision.toLowerCase()}</span>}
                      </span>
                    </td>
                    <td className={cx("px-3 py-1.5 text-right font-semibold tabular-nums", row.risk_score >= 60 ? "text-pw-bad" : "")}>{row.risk_score}</td>
                    <td className="max-w-[28rem] px-3 py-1.5">
                      <span className="flex items-center gap-2">
                        <Tag>{row.direction === "outbound" ? "Response" : "Prompt"}</Tag>
                        <span className="truncate">{truncate(row.sanitized_prompt ?? "", 160)}</span>
                      </span>
                    </td>
                    <td className="px-3 py-1.5">
                      <span className="flex gap-1">
                        {row.owasp_tags.map((t) => (
                          <Tag key={t} tone="info" mono>
                            {t}
                          </Tag>
                        ))}
                      </span>
                    </td>
                    <td className="whitespace-nowrap py-1.5 pl-3 pr-5 text-right text-[12.5px] tabular-nums text-pw-muted">{ms(row.latency_ms)}</td>
                  </motion.tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="flex items-center justify-between border-t border-pw-line px-5 py-3 text-[12.5px] text-pw-muted">
          <span>
            {total.toLocaleString()} entr{total === 1 ? "y" : "ies"}
          </span>
          <div className="flex items-center gap-2">
            <button type="button" className="grid h-8 w-8 place-items-center rounded-full hover:bg-pw-well disabled:opacity-30" disabled={page === 0} onClick={() => setPage((p) => p - 1)} aria-label="Previous page">
              <ChevronLeft size={16} />
            </button>
            <span className="tabular-nums">
              {page + 1} / {pages}
            </span>
            <button type="button" className="grid h-8 w-8 place-items-center rounded-full hover:bg-pw-well disabled:opacity-30" disabled={page + 1 >= pages} onClick={() => setPage((p) => p + 1)} aria-label="Next page">
              <ChevronRight size={16} />
            </button>
          </div>
        </div>
      </Card>

      <LogSheet id={selectedId} onClose={() => navigate("logs")} />
    </>
  );
}

function LogSheet({ id, onClose }: { id: number | null; onClose: () => void }) {
  const [held, setHeld] = useState<number | null>(id);
  useEffect(() => {
    if (id !== null) setHeld(id);
  }, [id]);
  const shownId = id ?? held;
  const log = useAsync(() => (shownId !== null ? api.getLog(shownId) : Promise.resolve(undefined)), [shownId]);
  const [learning, setLearning] = useState(false);
  useEffect(() => setLearning(false), [shownId]);

  return (
    <Sheet
      open={id !== null}
      onClose={onClose}
      title={shownId !== null ? `Log entry #${shownId}` : "Log entry"}
      footer={
        log.data?.direction === "inbound" && !learning ? (
          <Button variant="primary" onClick={() => setLearning(true)} icon={<BrainCircuit className="h-4 w-4" />}>
            Learn as attack pattern
          </Button>
        ) : undefined
      }
    >
      <ErrorBanner error={log.error} onRetry={log.reload} />
      {log.loading && !log.data && <Spinner className="text-pw-faint" />}
      {log.data && <LogBody log={log.data} learning={learning} />}
    </Sheet>
  );
}

function LogBody({ log, learning }: { log: LogDetail; learning: boolean }) {
  const d = log.details;
  const rules = (d.matched_rules ?? []) as MatchedRule[];
  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="grid gap-2">
          <div className="flex items-center gap-2">
            <DecisionBadge decision={log.decision} size="lg" />
            {log.enforced_decision !== log.decision && <Tag>enforced as {log.enforced_decision}</Tag>}
          </div>
          <OwaspTags tags={log.owasp_tags} />
        </div>
        <div className="text-right">
          <p className="text-[36px] font-semibold leading-none tracking-[-0.035em]">{log.risk_score}</p>
          <p className="mt-1 text-[12.5px]">
            <SeverityText severity={log.severity} /> <span className="text-pw-faint">· {ms(log.latency_ms)}</span>
          </p>
        </div>
      </div>

      <dl className="grid grid-cols-2 gap-3">
        {[
          ["Time", formatTime(log.created_at)],
          ["Endpoint", log.endpoint],
          ["Direction", log.direction === "inbound" ? "Prompt (inbound)" : "Response (outbound)"],
          ["Client", log.client_id ?? "—"],
        ].map(([k, v]) => (
          <div key={k} className="rounded-[14px] bg-pw-well p-3">
            <dt className="text-[12px] text-pw-faint">{k}</dt>
            <dd className="mt-0.5 truncate font-semibold">{v}</dd>
          </div>
        ))}
      </dl>
      {log.prompt_sha256 && <p className="-mt-2 min-h-max truncate font-mono text-[11px] text-pw-faint" title={log.prompt_sha256}>sha256 {log.prompt_sha256}</p>}

      <section>
        <SectionTitle>Why</SectionTitle>
        <Reasons reasons={log.reasons} />
      </section>

      <section>
        <SectionTitle>{log.raw_prompt ? "Raw text" : "Stored text (PII redacted)"}</SectionTitle>
        <Mono>{log.raw_prompt ?? log.sanitized_prompt ?? ""}</Mono>
      </section>

      {log.direction === "inbound" ? (
        <>
          {d.score_breakdown && (
            <section>
              <SectionTitle>Score breakdown</SectionTitle>
              <ScoreBreakdownView breakdown={d.score_breakdown} />
            </section>
          )}
          <section>
            <SectionTitle count={rules.length}>Matched rules</SectionTitle>
            <RulesTable rules={rules} />
          </section>
          <section>
            <SectionTitle>Hidden payloads</SectionTitle>
            <HiddenLayers
              decoded={d.decoded_segments ?? []}
              reconstructed={d.reconstructed_payloads ?? []}
              rendered={d.rendered_prompt ?? ""}
              signals={d.hidden_content_signals ?? []}
            />
          </section>
          <section>
            <SectionTitle count={(d.matched_patterns ?? []).length}>Threat memory</SectionTitle>
            <MemoryMatches matches={d.matched_patterns ?? []} />
          </section>
        </>
      ) : (
        <dl className="grid grid-cols-2 gap-3">
          <div className="rounded-[14px] bg-pw-well p-3">
            <dt className="text-[12px] text-pw-faint">Canary leaked</dt>
            <dd className="mt-0.5 text-[20px] font-semibold">{d.canary_leaked ? "Yes" : "No"}</dd>
          </div>
          <div className="rounded-[14px] bg-pw-well p-3">
            <dt className="text-[12px] text-pw-faint">System prompt overlap</dt>
            <dd className="mt-0.5 text-[20px] font-semibold">{pct(Number(d.system_prompt_overlap ?? 0), 0)}</dd>
          </div>
        </dl>
      )}

      <section>
        <SectionTitle count={(d.pii_findings ?? []).length}>PII & secrets</SectionTitle>
        <PiiFindings findings={d.pii_findings ?? []} />
      </section>

      {d.stage_timings && (
        <section>
          <SectionTitle>Stage latency</SectionTitle>
          <Timings timings={d.stage_timings} />
        </section>
      )}

      {learning && (
        <section className="border-t border-pw-line pt-5">
          <SectionTitle>Teach threat memory</SectionTitle>
          <LearnPatternForm sample={log.raw_prompt ?? log.sanitized_prompt ?? ""} defaultCategory={rules[0]?.category} />
        </section>
      )}
    </>
  );
}
