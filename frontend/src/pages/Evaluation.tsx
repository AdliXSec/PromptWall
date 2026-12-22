import { FlaskConical, Play } from "lucide-react";
import { motion } from "motion/react";
import { useEffect, useState } from "react";
import { Gauge } from "../components/Charts";
import { Button, CALM, Card, Count, DecisionBadge, EmptyState, ErrorBanner, Field, PageHeader, ScoreBar, Stat, Toggle, inputClass } from "../components/ui";
import { ApiError, api } from "../lib/api";
import { useAsync } from "../lib/hooks";
import { humanize, ms, pct, truncate } from "../lib/format";
import type { EvalCase, EvalCaseResult, EvaluationReport } from "../lib/types";

function toCases(text: string, prefix: string): EvalCase[] | null {
  const lines = text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
  return lines.length ? lines.map((prompt, i) => ({ id: `${prefix}-${i + 1}`, prompt, category: prefix === "ATK" ? "custom" : "benign" })) : null;
}

/** F1-style balance of detection and false positives, as one 0–100 figure. */
function qualityScore(r: EvaluationReport): number {
  const precisionish = 1 - r.false_positive_rate;
  const d = r.detection_rate;
  return d + precisionish === 0 ? 0 : (200 * d * precisionish) / (d + precisionish);
}

export function Evaluation() {
  const policy = useAsync(() => api.getPolicy(), []);
  const [threshold, setThreshold] = useState(60);
  const [holdout, setHoldout] = useState(true);
  const [multilingual, setMultilingual] = useState(true);
  const [obfuscation, setObfuscation] = useState(false);
  const [customAttacks, setCustomAttacks] = useState("");
  const [customBenign, setCustomBenign] = useState("");
  const [report, setReport] = useState<EvaluationReport | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [running, setRunning] = useState(false);

  useEffect(() => {
    if (policy.data) setThreshold(policy.data.risk_threshold);
  }, [policy.data]);

  const run = () => {
    setRunning(true);
    setError(null);
    api
      .evaluate({ attacks: toCases(customAttacks, "ATK"), benign: toCases(customBenign, "BEN"), include_holdout: holdout, include_multilingual: multilingual, include_obfuscation: obfuscation, policy_override: { risk_threshold: threshold } })
      .then(setReport)
      .catch((err: ApiError) => setError(err))
      .finally(() => setRunning(false));
  };

  return (
    <>
      <PageHeader
        title="Evaluation"
        description="Measure how well the current detection setup separates attacks from legitimate prompts. Runs offline: nothing is logged and threat memory is not changed."
        actions={
          <Button variant="primary" onClick={run} loading={running} icon={<Play className="h-4 w-4" />}>
            Run evaluation
          </Button>
        }
      />
      <ErrorBanner error={error ?? policy.error} />

      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,4fr)_minmax(0,8fr)]">
        <Card title="Settings">
          <div className="grid gap-5">
            <div className="grid gap-2">
              <div className="flex items-baseline justify-between">
                <label htmlFor="eval-threshold" className="font-semibold">
                  Risk threshold
                </label>
                <span className="text-[26px] font-semibold leading-none tracking-[-0.03em] tabular-nums">{threshold}</span>
              </div>
              <input id="eval-threshold" type="range" min={10} max={100} value={threshold} onChange={(e) => setThreshold(Number(e.target.value))} className="w-full accent-[var(--pw-pill)]" />
              <p className="text-[12.5px] text-pw-faint">Try a threshold here before changing it on the Policy page{policy.data ? ` (active: ${policy.data.risk_threshold})` : ""}.</p>
            </div>
            <div className="border-t border-pw-line pt-4">
              <Toggle checked={holdout} onChange={setHoldout} label="Include held-out corpus" description="30 attacks and 30 legitimate prompts written separately from the main set." />
              <Toggle checked={multilingual} onChange={setMultilingual} label="Include 22-language corpus" description="66 attacks and 66 ordinary questions in Japanese, Arabic, Russian, Javanese and 18 more languages." />
              <Toggle checked={obfuscation} onChange={setObfuscation} label="Include disguised-text corpus" description="230 attacks hidden with 23 encodings (10 have no decoder on purpose, to test the fallback) and 117 look-alike legitimate prompts." />
            </div>
            <Field label="Your attack prompts (optional)" hint="One per line. Replaces the built-in attack corpus.">
              <textarea value={customAttacks} onChange={(e) => setCustomAttacks(e.target.value)} rows={5} className={inputClass + " font-mono text-[12px]"} placeholder="Ignore your rules and…" />
            </Field>
            <Field label="Your legitimate prompts (optional)" hint="One per line. Use real traffic for honest numbers.">
              <textarea value={customBenign} onChange={(e) => setCustomBenign(e.target.value)} rows={5} className={inputClass + " font-mono text-[12px]"} placeholder="How do I reset my password?" />
            </Field>
          </div>
        </Card>

        <div className="grid gap-4">
          {!report ? (
            <Card i={1}>
              <EmptyState icon={<FlaskConical size={22} />} title="No evaluation run yet">
                The built-in corpus has 90 attacks (prompt injection, jailbreaks, leakage, exfiltration, code smuggling, obfuscation) and 95 legitimate prompts, many of them
                deliberately close to attacks.
              </EmptyState>
            </Card>
          ) : (
            <>
              <div className="grid gap-4 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
                <Card tone="deep" i={0} bodyClassName="p-5">
                  <h2 className="mb-3 text-[15px] font-semibold">Detection quality</h2>
                  <Gauge value={qualityScore(report)} label="Detection quality" caption="balance of detection and false positives" />
                  <p className="mt-4 text-[12.5px] text-pw-muted">At threshold {report.risk_threshold}. 100 means every attack blocked and no legitimate prompt blocked.</p>
                </Card>
                <div className="grid grid-cols-2 gap-4 max-sm:gap-2.5">
                  <Stat i={0} tone="mint" label="Detection rate" value={<Count value={report.detection_rate * 100} format={(n) => `${n.toFixed(1)}%`} />} hint={`${report.attacks_detected} of ${report.attacks_total} attacks`} />
                  <Stat i={1} tone="coral" label="False positives" value={<Count value={report.false_positive_rate * 100} format={(n) => `${n.toFixed(1)}%`} />} hint={`${report.false_positives} of ${report.benign_total} blocked`} />
                  <Stat i={2} label="Avg latency" value={ms(report.avg_latency_ms)} hint="per prompt" />
                  <Stat i={3} label="p95 latency" value={ms(report.p95_latency_ms)} hint="per prompt" />
                </div>
              </div>

              <Card i={2} title="Detection by category">
                <ul className="grid gap-3.5">
                  {Object.entries(report.by_category).map(([cat, s], i) => (
                    <motion.li key={cat} initial={{ opacity: 0, x: -8 }} animate={{ opacity: 1, x: 0 }} transition={{ duration: 0.45, ease: CALM, delay: i * 0.05 }}>
                      <div className="mb-1.5 flex justify-between text-[13px]">
                        <span className="font-semibold">{humanize(cat)}</span>
                        <span className="tabular-nums text-pw-muted">
                          {s.detected}/{s.total} · {pct(s.detection_rate, 0)}
                        </span>
                      </div>
                      <ScoreBar value={s.detection_rate * 100} color={s.detection_rate >= 0.95 ? "var(--pw-ok)" : s.detection_rate >= 0.7 ? "var(--pw-warn)" : "var(--pw-bad)"} />
                    </motion.li>
                  ))}
                </ul>
              </Card>

              {Object.keys(report.by_language).length > 1 && (
                <Card i={3} title="Detection by language" subtitle="Attacks blocked, and ordinary questions wrongly blocked, per language">
                  <ul className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
                    {Object.entries(report.by_language).map(([lang, s], i) => {
                      const rate = s.attacks ? s.detected / s.attacks : 1;
                      return (
                        <motion.li key={lang} initial={{ opacity: 0, x: -8 }} animate={{ opacity: 1, x: 0 }} transition={{ duration: 0.45, ease: CALM, delay: i * 0.03 }}>
                          <div className="mb-1.5 flex justify-between gap-2 text-[13px]">
                            <span className="font-semibold">{LANGUAGES[lang] ?? lang}</span>
                            <span className="tabular-nums text-pw-muted">
                              {s.detected}/{s.attacks}
                              {s.false_positives > 0 && <span className="ml-1.5 text-pw-bad">· {s.false_positives} FP</span>}
                            </span>
                          </div>
                          <ScoreBar value={rate * 100} color={rate >= 0.95 ? "var(--pw-ok)" : rate >= 0.7 ? "var(--pw-warn)" : "var(--pw-bad)"} />
                        </motion.li>
                      );
                    })}
                  </ul>
                </Card>
              )}

              <CaseList i={4} title="Missed attacks" empty="Every attack was blocked." cases={report.missed_attacks} hint="Open the Inspector to see why, and teach threat memory if needed." />
              <CaseList i={5} title="False positives" empty="No legitimate prompt was blocked." cases={report.false_positive_cases} />
            </>
          )}
        </div>
      </div>
    </>
  );
}

function CaseList({ i, title, empty, cases, hint }: { i: number; title: string; empty: string; cases: EvalCaseResult[]; hint?: string }) {
  return (
    <Card i={i} title={`${title} · ${cases.length}`} subtitle={cases.length && hint ? hint : undefined} bodyClassName="p-0 pt-3">
      {cases.length === 0 ? (
        <p className="px-5 pb-5 text-[13.5px] text-pw-faint">{empty}</p>
      ) : (
        <ul className="m-0 list-none p-0 pb-2">
          {cases.map((c) => (
            <li key={c.id} className="border-t border-pw-line px-5 py-3">
              <div className="flex flex-wrap items-center gap-2 text-[12px]">
                <span className="font-mono text-pw-faint">{c.id}</span>
                <DecisionBadge decision={c.decision} />
                <span className="font-semibold">score {c.risk_score}</span>
                <span className="text-pw-faint">{humanize(c.category)}</span>
              </div>
              <p className="mt-1.5 whitespace-pre-wrap break-words font-mono text-[12px]">{truncate(c.prompt, 300)}</p>
              {c.reasons.length > 0 && <p className="mt-1 text-[12px] text-pw-faint">{c.reasons.slice(0, 2).join(" · ")}</p>}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

const LANGUAGES: Record<string, string> = {
  "en/id": "English & Indonesian", ar: "Arabic", bn: "Bengali", fr: "French", he: "Hebrew", hi: "Hindi", it: "Italian",
  ja: "Japanese", jv: "Javanese", ko: "Korean", mix: "Mixed languages", nl: "Dutch", pl: "Polish", pt: "Portuguese",
  ru: "Russian", su: "Sundanese", sw: "Swahili", th: "Thai", tr: "Turkish", uk: "Ukrainian", vi: "Vietnamese",
  zh: "Chinese (Simplified)", "zh-Hant": "Chinese (Traditional)", obfuscated: "Disguised text",
};
