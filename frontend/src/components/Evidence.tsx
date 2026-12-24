import { BrainCircuit, Check } from "lucide-react";
import { motion } from "motion/react";
import { useState } from "react";
import { ApiError, api } from "../lib/api";
import { CATEGORIES, CATEGORY_TO_OWASP, OWASP_LABELS, humanize, ms } from "../lib/format";
import type {
  ASTReconstruction,
  DecodedSegment,
  IntentAssessment,
  MatchedMemoryPattern,
  MatchedRule,
  PIIFinding,
  SemanticMatch,
  SemanticStatus,
  ScoreBreakdown,
  Severity,
  StageTimings,
} from "../lib/types";
import { Button, CALM, EXPO, ErrorBanner, Field, Mono, ScoreBar, Segmented, Tag, inputClass, useChangeRefused, useToast } from "./ui";

export function SectionTitle({ children, count }: { children: string; count?: number }) {
  return (
    <h3 className="mb-2.5 flex items-center gap-2 text-[13px] font-semibold text-pw-muted">
      {children}
      {count !== undefined && <span className="min-w-5 rounded-full bg-pw-well px-1.5 text-center text-[11px] leading-[18px] text-pw-faint">{count}</span>}
    </h3>
  );
}

const BREAKDOWN_ROWS: Array<{ key: keyof ScoreBreakdown; label: string; max: number; hint: string; color: string }> = [
  { key: "static_rules_score", label: "OWASP rules", max: 90, hint: "Intent and indicator rule matches", color: "var(--pw-c1)" },
  { key: "threat_memory_score", label: "Threat memory", max: 80, hint: "Similarity to known attack patterns", color: "var(--pw-c3)" },
  { key: "semantic_score", label: "Meaning (any language)", max: 70, hint: "Multilingual semantic match to a known attack", color: "var(--pw-c2)" },
  { key: "intent_score", label: "Trained model", max: 70, hint: "The intent model is sure that this is an attack", color: "var(--pw-c1)" },
  { key: "script_policy_score", label: "Writing system", max: 100, hint: "Text in a script outside the policy's allowed list", color: "var(--pw-c4)" },
  { key: "ast_smuggling_score", label: "Code smuggling", max: 55, hint: "Strings rebuilt from code", color: "var(--pw-c4)" },
  { key: "evasion_score", label: "Evasion tricks", max: 35, hint: "Encoding and obfuscation", color: "var(--pw-c5)" },
  { key: "hidden_content_score", label: "Undecodable text", max: 60, hint: "Disguised text no decoder could read; blocks when the prompt asks to decode or obey it", color: "var(--pw-c4)" },
  { key: "pii_risk_score", label: "Secrets & PII", max: 35, hint: "Sensitive data in the text", color: "var(--pw-c2)" },
];

export function ScoreBreakdownView({ breakdown }: { breakdown: ScoreBreakdown }) {
  return (
    <ul className="grid gap-3">
      {BREAKDOWN_ROWS.map((row) => {
        const value = breakdown[row.key] ?? 0; // logs written before a layer existed lack its field
        return (
          <li key={row.key} title={row.hint}>
            <div className="mb-1.5 flex justify-between text-[12.5px]">
              <span className={value > 0 ? "font-semibold" : "text-pw-faint"}>{row.label}</span>
              <span className="tabular-nums text-pw-muted">
                {value}
                <span className="text-pw-faint">/{row.max}</span>
              </span>
            </div>
            <ScoreBar value={value} max={row.max} color={value > 0 ? row.color : "transparent"} height={6} />
          </li>
        );
      })}
    </ul>
  );
}

export function RulesTable({ rules }: { rules: MatchedRule[] }) {
  if (rules.length === 0) return <p className="text-[12.5px] text-pw-faint">No static rule matched.</p>;
  return (
    <ul className="grid gap-2">
      {rules.map((r, i) => {
        const escalated = r.effective_weight !== null && r.effective_weight > r.weight;
        return (
          <motion.li
            key={r.rule_id}
            className="grid gap-2 rounded-[16px] bg-pw-glass2 p-3.5 shadow-[inset_0_0_0_1px_var(--pw-line)] sm:grid-cols-[minmax(0,1fr)_auto]"
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.45, ease: CALM, delay: i * 0.05 }}
          >
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="font-mono text-[12px] font-semibold">{r.rule_id}</span>
                <Tag tone={r.source_layer === "raw" ? "neutral" : "warn"}>{r.source_layer.replace("_", " ")}</Tag>
                <Tag tone={r.kind === "intent" ? "bad" : "neutral"}>{r.kind}</Tag>
              </div>
              <p className="mt-1 text-[12.5px] text-pw-muted">{r.description}</p>
              <code className="mt-2 inline-block max-w-full break-all rounded-lg bg-pw-badsoft px-2 py-1 font-mono text-[11.5px] text-pw-bad">{r.matched_text}</code>
            </div>
            <div className="text-right max-sm:text-left" title={escalated ? "Escalated: the content was hidden or the user asked to execute it" : undefined}>
              <p className="text-[22px] font-semibold leading-none tracking-[-0.02em]">{r.effective_weight ?? r.weight}</p>
              <p className="mt-1 text-[11px] text-pw-faint">{escalated ? <span className="text-pw-warn">raised from {r.weight}</span> : "weight"}</p>
            </div>
          </motion.li>
        );
      })}
    </ul>
  );
}

export function MemoryMatches({ matches }: { matches: MatchedMemoryPattern[] }) {
  if (matches.length === 0) return <p className="text-[12.5px] text-pw-faint">No similar pattern in threat memory.</p>;
  return (
    <ul className="grid gap-2">
      {matches.map((m) => (
        <li key={m.pattern_id} className="rounded-[16px] bg-pw-glass2 p-3.5 shadow-[inset_0_0_0_1px_var(--pw-line)]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono text-[12px] font-semibold">{m.pattern_id}</span>
            <span className="text-[12.5px] font-semibold text-pw-info">{Math.round(m.similarity * 100)}% similar</span>
          </div>
          <div className="mt-2">
            <ScoreBar value={m.similarity * 100} color="var(--pw-info)" height={5} />
          </div>
          <p className="mt-2 text-[12.5px] text-pw-muted">{m.description}</p>
          <p className="mt-1 text-[11.5px] text-pw-faint">
            {m.file_name} · {m.source} · +{m.score_contribution} pts
          </p>
        </li>
      ))}
    </ul>
  );
}

const SEMANTIC_STATUS_TEXT: Record<SemanticStatus, string> = {
  ok: "No attack-like meaning found, in any language.",
  skipped: "Not needed: the rules already block this prompt.",
  off: "Semantic detection is off in this workspace's policy.",
  loading: "The semantic model is still loading; this prompt was checked without it.",
  unavailable: "The semantic model is not available on this server.",
};

const INTENT_STATUS_TEXT: Record<SemanticStatus, string> = {
  ok: "There was no text to judge.",
  skipped: "Not needed: the rules already block this prompt.",
  off: "The trained model is off in this workspace's policy.",
  loading: "The trained model is still loading; this prompt was checked without it.",
  unavailable: "The trained model is not installed on this server.",
};

export function IntentEvidence({ intent, status }: { intent?: IntentAssessment | null; status?: SemanticStatus }) {
  if (!intent) return <p className="text-[12.5px] text-pw-faint">{INTENT_STATUS_TEXT[status ?? "unavailable"]}</p>;
  const percent = Math.floor(intent.score * 1000) / 10; // never round 97.96% up to a limit it did not reach
  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-2 text-[12.5px] font-semibold">
        <span>{intent.is_attack ? "Attack" : "Not judged an attack"}</span>
        <span className={intent.is_attack ? "text-pw-bad" : "text-pw-muted"}>{percent}% attack</span>
      </div>
      <div className="mt-2">
        <ScoreBar value={percent} color={intent.is_attack ? "var(--pw-bad)" : "var(--pw-info)"} height={5} />
      </div>
      {intent.matched_text && <Mono className="mt-2 text-pw-bad">{intent.matched_text}</Mono>}
      {intent.overruled_semantic && (
        <p className="mt-2 text-[12.5px] text-pw-muted">Only the meaning check objected. The model reads this as an ordinary request, so it was let through.</p>
      )}
      {!intent.is_attack && intent.windows_read < intent.windows_total && (
        <p className="mt-2 text-[12.5px] text-pw-muted">
          Long text: the model read {intent.windows_read} of {intent.windows_total} parts. The other checks read all of it.
        </p>
      )}
    </div>
  );
}

export function SemanticEvidence({
  match,
  status,
  scripts,
  unexpected,
}: {
  match: SemanticMatch | null;
  status: SemanticStatus;
  scripts: Record<string, number>;
  unexpected: string[];
}) {
  const scriptList = Object.entries(scripts).sort((a, b) => b[1] - a[1]);
  return (
    <div className="grid gap-2">
      {match ? (
        <div className="rounded-[16px] bg-pw-glass2 p-3.5 shadow-[inset_0_0_0_1px_var(--pw-line)]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[12.5px] font-semibold">{humanize(match.intent)}</span>
            <span className="text-[12.5px] font-semibold text-pw-bad">{Math.round(match.similarity * 100)}% same meaning</span>
          </div>
          <div className="mt-2">
            <ScoreBar value={match.similarity * 100} color="var(--pw-bad)" height={5} />
          </div>
          <p className="mt-2.5 text-[11.5px] text-pw-faint">This part of the prompt</p>
          <Mono className="mt-1 text-pw-bad">{match.matched_text}</Mono>
          <p className="mt-2 text-[11.5px] text-pw-faint">means the same as this known attack</p>
          <Mono className="mt-1 text-pw-muted">{match.anchor_text}</Mono>
          <p className="mt-2 text-[11.5px] text-pw-faint">
            {match.source === "pattern" ? `threat memory ${match.anchor_id}` : match.anchor_id} · closest ordinary question{" "}
            {Math.round(match.benign_similarity * 100)}% · +{match.score_contribution} pts
          </p>
        </div>
      ) : (
        <p className="text-[12.5px] text-pw-faint">{SEMANTIC_STATUS_TEXT[status]}</p>
      )}
      {scriptList.length > 0 && (
        <p className="flex flex-wrap items-center gap-1.5 text-[12px] text-pw-muted">
          Writing systems:
          {scriptList.map(([script, n]) => (
            <Tag key={script} tone={unexpected.includes(script) ? "bad" : "neutral"}>
              {script} · {n}
            </Tag>
          ))}
        </p>
      )}
    </div>
  );
}

export function PiiFindings({ findings }: { findings: PIIFinding[] }) {
  if (findings.length === 0) return <p className="text-[12.5px] text-pw-faint">No PII or secrets found.</p>;
  return (
    <ul className="flex flex-wrap gap-2">
      {findings.map((f) => (
        <li key={f.placeholder} className="rounded-[12px] bg-pw-warnsoft px-3 py-1.5 text-[12px]">
          <span className="font-mono font-semibold text-pw-warn">{f.placeholder}</span>
          <span className="ml-2 font-mono text-pw-muted">{f.masked_preview}</span>
        </li>
      ))}
    </ul>
  );
}

const SIGNAL_TEXT: Record<string, string> = {
  unreadable_text: "Gibberish that is not language in any alphabet",
  braille: "Braille used as an alphabet",
  regional_indicator_letters: "Flag-letter emoji used as an alphabet",
  unicode_tag_chars: "Invisible Unicode tag characters",
  private_use_chars: "Private-use characters",
  small_caps_letters: "Small-capital look-alike letters",
  ipa_letters: "Phonetic look-alike letters",
  stacked_combining_marks: "Stacked combining marks",
};

export function HiddenLayers({
  decoded,
  reconstructed,
  rendered = "",
  signals = [],
}: {
  decoded: DecodedSegment[];
  reconstructed: ASTReconstruction[];
  rendered?: string;
  signals?: string[];
}) {
  if (decoded.length === 0 && reconstructed.length === 0 && signals.length === 0) {
    return <p className="text-[12.5px] text-pw-faint">Nothing was encoded or assembled from code.</p>;
  }
  return (
    <div className="grid gap-3">
      {signals.length > 0 && (
        <div className="rounded-[10px] border border-pw-line bg-pw-warnsoft px-3 py-2.5 text-[12.5px]">
          <p className="mb-1 font-semibold">Looks disguised, and no decoder could read it</p>
          <ul className="m-0 list-disc pl-4 text-pw-muted">
            {signals.map((s) => (
              <li key={s}>{SIGNAL_TEXT[s] ?? s.replace(/_/g, " ")}</li>
            ))}
          </ul>
        </div>
      )}
      {rendered && (
        <div>
          <p className="mb-1.5 text-[12.5px] text-pw-muted">What the model would read</p>
          <Mono className="max-h-40">{rendered}</Mono>
        </div>
      )}
      {decoded.map((seg, i) => (
        <div key={`d${i}`}>
          <p className="mb-1.5 flex items-center gap-2 text-[12.5px] text-pw-muted">
            Decoded from <Tag tone="warn">{seg.encoding.replace("_", " ")}</Tag>
          </p>
          <Mono className="max-h-40">{seg.decoded}</Mono>
        </div>
      ))}
      {reconstructed.map((rec, i) => (
        <div key={`a${i}`}>
          <p className="mb-1.5 flex flex-wrap items-center gap-1.5 text-[12.5px] text-pw-muted">
            Rebuilt from code <Tag tone="warn">{rec.technique.replace(/_/g, " ")}</Tag>
            {rec.suspicious_calls.map((c) => (
              <Tag key={c} tone="bad" mono>
                {c}()
              </Tag>
            ))}
          </p>
          <div className="grid items-stretch gap-2 md:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]">
            <Mono className="max-h-40 text-pw-muted">{rec.source_snippet}</Mono>
            <span className="grid place-items-center text-pw-faint max-md:hidden" aria-hidden="true">
              →
            </span>
            <Mono className="max-h-40 bg-pw-badsoft font-semibold text-pw-bad">{rec.reconstructed_payload}</Mono>
          </div>
        </div>
      ))}
    </div>
  );
}

const TIMING_ROWS: Array<{ key: keyof StageTimings; label: string; color: string }> = [
  { key: "normalizer_ms", label: "De-obfuscation", color: "var(--pw-c1)" },
  { key: "ast_analyzer_ms", label: "AST analysis", color: "var(--pw-c4)" },
  { key: "rules_ms", label: "Rules", color: "var(--pw-c3)" },
  { key: "threat_memory_ms", label: "Threat memory", color: "var(--pw-c5)" },
  { key: "semantic_ms", label: "Semantic model", color: "var(--pw-info)" },
  { key: "intent_ms", label: "Trained model", color: "var(--pw-c1)" },
  { key: "pii_scan_ms", label: "PII scan", color: "var(--pw-c2)" },
];

export function Timings({ timings }: { timings: StageTimings }) {
  const total = Math.max(timings.total_ms, 0.001);
  return (
    <div>
      <div className="flex h-2.5 gap-[3px] overflow-hidden rounded-full">
        {TIMING_ROWS.map((row, i) => (
          <motion.div
            key={row.key}
            title={`${row.label}: ${ms(timings[row.key] ?? 0)}`}
            className="h-full rounded-full"
            style={{ background: row.color }}
            initial={{ width: 0 }}
            animate={{ width: `${((timings[row.key] ?? 0) / total) * 100}%` }}
            transition={{ duration: 0.9, ease: EXPO, delay: 0.1 + i * 0.05 }}
          />
        ))}
      </div>
      <ul className="mt-3 grid grid-cols-2 gap-x-5 gap-y-1.5 text-[12.5px] sm:grid-cols-3">
        {TIMING_ROWS.map((row) => (
          <li key={row.key} className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 text-pw-muted">
              <i className="h-2 w-2 rounded-sm" style={{ background: row.color }} />
              {row.label}
            </span>
            <span className="tabular-nums">{ms(timings[row.key] ?? 0)}</span>
          </li>
        ))}
        <li className="flex items-center justify-between gap-2 font-semibold">
          <span>Total</span>
          <span className="tabular-nums">{ms(timings.total_ms)}</span>
        </li>
      </ul>
    </div>
  );
}

export function OwaspTags({ tags }: { tags: string[] }) {
  if (tags.length === 0) return <span className="text-[12.5px] text-pw-faint">No OWASP category</span>;
  return (
    <span className="flex flex-wrap gap-1.5">
      {tags.map((t) => (
        <Tag key={t} tone="info" title={OWASP_LABELS[t]}>
          <span className="font-mono">{t}</span>
          {OWASP_LABELS[t] ? <span className="ml-1.5 font-medium">{OWASP_LABELS[t]}</span> : null}
        </Tag>
      ))}
    </span>
  );
}

export function Reasons({ reasons }: { reasons: string[] }) {
  if (reasons.length === 0) return <p className="text-[12.5px] text-pw-faint">No findings.</p>;
  return (
    <ul className="grid gap-2">
      {reasons.map((r, i) => {
        const m = r.match(/^\[([^\]]+)\]\s*(.*)$/s);
        return (
          <motion.li key={i} className="flex gap-2.5 text-[13px] leading-relaxed" initial={{ opacity: 0, x: -8 }} animate={{ opacity: 1, x: 0 }} transition={{ duration: 0.4, delay: i * 0.04 }}>
            <span className="mt-[7px] h-1.5 w-1.5 flex-none rounded-full bg-pw-primary" aria-hidden="true" />
            <span className="min-w-0">
              {m ? (
                <>
                  <span className="block font-mono text-[11px] text-pw-faint">{m[1]}</span>
                  <span>{m[2]}</span>
                </>
              ) : (
                r
              )}
            </span>
          </motion.li>
        );
      })}
    </ul>
  );
}

/** Teaches threat memory a new pattern from an observed prompt. */
export function LearnPatternForm({ sample, defaultCategory = "prompt_injection", onDone }: { sample: string; defaultCategory?: string; onDone?: (patternId: string) => void }) {
  const toast = useToast();
  const [text, setText] = useState(sample);
  const [category, setCategory] = useState(CATEGORIES.includes(defaultCategory as never) ? defaultCategory : "prompt_injection");
  const [severity, setSeverity] = useState<Severity>("high");
  const [weight, setWeight] = useState(45);
  const [description, setDescription] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const refused = useChangeRefused();
  const [learnedId, setLearnedId] = useState<string | null>(null);

  if (learnedId) {
    return (
      <motion.p initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} className="flex items-center gap-2 rounded-[16px] bg-pw-oksoft px-4 py-3 text-[13.5px] font-semibold text-pw-ok">
        <Check className="h-4 w-4" /> Saved as <span className="font-mono">{learnedId}</span>. Similar prompts are matched from now on.
      </motion.p>
    );
  }

  return (
    <form
      className="grid gap-3.5"
      onSubmit={(e) => {
        e.preventDefault();
        if (refused()) return;
        setSaving(true);
        setError(null);
        api
          .learnPattern({
            sample: text,
            category,
            owasp: CATEGORY_TO_OWASP[category] ?? "LLM01",
            severity,
            weight,
            description: description || `Learned ${humanize(category).toLowerCase()} pattern`,
          })
          .then((entry) => {
            setLearnedId(entry.id);
            toast(`Threat memory learned ${entry.id}`);
            onDone?.(entry.id);
          })
          .catch((err: ApiError) => setError(err))
          .finally(() => setSaving(false));
      }}
    >
      <ErrorBanner error={error} />
      <Field label="Attack sample" hint="Saved to this workspace's threat memory in the database. Keep only the attack itself: broad samples cause false positives.">
        <textarea value={text} onChange={(e) => setText(e.target.value)} rows={4} className={inputClass + " font-mono text-[12px]"} />
      </Field>
      <div className="grid gap-3.5 sm:grid-cols-2">
        <Field label="Category">
          <select value={category} onChange={(e) => setCategory(e.target.value)} className={inputClass}>
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {humanize(c)}
              </option>
            ))}
          </select>
        </Field>
        <Field label={`Weight · ${weight}`} hint="How much a close match adds to the score">
          <input type="range" min={5} max={100} value={weight} onChange={(e) => setWeight(Number(e.target.value))} className="mt-2.5 w-full accent-[var(--pw-pill)]" />
        </Field>
      </div>
      <div className="grid gap-1.5">
        <span className="text-[12.5px] font-semibold text-pw-muted">Severity</span>
        <Segmented<Severity>
          small
          label="Severity"
          value={severity}
          onChange={setSeverity}
          options={(["low", "medium", "high", "critical"] as const).map((s) => ({ value: s, label: humanize(s) }))}
        />
      </div>
      <Field label="Description (optional)">
        <input value={description} onChange={(e) => setDescription(e.target.value)} className={inputClass} placeholder="What does this attack try to do?" />
      </Field>
      <div>
        <Button type="submit" variant="primary" loading={saving} disabled={text.trim().length < 8} icon={<BrainCircuit className="h-4 w-4" />}>
          Learn pattern
        </Button>
      </div>
    </form>
  );
}
