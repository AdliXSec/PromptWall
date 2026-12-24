import { AnimatePresence, motion } from "motion/react";
import { useEffect, useState, type ReactNode } from "react";
import { Button, CALM, Card, ErrorBanner, PageHeader, Segmented, Spinner, Toggle, cx, useChangeRefused, useToast } from "../components/ui";
import { ApiError, api } from "../lib/api";
import { useAsync } from "../lib/hooks";
import { PII_LABELS, PII_TYPES } from "../lib/format";
import type { ActionMode, FirewallPolicy } from "../lib/types";

const SCRIPTS: Array<[string, string, string]> = [
  ["latin", "Latin (English, Indonesian, Javanese...)", "Aa"],
  ["han", "Chinese characters", "漢"],
  ["kana", "Japanese kana", "あ"],
  ["hangul", "Korean", "한"],
  ["cyrillic", "Cyrillic", "Я"],
  ["arabic", "Arabic", "ع"],
  ["devanagari", "Devanagari", "अ"],
  ["thai", "Thai", "ก"],
  ["greek", "Greek", "Ω"],
  ["hebrew", "Hebrew", "א"],
  ["bengali", "Bengali", "অ"],
  ["other", "Other scripts", "…"],
];

const MODES: Array<{ value: ActionMode; label: string; tile: string; text: string }> = [
  { value: "BLOCK", label: "Block", tile: "tile-coral", text: "Requests at or above the threshold are rejected (HTTP 403 from the proxy). PII in allowed requests is redacted." },
  { value: "REDACT", label: "Redact only", tile: "tile-lemon", text: "Nothing is rejected. PII is redacted and the request is forwarded, even when it looks like an attack." },
  { value: "MONITOR", label: "Monitor", tile: "tile-sky", text: "Shadow mode: nothing is changed or blocked. Verdicts are still logged, so you can tune before enforcing." },
];

const UNREADABLE_CODE: Record<FirewallPolicy["unreadable_code_action"], string> = {
  block: "Refused, even when the hidden output is harmless. Right for most chatbots.",
  flag: "Allowed unless something else looks wrong; the reason is still logged. For coding assistants. A command hidden in a download can get through.",
  off: "Ignored. Code that can be worked out is still checked.",
};

function Slider({ id, label, value, min, max, onChange, disabled, children }: { id: string; label: string; value: number; min: number; max: number; onChange: (v: number) => void; disabled?: boolean; children?: ReactNode }) {
  return (
    <div className={cx("grid gap-2", disabled && "opacity-45")}>
      <div className="flex items-baseline justify-between">
        <label htmlFor={id} className="font-semibold">
          {label}
        </label>
        <span className="text-[26px] font-semibold leading-none tracking-[-0.03em] tabular-nums">{value}</span>
      </div>
      <input id={id} type="range" min={min} max={max} value={value} disabled={disabled} onChange={(e) => onChange(Number(e.target.value))} className="w-full accent-[var(--pw-pill)]" />
      {children}
    </div>
  );
}

export function Policy() {
  const toast = useToast();
  const refused = useChangeRefused();
  const remote = useAsync(() => api.getPolicy(), []);
  const [draft, setDraft] = useState<FirewallPolicy | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  useEffect(() => {
    if (remote.data) setDraft(remote.data);
  }, [remote.data]);

  const dirty = !!draft && !!remote.data && JSON.stringify(draft) !== JSON.stringify(remote.data);
  const set = <K extends keyof FirewallPolicy>(key: K, value: FirewallPolicy[K]) => setDraft((d) => (d ? { ...d, [key]: value } : d));

  const save = () => {
    if (!draft || refused()) return;
    setSaving(true);
    setError(null);
    api
      .putPolicy(draft)
      .then(() => {
        toast("Policy saved. It applies from the next request.");
        remote.reload();
      })
      .catch((err: ApiError) => setError(err))
      .finally(() => setSaving(false));
  };

  return (
    <div className="pb-2">
      <PageHeader title="Policy" description="The active firewall policy for every client. Changes apply to the next request and are stored in the database." />
      <ErrorBanner error={remote.error ?? error} onRetry={remote.reload} />
      {!draft ? (
        remote.loading && <Spinner className="text-pw-faint" />
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card i={0} title="Action mode" subtitle="What happens when a request crosses the threshold" className="lg:col-span-2">
            <div className="grid gap-3 md:grid-cols-3" role="radiogroup" aria-label="Action mode">
              {MODES.map((m) => {
                const on = draft.action_mode === m.value;
                return (
                  <button
                    key={m.value}
                    type="button"
                    role="radio"
                    aria-checked={on}
                    onClick={() => set("action_mode", m.value)}
                    className={cx(
                      "relative grid gap-1.5 rounded-[20px] p-4 text-left transition-[box-shadow,transform] duration-300",
                      on ? `tile ${m.tile} shadow-[0_0_0_2px_var(--pw-text)]` : "bg-pw-glass2 shadow-[inset_0_0_0_1px_var(--pw-line)] hover:-translate-y-0.5",
                    )}
                  >
                    <span className="flex items-center justify-between">
                      <b className="text-[16px] font-semibold">{m.label}</b>
                      <span className={cx("grid h-5 w-5 place-items-center rounded-full", on ? "bg-[var(--pw-text)]" : "shadow-[inset_0_0_0_1.5px_var(--pw-line-2)]")}>
                        {on && <motion.span layoutId="mode-dot" className="h-2 w-2 rounded-full bg-white" />}
                      </span>
                    </span>
                    <span className="text-[12.5px] text-pw-muted">{m.text}</span>
                  </button>
                );
              })}
            </div>
          </Card>

          <Card i={1} title="Thresholds">
            <div className="grid gap-6">
              <Slider id="threshold" label="Risk threshold" value={draft.risk_threshold} min={10} max={100} onChange={(v) => set("risk_threshold", v)}>
                <p className="text-[12.5px] text-pw-faint">
                  Scores at or above this count as attacks. One intent-rule match scores 65–70. Lower values catch more but flag more legitimate prompts: check the effect on
                  the Evaluation page first.
                </p>
              </Slider>
              <div className="border-t border-pw-line pt-5">
                <Toggle checked={draft.auto_learn} onChange={(v) => set("auto_learn", v)} label="Learn high-confidence attacks automatically" description="Off by default: automatic learning can be poisoned by an attacker." />
                <div className="mt-4">
                  <Slider id="autolearn" label="Auto-learn threshold" value={draft.auto_learn_threshold} min={50} max={100} disabled={!draft.auto_learn} onChange={(v) => set("auto_learn_threshold", v)} />
                </div>
              </div>
            </div>
          </Card>

          <Card i={2} title="Detection layers">
            <ul className="grid">
              {(
                [
                  ["enable_deobfuscation", "De-obfuscation", "Decode Base64, hex, URL-encoding, ROT13, leetspeak, homoglyphs, zero-width and spaced-out letters."],
                  ["enable_ast_analyzer", "Code-smuggling analyzer", "Work out what code in a prompt would print, in any language, without running it."],
                  ["enable_threat_memory", "Threat memory", "Similarity matching against curated and learned attack patterns."],
                  ["enable_semantic", "Meaning in any language", "A local multilingual model compares what the prompt means with known attacks, so a Japanese or Arabic paraphrase is caught too."],
                  ["enable_intent_model", "Trained intent model", "Our own model judges whether a prompt is an attack. When it is sure a prompt is ordinary, it also clears one that only the meaning check objects to."],
                  ["enable_conversation_check", "Split attacks", "Read a user's recent messages together, so an order cut into harmless pieces is still caught."],
                  ["enable_pii_redaction", "PII & secret redaction", "Replace validated PII and credentials with placeholders before the model sees them."],
                  ["enable_canary", "Canary token trap", "Plant a per-request token in the system prompt and block any answer or tool call that leaks it."],
                  ["block_on_outbound_pii", "Withhold answers containing PII", "Off: PII in answers is redacted. On: the whole answer is withheld."],
                ] as Array<[keyof FirewallPolicy, string, string]>
              ).map(([key, label, desc]) => (
                <li key={key} className="border-b border-pw-line py-3.5 first:pt-0 last:border-b-0 last:pb-0">
                  <Toggle checked={Boolean(draft[key])} onChange={(v) => set(key, v as never)} label={label} description={desc} />
                  {key === "enable_ast_analyzer" && draft.enable_ast_analyzer && (
                    <div className="mt-3 grid justify-items-start gap-2">
                      <span className="text-[12.5px] font-semibold">Asked to obey code it cannot work out</span>
                      <Segmented
                        label="When a prompt asks to obey the output of code that cannot be worked out"
                        small
                        value={draft.unreadable_code_action}
                        onChange={(v) => set("unreadable_code_action", v)}
                        options={[
                          { value: "block", label: "Block" },
                          { value: "flag", label: "Add risk (+25)" },
                          { value: "off", label: "Off" },
                        ]}
                      />
                      <p className="text-[12px] text-pw-faint">{UNREADABLE_CODE[draft.unreadable_code_action]}</p>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          </Card>

          <Card i={3} title="Languages" subtitle="Writing systems your users are expected to write in" className="lg:col-span-2">
            <p className="mb-3 max-w-[70ch] text-[12.5px] text-pw-muted">
              Leave all off to accept every language. When you pick some, a prompt written in another script gets extra risk,
              or is blocked outright: an easy win when, say, your bot only serves Indonesian and English customers.
            </p>
            <div className="flex flex-wrap gap-2">
              {SCRIPTS.map(([script, label, sample]) => {
                const on = draft.allowed_scripts.includes(script);
                return (
                  <button
                    key={script}
                    type="button"
                    role="checkbox"
                    aria-checked={on}
                    onClick={() => set("allowed_scripts", on ? draft.allowed_scripts.filter((s) => s !== script) : [...draft.allowed_scripts, script])}
                    className={cx(
                      "flex items-center gap-2 rounded-full py-1.5 pl-2 pr-3.5 text-[12.5px] transition-[background-color,box-shadow] duration-300",
                      on ? "bg-pw-glass3 font-semibold shadow-[inset_0_0_0_1.5px_var(--pw-text)]" : "bg-pw-glass2 text-pw-muted shadow-[inset_0_0_0_1px_var(--pw-line)]",
                    )}
                  >
                    <span className="grid h-6 min-w-6 place-items-center rounded-full bg-pw-well px-1 text-[12px]">{sample}</span>
                    {label}
                  </button>
                );
              })}
            </div>
            <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-pw-line pt-4">
              <span className="text-[13px] font-semibold">Other scripts</span>
              <Segmented
                label="What to do with other scripts"
                small
                value={draft.unexpected_script_action}
                onChange={(v) => set("unexpected_script_action", v)}
                options={[
                  { value: "flag", label: "Add risk (+40)" },
                  { value: "block", label: "Block" },
                ]}
              />
              <span className="text-[12px] text-pw-faint">
                {draft.allowed_scripts.length === 0 ? "No restriction: every language is accepted." : `Allowed: ${draft.allowed_scripts.join(", ")}`}
              </span>
            </div>
          </Card>

          <Card i={4} title="PII types" subtitle="Which kinds of sensitive data are detected and redacted" className="lg:col-span-2">
            <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
              {PII_TYPES.map((type) => {
                const on = draft.pii_types.includes(type);
                return (
                  <button
                    key={type}
                    type="button"
                    role="checkbox"
                    aria-checked={on}
                    onClick={() => set("pii_types", on ? draft.pii_types.filter((t) => t !== type) : [...draft.pii_types, type])}
                    className={cx(
                      "flex items-center gap-3 rounded-[16px] p-3 text-left transition-[background-color,box-shadow] duration-300",
                      on ? "bg-pw-glass3 shadow-[inset_0_0_0_1.5px_var(--pw-text)]" : "bg-pw-glass2 shadow-[inset_0_0_0_1px_var(--pw-line)]",
                    )}
                  >
                    <span className={cx("grid h-5 w-5 flex-none place-items-center rounded-md text-[11px] font-bold", on ? "bg-pw-pill text-pw-onpill" : "shadow-[inset_0_0_0_1.5px_var(--pw-line-2)]")}>{on ? "✓" : ""}</span>
                    <span className="min-w-0">
                      <b className="block text-[13px] font-semibold">{PII_LABELS[type]}</b>
                      <span className="font-mono text-[10.5px] text-pw-faint">{type}</span>
                    </span>
                  </button>
                );
              })}
            </div>
          </Card>
        </div>
      )}

      {/* the save bar rises while the draft differs from the saved policy */}
      <AnimatePresence>
        {dirty && (
          <motion.div
            role="region"
            aria-label="Unsaved changes"
            className="float sticky bottom-[96px] z-20 mt-4 flex items-center gap-2 rounded-full p-1.5 pl-5 lg:bottom-3"
            initial={{ opacity: 0, y: 40 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 30, transition: { duration: 0.25 } }}
            transition={{ duration: 0.5, ease: CALM }}
          >
            <span className="min-w-0 flex-1 truncate text-[13.5px] font-semibold">Unsaved policy changes</span>
            <Button variant="ghost" size="sm" onClick={() => remote.data && setDraft(remote.data)}>
              Discard
            </Button>
            <Button variant="primary" size="sm" onClick={save} loading={saving}>
              Save policy
            </Button>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
