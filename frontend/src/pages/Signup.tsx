import { AlertTriangle, ArrowRight, Building2, Check } from "lucide-react";
import { motion } from "motion/react";
import { useState } from "react";
import { Button, CALM, Card, CopyButton, ErrorBanner, Field, PageHeader, inputClass } from "../components/ui";
import { ApiError, api, getSettings, publicBaseUrl, saveSettings } from "../lib/api";
import { navigate, useAsync } from "../lib/hooks";
import type { SignupResult } from "../lib/types";

export function Signup() {
  const health = useAsync(() => api.health(), []);
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [result, setResult] = useState<SignupResult | null>(null);
  const [stored, setStored] = useState(false);

  const submit = () => {
    setSaving(true);
    setError(null);
    api
      .signup(name.trim(), email.trim() || undefined)
      .then(setResult)
      .catch((err: ApiError) => setError(err))
      .finally(() => setSaving(false));
  };

  const open = () => {
    if (!result) return;
    saveSettings({ ...getSettings(), adminKey: result.admin_key, clientKey: result.client_key });
    navigate("overview");
  };

  if (health.data && !health.data.signup_enabled) {
    return (
      <>
        <PageHeader title="Sign up" />
        <Card>
          <p className="text-[13.5px] text-pw-muted">
            This server is self-hosted and has a single workspace, so there is no sign-up. Ask its operator for a key and enter it on the{" "}
            <a className="font-semibold underline" href="#/settings">
              Connection
            </a>{" "}
            page.
          </p>
        </Card>
      </>
    );
  }

  if (result) {
    const base = publicBaseUrl();
    return (
      <>
        <PageHeader title="Your workspace is ready" />
        <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,7fr)_minmax(0,5fr)]">
          <Card title={result.workspace.name} subtitle={`Workspace ${result.workspace.id}`}>
            <div className="mb-4 flex items-start gap-3 rounded-[16px] bg-pw-warnsoft px-4 py-3 text-[13px] text-pw-warn">
              <AlertTriangle size={16} className="mt-0.5 shrink-0" aria-hidden="true" />
              <p>
                <b>Copy these keys now.</b> They are shown only once: PromptWall stores a hash, so it cannot show them again. You can create new keys later on the
                Connection page.
              </p>
            </div>
            <div className="grid gap-4">
              <KeyBox label="Client key" hint="For your app's backend, in the X-PromptWall-Key header." value={result.client_key} />
              <KeyBox label="Admin key" hint="For this console. Keep it private: it can change your policy and read your logs." value={result.admin_key} />
            </div>
            <label className="mt-5 flex items-center gap-2.5 text-[13.5px] font-semibold">
              <input type="checkbox" checked={stored} onChange={(e) => setStored(e.target.checked)} className="h-4 w-4 accent-[var(--pw-pill)]" />
              I have stored both keys somewhere safe
            </label>
            <div className="mt-4">
              <Button variant="primary" disabled={!stored} onClick={open} icon={<ArrowRight className="h-4 w-4" />}>
                Open my console
              </Button>
            </div>
          </Card>
          <Card i={1} title="Connect your chatbot" subtitle="Your OpenAI client, one line changed">
            <pre className="overflow-auto whitespace-pre rounded-[16px] bg-pw-well p-3.5 font-mono text-[11.5px] leading-relaxed">{`client = OpenAI(
    base_url="${base}/v1",
    api_key="<your LLM key>",
    default_headers={
        "X-PromptWall-Key": "${result.client_key.slice(0, 14)}…",
    },
)`}</pre>
            <p className="mt-3 text-[12.5px] text-pw-faint">
              New workspaces start with the <b>mock</b> upstream, which echoes requests, so you can try the proxy without an LLM key. Pick OpenAI, Groq, Gemini and others on the
              Connection page.
            </p>
          </Card>
        </div>
      </>
    );
  }

  return (
    <>
      <PageHeader title="Create a workspace" description="A free, isolated workspace: your own keys, policy, audit log, threat memory and live telemetry. Nobody else can see your traffic." />
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,6fr)_minmax(0,6fr)]">
        <Card title="Workspace details">
          <form
            className="grid gap-4"
            onSubmit={(e) => {
              e.preventDefault();
              submit();
            }}
          >
            <ErrorBanner error={error} />
            <Field label="Name" hint="Your company, product or project.">
              <input required minLength={2} maxLength={80} value={name} onChange={(e) => setName(e.target.value)} className={inputClass} placeholder="Acme Support Bot" />
            </Field>
            <Field label="Email (optional)" hint="Only stored with the workspace, for contacting you about it.">
              <input type="email" maxLength={200} value={email} onChange={(e) => setEmail(e.target.value)} className={inputClass} placeholder="you@company.com" />
            </Field>
            <div>
              <Button type="submit" variant="primary" loading={saving} disabled={name.trim().length < 2} icon={<Building2 className="h-4 w-4" />}>
                Create workspace
              </Button>
            </div>
          </form>
        </Card>
        <Card i={1} title="What you get">
          <ul className="grid gap-3">
            {[
              "An OpenAI-compatible proxy: inbound inspection, PII redaction, canary token, outbound leak checks",
              "The analysis API for any backend or LLM",
              "Your own policy, threat memory and audit log, isolated from every other workspace",
              "Your LLM key is forwarded per request and never stored",
            ].map((t, i) => (
              <motion.li key={t} className="flex gap-2.5 text-[13.5px]" initial={{ opacity: 0, x: -8 }} animate={{ opacity: 1, x: 0 }} transition={{ duration: 0.45, ease: CALM, delay: 0.2 + i * 0.06 }}>
                <span className="mt-0.5 grid h-5 w-5 flex-none place-items-center rounded-full bg-pw-oksoft text-pw-ok">
                  <Check size={12} strokeWidth={3} aria-hidden="true" />
                </span>
                {t}
              </motion.li>
            ))}
          </ul>
        </Card>
      </div>
    </>
  );
}

function KeyBox({ label, hint, value }: { label: string; hint: string; value: string }) {
  return (
    <div>
      <div className="flex items-center justify-between">
        <span className="text-[12.5px] font-semibold text-pw-muted">{label}</span>
        <CopyButton text={value} />
      </div>
      <code className="mt-1 block break-all rounded-[14px] bg-pw-well px-3.5 py-2.5 font-mono text-[12.5px]">{value}</code>
      <p className="mt-1 text-[12px] text-pw-faint">{hint}</p>
    </div>
  );
}
