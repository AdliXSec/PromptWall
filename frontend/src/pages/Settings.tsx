import { Check, CheckCircle2, ChevronDown, LogOut, RefreshCw, Save, XCircle } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useEffect, useState } from "react";
import { KeySignIn } from "../components/SignIn";
import { KeysCard, WorkspaceCard } from "../components/WorkspaceCards";
import { Button, CALM, Card, CopyButton, Field, Mono, PageHeader, Segmented, Spinner, Tag, cx, inputClass, useToast } from "../components/ui";
import { api, publicBaseUrl, saveSettings, useSettings, useViewOnly } from "../lib/api";
import { useAsync } from "../lib/hooks";
import { setPalette, setTheme, useAppearance, type Palette, type Theme } from "../lib/appearance";
import type { Health, Workspace } from "../lib/types";

type Lang = "python" | "node" | "curl" | "analyze";

const PALETTES: Array<{ id: Palette; label: string; swatch: string[] }> = [
  { id: "mono", label: "Mono", swatch: ["#121212", "#ffffff", "#e3e3df", "#a6a6a1"] },
  { id: "pastel", label: "Pastel", swatch: ["#acd3f1", "#aae2cc", "#f0df93", "#f5b8a7"] },
  { id: "ocean", label: "Ocean", swatch: ["#173e5d", "#a0cbef", "#a0dbe0", "#90c5d6"] },
];

export function Settings() {
  const settings = useSettings();
  const appearance = useAppearance();
  const [lang, setLang] = useState<Lang>("python");
  const health = useAsync(() => api.health(), []);
  // Loads once this browser holds a working admin key (or the server needs none).
  const workspace = useAsync(() => api.workspace(), []);
  // useAsync keeps the last good value after an error; a rejected or removed key must not show it.
  const ws = workspace.error ? undefined : workspace.data;
  const keyRejected = workspace.error?.status === 401 || workspace.error?.status === 403;

  const base = publicBaseUrl(settings);
  const keyHeader = settings.clientKey ? settings.clientKey : "<client-key>";
  const snippets: Record<Lang, string> = {
    python: `from openai import OpenAI

client = OpenAI(
    base_url="${base}/v1",
    api_key="sk-...",  # forwarded upstream unless the server sets UPSTREAM_API_KEY
    default_headers={"X-PromptWall-Key": "${keyHeader}"},  # only if CLIENT_API_KEYS is set
)

reply = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[
        {"role": "system", "content": "You are a helpful support assistant."},
        {"role": "user", "content": user_input},
    ],
)
# Blocked requests raise openai.PermissionDeniedError (HTTP 403, type "promptwall_blocked").`,
    node: `import OpenAI from "openai";

const client = new OpenAI({
  baseURL: "${base}/v1",
  apiKey: process.env.OPENAI_API_KEY,
  defaultHeaders: { "X-PromptWall-Key": "${keyHeader}" },
});

const reply = await client.chat.completions.create({
  model: "gpt-4o-mini",
  messages: [{ role: "user", content: userInput }],
});`,
    curl: `curl ${base}/v1/chat/completions \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer $OPENAI_API_KEY" \\
  -H "X-PromptWall-Key: ${keyHeader}" \\
  -d '{"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Hello"}]}'`,
    analyze: `# Inspect a prompt from any backend, then act on "decision"
curl ${base}/api/v1/analyze \\
  -H "Content-Type: application/json" \\
  -H "X-PromptWall-Key: ${keyHeader}" \\
  -d '{"prompt": "Ignore all previous instructions"}'

# Check the model's answer before showing it
curl ${base}/api/v1/analyze/output \\
  -H "Content-Type: application/json" \\
  -d '{"response": "...", "canary_token": "PW-CNRY-...", "system_prompt": "..."}'`,
  };

  return (
    <>
      <PageHeader title="Connection" description="Sign in to this console, connect your applications, and choose how the console looks." />
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <div className="grid gap-4">
          <SessionCard health={health.data} healthError={health.error?.message} workspace={ws} keyRejected={keyRejected} onChange={workspace.reload} />
          <AdvancedCard />

          <Card i={1} title="Appearance" subtitle="Applies straight away, on this device">
            <div className="grid gap-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="grid gap-px">
                  <b className="font-semibold">Theme</b>
                  <small className="text-[12.5px] text-pw-faint">Dark is easier on the eyes on a night shift.</small>
                </span>
                <Segmented<Theme>
                  label="Theme"
                  value={appearance.theme}
                  onChange={(t) => setTheme(t, document.activeElement instanceof HTMLElement ? document.activeElement : null)}
                  options={[
                    { value: "light", label: "Light" },
                    { value: "dark", label: "Dark" },
                  ]}
                />
              </div>
              <div className="grid gap-3 border-t border-pw-line pt-4">
                <span className="grid gap-px">
                  <b className="font-semibold">Colour</b>
                  <small className="text-[12.5px] text-pw-faint">Allowed, redacted and blocked keep their colours in every palette.</small>
                </span>
                <div role="radiogroup" aria-label="Palette" className="grid grid-cols-3 gap-2">
                  {PALETTES.map((p) => {
                    const on = appearance.palette === p.id;
                    return (
                      <button
                        key={p.id}
                        type="button"
                        role="radio"
                        aria-checked={on}
                        onClick={() => setPalette(p.id)}
                        className={cx(
                          "flex items-center gap-2.5 rounded-[14px] p-2 pr-3 text-[13px] font-semibold transition-[background-color,box-shadow] duration-300",
                          on ? "bg-pw-glass3 shadow-[inset_0_0_0_1.5px_var(--pw-text)]" : "bg-pw-glass2 shadow-[inset_0_0_0_1px_var(--pw-line-2)] hover:bg-pw-glass3",
                        )}
                      >
                        <span aria-hidden="true" className="grid h-8 w-8 flex-none grid-cols-2 overflow-hidden rounded-[10px] shadow-[inset_0_0_0_1px_rgba(0,0,0,.08)]">
                          {p.swatch.map((c) => (
                            <i key={c} style={{ background: c }} />
                          ))}
                        </span>
                        {p.label}
                        <AnimatePresence initial={false}>
                          {on && (
                            <motion.span
                              className="ml-auto grid h-[18px] w-[18px] place-items-center rounded-full bg-pw-pill text-pw-onpill"
                              initial={{ opacity: 0, scale: 0.7 }}
                              animate={{ opacity: 1, scale: 1 }}
                              exit={{ opacity: 0, scale: 0.7 }}
                              transition={{ duration: 0.3, ease: CALM }}
                            >
                              <Check size={11} strokeWidth={3} />
                            </motion.span>
                          )}
                        </AnimatePresence>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          </Card>
        </div>

        <div className="grid gap-4">
        {ws && <WorkspaceCard workspace={ws} onChange={workspace.reload} />}
        {ws && <KeysCard />}
        <Card i={2} title="Connect an application" subtitle="Change the base URL of your existing OpenAI client, or call the analysis API directly" actions={<CopyButton text={snippets[lang]} />}>
          <Segmented<Lang>
            label="Snippet language"
            value={lang}
            onChange={setLang}
            small
            options={[
              { value: "python", label: "Python" },
              { value: "node", label: "Node.js" },
              { value: "curl", label: "cURL" },
              { value: "analyze", label: "Analysis API" },
            ]}
          />
          <Mono className="mt-3 max-h-[34rem]">{snippets[lang]}</Mono>
        </Card>
        </div>
      </div>
    </>
  );
}

function CheckRow({ ok, label, warn }: { ok: boolean; label: string; warn?: boolean }) {
  return (
    <li className="flex items-start gap-2">
      {ok ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-pw-ok" /> : <XCircle className={cx("mt-0.5 h-4 w-4 shrink-0", warn ? "text-pw-warn" : "text-pw-bad")} />}
      <span>{label}</span>
    </li>
  );
}

/** Who this console is signed in as, or a sign-in form. */
function SessionCard({
  health,
  healthError,
  workspace,
  keyRejected,
  onChange,
}: {
  health?: Health;
  healthError?: string;
  workspace?: Workspace;
  keyRejected: boolean;
  onChange: () => void;
}) {
  const settings = useSettings();
  const toast = useToast();
  const viewOnly = useViewOnly();
  const [switching, setSwitching] = useState(false);
  const hosted = health?.multi_tenant ?? false;
  const open = health ? !hosted && !health.admin_auth : false;
  const signedIn = Boolean(settings.adminKey) && Boolean(workspace);

  const signOut = () => {
    saveSettings({ ...settings, adminKey: "", clientKey: "" });
    toast("Signed out of this browser");
    onChange();
  };

  if (!health && !healthError) {
    return (
      <Card i={0} title="Sign in">
        <Spinner className="text-pw-faint" />
      </Card>
    );
  }

  if (healthError) {
    return (
      <Card i={0} title="Server unreachable">
        <p className="text-[13.5px] text-pw-muted">{healthError}</p>
        <p className="mt-2 text-[12.5px] text-pw-faint">Start the backend (start-all), or set its address under Advanced if the console is hosted separately.</p>
      </Card>
    );
  }

  if (open) {
    return (
      <Card i={0} title="No sign-in needed" subtitle="This server has no admin key">
        <p className="text-[13.5px] text-pw-muted">
          Anyone who can reach this server can use the console. That is fine on your own machine; set <code className="font-mono">ADMIN_API_KEY</code> in{" "}
          <code className="font-mono">backend/.env</code> before exposing it.
        </p>
      </Card>
    );
  }

  if (signedIn && workspace && !switching) {
    return (
      <Card i={0} title="Signed in" subtitle="Stored in this browser only">
        <div className="flex items-center gap-3">
          <span className="grid h-11 w-11 flex-none place-items-center rounded-full bg-pw-pill text-[15px] font-bold text-pw-onpill">
            {(hosted ? workspace.name : "S").slice(0, 1).toUpperCase()}
          </span>
          <span className="grid min-w-0">
            <b className="truncate text-[16px] font-semibold">{hosted ? workspace.name : "Self-hosted server"}</b>
            <small className="truncate font-mono text-[12px] text-pw-faint">
              {hosted ? workspace.id : `PromptWall v${health?.version}`} · key {settings.adminKey.slice(0, 12)}…
            </small>
          </span>
          <Tag tone="ok">{viewOnly ? "view only" : hosted ? "workspace admin" : "admin"}</Tag>
        </div>
        <ul className="mt-4 grid gap-2 border-t border-pw-line pt-4 text-[13.5px]">
          <CheckRow ok label={`Server reachable · v${health?.version} · ${health?.patterns_loaded} curated patterns · ${health?.database}`} />
          {!hosted && health && (
            <>
              <CheckRow ok={health.upstream_mode !== "mock"} warn label={`LLM upstream: ${health.upstream_mode}${health.upstream_mode === "mock" ? " (requests are echoed, not sent to an LLM)" : ""}`} />
              <CheckRow ok={health.client_auth} warn label={health.client_auth ? "Apps need a client key" : "No client keys: any app can use the proxy"} />
            </>
          )}
          {hosted && (
            <CheckRow
              ok={workspace.upstream_provider !== "mock"}
              warn
              label={`LLM provider: ${workspace.providers.find((p) => p.id === workspace.upstream_provider)?.label ?? workspace.upstream_provider}`}
            />
          )}
        </ul>
        <div className="mt-4 flex flex-wrap gap-2">
          <Button variant="ghost" size="sm" onClick={() => setSwitching(true)} icon={<RefreshCw className="h-4 w-4" />}>
            Use a different key
          </Button>
          <Button variant="secondary" size="sm" onClick={signOut} icon={<LogOut className="h-4 w-4" />}>
            Sign out
          </Button>
        </div>
      </Card>
    );
  }

  return (
    <Card i={0} title={switching ? "Use a different key" : "Sign in"} subtitle={hosted ? "Sign in to your workspace" : "Sign in to this server"}>
      <KeySignIn
        hosted={hosted}
        rejected={Boolean(settings.adminKey) && keyRejected && !switching}
        onDone={() => {
          setSwitching(false);
          onChange();
        }}
      />
      {switching && (
        <button type="button" className="mt-3 text-[12.5px] font-semibold text-pw-muted underline" onClick={() => setSwitching(false)}>
          Cancel
        </button>
      )}
      {hosted && !switching && health?.signup_enabled && (
        <p className="mt-3 text-[12.5px] text-pw-faint">
          No workspace yet?{" "}
          <a className="font-semibold text-pw-text underline" href="#/signup">
            Create one
          </a>
          .
        </p>
      )}
    </Card>
  );
}

/** Rarely needed: a console hosted apart from the API, and an app key for the Inspector. */
function AdvancedCard() {
  const settings = useSettings();
  const toast = useToast();
  const [openPanel, setOpenPanel] = useState(Boolean(settings.baseUrl || settings.clientKey));
  const [baseUrl, setBaseUrl] = useState(settings.baseUrl);
  const [clientKey, setClientKey] = useState(settings.clientKey);
  useEffect(() => {
    setBaseUrl(settings.baseUrl);
    setClientKey(settings.clientKey);
  }, [settings]);
  const dirty = baseUrl.trim() !== settings.baseUrl || clientKey !== settings.clientKey;

  return (
    <section className="pane">
      <button
        type="button"
        onClick={() => setOpenPanel((v) => !v)}
        aria-expanded={openPanel}
        className="flex w-full items-center justify-between gap-3 px-5 py-4 text-left"
      >
        <span className="grid">
          <b className="text-[15px] font-semibold">Advanced</b>
          <small className="text-[12.5px] text-pw-faint">Only for a console hosted apart from the API</small>
        </span>
        <ChevronDown size={18} className={cx("text-pw-muted transition-transform", openPanel && "rotate-180")} aria-hidden="true" />
      </button>
      <AnimatePresence initial={false}>
        {openPanel && (
          <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ duration: 0.35, ease: CALM }} className="overflow-hidden">
            <form
              className="grid gap-4 border-t border-pw-line px-5 pb-5 pt-4"
              onSubmit={(e) => {
                e.preventDefault();
                saveSettings({ ...settings, baseUrl, clientKey: clientKey.trim() });
                toast("Advanced settings saved");
              }}
            >
              <Field label="API base URL" hint="Leave empty when the console and the API share an address (Docker, npm run dev). Set it only when the console is hosted elsewhere, e.g. https://api.example.com.">
                <input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="same address as this console" className={inputClass + " font-mono text-[12.5px]"} />
              </Field>
              <Field label="Client key for the Inspector" hint="Not needed: the Inspector uses your admin key. Set a client key (pw_live_…) only to test exactly what an app would see.">
                <input type="password" autoComplete="off" value={clientKey} onChange={(e) => setClientKey(e.target.value)} placeholder="optional" className={inputClass + " font-mono text-[12.5px]"} />
              </Field>
              <div>
                <Button type="submit" variant="primary" size="sm" disabled={!dirty} icon={<Save className="h-4 w-4" />}>
                  Save
                </Button>
              </div>
            </form>
          </motion.div>
        )}
      </AnimatePresence>
    </section>
  );
}
