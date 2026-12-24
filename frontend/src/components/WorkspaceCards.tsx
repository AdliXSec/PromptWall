import { KeyRound, Plus, Trash2 } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useEffect, useState } from "react";
import { ApiError, api } from "../lib/api";
import { useAsync } from "../lib/hooks";
import { timeAgo } from "../lib/format";
import type { ApiKey, Workspace } from "../lib/types";
import { Button, CALM, Card, CopyButton, ErrorBanner, Field, Segmented, Tag, cx, inputClass, useChangeRefused, useToast } from "./ui";

export function WorkspaceCard({ workspace, onChange }: { workspace: Workspace; onChange: () => void }) {
  const toast = useToast();
  const refused = useChangeRefused();
  const [name, setName] = useState(workspace.name);
  const [provider, setProvider] = useState(workspace.upstream_provider ?? "mock");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  useEffect(() => {
    setName(workspace.name);
    setProvider(workspace.upstream_provider ?? "mock");
  }, [workspace]);

  const dirty = name.trim() !== workspace.name || (workspace.multi_tenant && provider !== workspace.upstream_provider);
  const save = () => {
    if (refused()) return;
    setSaving(true);
    setError(null);
    api
      .updateWorkspace({ name: name.trim(), ...(workspace.multi_tenant ? { upstream_provider: provider } : {}) })
      .then(() => {
        toast("Workspace saved");
        onChange();
      })
      .catch((err: ApiError) => setError(err))
      .finally(() => setSaving(false));
  };

  return (
    <Card title="Workspace" subtitle={<span className="font-mono">{workspace.id}</span>}>
      <div className="grid gap-4">
        <ErrorBanner error={error} />
        <Field label="Name">
          <input value={name} onChange={(e) => setName(e.target.value)} className={inputClass} maxLength={80} />
        </Field>
        {workspace.multi_tenant && (
          <Field
            label="LLM provider for the proxy"
            hint="Requests to /v1 go here. Your app sends its own provider key in the Authorization header; PromptWall forwards it and never stores it. Mock echoes requests for testing."
          >
            <select value={provider} onChange={(e) => setProvider(e.target.value)} className={inputClass}>
              {workspace.providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
          </Field>
        )}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-[12.5px] text-pw-faint">Rate limit: {workspace.rate_limit_per_minute} requests / minute</span>
          <Button variant="primary" size="sm" disabled={!dirty || name.trim().length < 2} loading={saving} onClick={save}>
            Save
          </Button>
        </div>
      </div>
    </Card>
  );
}

export function KeysCard() {
  const toast = useToast();
  const refused = useChangeRefused();
  const keys = useAsync(() => api.listKeys(), []);
  const [kind, setKind] = useState<ApiKey["kind"]>("client");
  const [label, setLabel] = useState("");
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [fresh, setFresh] = useState<(ApiKey & { key: string }) | null>(null);

  const create = () => {
    if (refused()) return;
    setCreating(true);
    setError(null);
    api
      .createKey(kind, label.trim())
      .then((k) => {
        setFresh(k);
        setLabel("");
        keys.reload();
      })
      .catch((err: ApiError) => setError(err))
      .finally(() => setCreating(false));
  };

  const revoke = (k: ApiKey) => {
    if (refused()) return;
    if (!window.confirm(`Revoke ${k.kind} key ${k.prefix}…? Apps or people using it stop working immediately.`)) return;
    api
      .revokeKey(k.id)
      .then(() => {
        toast(`Key ${k.prefix}… revoked`);
        keys.reload();
      })
      .catch((err: ApiError) => toast(err.message, "bad"));
  };

  const active = (keys.data?.items ?? []).filter((k) => !k.revoked_at);
  const revoked = (keys.data?.items ?? []).filter((k) => k.revoked_at);

  return (
    <Card
      title="API keys of this workspace"
      subtitle="Client keys are for your apps; admin keys open this console; view-only keys open it too, but can change nothing. Only the first characters are shown: full keys are stored hashed and cannot be displayed again."
    >
      <div className="grid gap-4">
        <ErrorBanner error={keys.error ?? error} />
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            create();
          }}
        >
          <Segmented<ApiKey["kind"]>
            small
            label="Key type"
            value={kind}
            onChange={setKind}
            options={[
              { value: "client", label: "Client" },
              { value: "admin", label: "Admin" },
              { value: "viewer", label: "View only" },
            ]}
          />
          <input value={label} onChange={(e) => setLabel(e.target.value)} maxLength={80} placeholder="Label, e.g. production app" className={inputClass + " min-w-0 flex-1"} aria-label="Key label" />
          <Button type="submit" variant="primary" size="sm" loading={creating} icon={<Plus className="h-4 w-4" />}>
            Create
          </Button>
        </form>

        <AnimatePresence>
          {fresh && (
            <motion.div className="rounded-[16px] bg-pw-oksoft p-3.5" initial={{ opacity: 0, y: -6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={{ duration: 0.4, ease: CALM }}>
              <div className="flex items-center justify-between gap-2">
                <b className="text-[13px] text-pw-ok">New {fresh.kind === "viewer" ? "view-only" : fresh.kind} key: copy it now, it will not be shown again</b>
                <CopyButton text={fresh.key} />
              </div>
              <code className="mt-1.5 block break-all rounded-[12px] bg-pw-glass3 px-3 py-2 font-mono text-[12px]">{fresh.key}</code>
              <button type="button" className="mt-2 text-[12px] font-semibold text-pw-ok underline" onClick={() => setFresh(null)}>
                I have copied it
              </button>
            </motion.div>
          )}
        </AnimatePresence>

        {active.length === 0 && !keys.loading ? (
          <p className="text-[13px] text-pw-faint">No keys yet. Keys set in the server environment (ADMIN_API_KEY, CLIENT_API_KEYS) are not listed here.</p>
        ) : (
          <ul className="grid">
            {active.map((k) => (
              <li key={k.id} className="flex flex-wrap items-center gap-3 border-b border-pw-line py-3 last:border-b-0">
                <span className="grid h-9 w-9 flex-none place-items-center rounded-full bg-pw-well">
                  <KeyRound size={16} aria-hidden="true" />
                </span>
                <span className="grid min-w-0 flex-1 basis-[180px]">
                  <b className="flex items-center gap-2 truncate font-mono text-[13px] font-semibold">
                    {k.prefix}…
                    <Tag tone={k.kind === "admin" ? "warn" : "info"}>{k.kind === "viewer" ? "view only" : k.kind}</Tag>
                    {keys.data?.current_key_id === k.id && <Tag tone="ok">this console</Tag>}
                  </b>
                  <small className="truncate text-[12px] text-pw-faint">
                    {k.label || "No label"} · created {timeAgo(k.created_at)} · {k.last_used_at ? `used ${timeAgo(k.last_used_at)}` : "never used"}
                  </small>
                </span>
                {keys.data?.current_key_id === k.id ? (
                  <span className="text-[11.5px] text-pw-faint" title="To replace it, create a new admin key, sign in with it, then revoke this one.">
                    in use
                  </span>
                ) : (
                  <button
                    type="button"
                    onClick={() => revoke(k)}
                    aria-label={`Revoke key ${k.prefix}`}
                    className="grid h-9 w-9 place-items-center rounded-full text-pw-muted transition-colors hover:bg-pw-badsoft hover:text-pw-bad"
                  >
                    <Trash2 size={15} aria-hidden="true" />
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
        {revoked.length > 0 && <p className={cx("text-[12px] text-pw-faint")}>{revoked.length} revoked key(s) hidden.</p>}
      </div>
    </Card>
  );
}
