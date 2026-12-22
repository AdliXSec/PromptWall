import { ArrowRight, KeyRound, Sparkles } from "lucide-react";
import { Card, PageHeader, Tag } from "../components/ui";
import { useAsync } from "../lib/hooks";
import { api, useSettings } from "../lib/api";
import { PromptInspector } from "./Inspector";

export function Try() {
  const settings = useSettings();
  const health = useAsync(() => api.health(), []);
  const canSignUp = health.data?.signup_enabled;

  const cta = (
    <Card i={4} tone="deep">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0 max-w-xl">
          <h2 className="flex items-center gap-2 text-[17px] font-semibold">
            <Sparkles size={18} aria-hidden="true" /> Protect your own chatbot
          </h2>
          <p className="mt-1 text-[13px] text-pw-muted">
            A free workspace gives you API keys, your own policy and audit log, live telemetry, and an OpenAI-compatible proxy: change one line (
            <code className="font-mono">base_url</code>) in your app.
          </p>
        </div>
        {settings.adminKey ? (
          <a href="#/overview" className="btn btn-ink">
            Open your console <ArrowRight size={16} aria-hidden="true" />
          </a>
        ) : canSignUp ? (
          <a href="#/signup" className="btn btn-ink">
            Create a free workspace <ArrowRight size={16} aria-hidden="true" />
          </a>
        ) : (
          <a href="#/settings" className="btn btn-ink">
            <KeyRound size={16} aria-hidden="true" /> Connect with a key
          </a>
        )}
      </div>
    </Card>
  );

  return (
    <>
      <PageHeader
        title="Try PromptWall"
        aside={<Tag tone="ok">No account needed</Tag>}
        description="Paste any prompt and see what PromptWall finds: prompt injection, jailbreaks, smuggled code, encoded payloads, system-prompt extraction and personal data. This playground uses the default policy and stores nothing."
      />
      {health.data && !health.data.public_playground ? (
        <Card>
          <p className="text-[13.5px] text-pw-muted">The public playground is turned off on this server. Use the Inspector with your workspace key instead.</p>
        </Card>
      ) : (
        <PromptInspector publicMode cta={cta} />
      )}
    </>
  );
}
