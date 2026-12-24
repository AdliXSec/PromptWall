import { KeyRound } from "lucide-react";
import { useState } from "react";
import { ApiError, api, getSettings, saveSettings } from "../lib/api";
import { Button, ErrorBanner, inputClass, useToast } from "./ui";

/** What the admin key is, in the words of the server's mode. */
export function KeyHint({ hosted }: { hosted: boolean }) {
  return hosted ? (
    <>
      Your workspace <b>admin key</b> (starts with <code className="font-mono">pw_admin_</code>), shown once when the workspace was created, or a <b>view-only key</b> (<code className="font-mono">pw_view_</code>). The server&apos;s{" "}
      <code className="font-mono">ADMIN_API_KEY</code> is the operator key and does not open a workspace.
    </>
  ) : (
    <>
      The value of <code className="font-mono">ADMIN_API_KEY</code> in <code className="font-mono">backend/.env</code>.
    </>
  );
}

/** Asks for the admin key and checks it against the server before keeping it. */
export function KeySignIn({ hosted, rejected = false, onDone }: { hosted: boolean; rejected?: boolean; onDone?: () => void }) {
  const toast = useToast();
  const [key, setKey] = useState("");
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<ApiError | Error | null>(rejected ? new Error("The admin key saved in this browser was rejected. Enter the current one.") : null);

  const signIn = async () => {
    const previous = getSettings();
    setChecking(true);
    setError(null);
    saveSettings({ ...previous, adminKey: key.trim() });
    try {
      await api.getPolicy();
      toast("Signed in");
      setKey("");
      onDone?.();
    } catch (err) {
      saveSettings(previous);
      const status = err instanceof ApiError ? err.status : 0;
      const operatorKey = status === 403 && hosted;
      setError(
        operatorKey
          ? new Error("That is the operator key. It manages workspaces but cannot open one: use a workspace admin key (pw_admin_…).")
          : status === 401 || status === 403
            ? new Error("That key was rejected. Check that you copied the whole value.")
            : (err as Error),
      );
    } finally {
      setChecking(false);
    }
  };

  return (
    <form
      className="grid gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        void signIn();
      }}
    >
      <p className="text-[13px] text-pw-muted">
        <KeyHint hosted={hosted} /> It is stored in this browser only.
      </p>
      <ErrorBanner error={error} />
      <div className="flex flex-wrap gap-2">
        <input
          type="password"
          autoComplete="off"
          value={key}
          onChange={(e) => setKey(e.target.value)}
          className={inputClass + " min-w-0 flex-1 font-mono text-[12.5px]"}
          placeholder={hosted ? "pw_admin_… or pw_view_…" : "ADMIN_API_KEY"}
          aria-label="Admin key"
        />
        <Button type="submit" variant="primary" loading={checking} disabled={key.trim().length < 8} icon={<KeyRound className="h-4 w-4" />}>
          Sign in
        </Button>
      </div>
    </form>
  );
}
