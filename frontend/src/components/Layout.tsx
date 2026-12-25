import {
  Activity,
  Bell,
  BookOpen,
  BrainCircuit,
  FlaskConical,
  KeyRound,
  Moon,
  ScanSearch,
  ScrollText,
  ShieldAlert,
  SlidersHorizontal,
  Snowflake,
  Sun,
  TextSearch,
  type LucideIcon,
} from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { api, publicBaseUrl, useSettings } from "../lib/api";
import { setTheme, useAppearance } from "../lib/appearance";
import { PUBLIC_ROUTES, navigate, useAsync, type Route, type SocketStatus } from "../lib/hooks";
import { timeAgo, truncate } from "../lib/format";
import type { TelemetryEvent } from "../lib/types";
import { Festive, useFestive } from "./Festive";
import { CALM, EXPO, Odometer, cx } from "./ui";
import { Welcome } from "./Welcome";

const TRY_TAB = { route: "try" as Route, label: "Try it", icon: ScanSearch };
const TABS: Array<{ route: Route; label: string; icon: LucideIcon }> = [
  { route: "overview", label: "Overview", icon: Activity },
  { route: "inspector", label: "Inspector", icon: TextSearch },
  { route: "logs", label: "Audit log", icon: ScrollText },
  { route: "patterns", label: "Threat memory", icon: BrainCircuit },
  { route: "policy", label: "Policy", icon: SlidersHorizontal },
  { route: "evaluation", label: "Evaluation", icon: FlaskConical },
];

const SOCKET: Record<SocketStatus, { text: string; color: string }> = {
  open: { text: "Live", color: "var(--pw-ok)" },
  connecting: { text: "Connecting", color: "var(--pw-warn)" },
  closed: { text: "Offline", color: "var(--pw-faint)" },
  unauthorized: { text: "Admin key needed", color: "var(--pw-bad)" },
};

function Logo({ className }: { className?: string }) {
  // A wall of offset bricks with a gap: the firewall
  return (
    <svg viewBox="0 0 24 24" className={className} aria-hidden="true" fill="currentColor">
      <rect x="3" y="4" width="8" height="4.5" rx="1.2" />
      <rect x="13" y="4" width="8" height="4.5" rx="1.2" />
      <rect x="3" y="10" width="3.5" height="4.5" rx="1.2" />
      <rect x="8.5" y="10" width="7" height="4.5" rx="1.2" opacity=".45" />
      <rect x="17.5" y="10" width="3.5" height="4.5" rx="1.2" />
      <rect x="3" y="16" width="8" height="4.5" rx="1.2" />
      <rect x="13" y="16" width="8" height="4.5" rx="1.2" />
    </svg>
  );
}

function PillTabs({ route, id, tabs }: { route: Route; id: string; tabs: Array<{ route: Route; label: string; icon: LucideIcon }> }) {
  return (
    <nav aria-label="Primary" className="noscroll min-w-0 max-w-full overflow-x-auto rounded-full bg-pw-glass shadow-[inset_0_0_0_1px_var(--pw-rim)]">
      <div className="relative flex w-max gap-0.5 p-1">
        {tabs.map(({ route: r, label, icon: Icon }) => {
          const on = r === route;
          return (
            <a
              key={r}
              href={`#/${r}`}
              aria-current={on ? "page" : undefined}
              className={cx(
                "relative inline-flex items-center gap-2 whitespace-nowrap rounded-full px-4 py-2.5 text-[13.5px] font-semibold transition-colors",
                on ? "text-pw-onpill" : "hover:bg-pw-well",
              )}
            >
              {on && <motion.span layoutId={`primary-tab-${id}`} className="absolute inset-0 rounded-full bg-pw-pill" transition={{ duration: 0.5, ease: EXPO }} />}
              <Icon size={16} className="relative z-[1] max-2xl:hidden" aria-hidden="true" />
              <span className="relative z-[1]">{label}</span>
            </a>
          );
        })}
      </div>
    </nav>
  );
}

function AlertsPanel({ alerts, onClose }: { alerts: TelemetryEvent[]; onClose: () => void }) {
  return (
    <motion.div
      role="dialog"
      aria-label="Recent blocked events"
      className="float overflow-hidden rounded-[22px] text-pw-text"
      initial={{ opacity: 0, scale: 0.95, y: 8 }}
      animate={{ opacity: 1, scale: 1, y: 0 }}
      exit={{ opacity: 0, scale: 0.97, y: 4, transition: { duration: 0.15 } }}
      transition={{ duration: 0.35, ease: CALM }}
    >
      <div className="flex items-center justify-between border-b border-pw-line px-4 py-3.5">
        <b className="text-sm font-bold">Blocked, this session</b>
        <a href="#/logs" onClick={onClose} className="text-[12.5px] font-semibold text-pw-primary hover:underline">
          Audit log
        </a>
      </div>
      {alerts.length === 0 ? (
        <p className="px-4 py-6 text-center text-[13px] text-pw-faint">Nothing blocked since this console opened.</p>
      ) : (
        <ul className="m-0 max-h-[360px] list-none overflow-y-auto p-0">
          {alerts.slice(0, 8).map((a, i) => (
            <motion.li key={`${a.log_id}-${i}`} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.04 * i, duration: 0.35 }}>
              <a
                href={a.log_id ? `#/logs/${a.log_id}` : undefined}
                onClick={onClose}
                className="flex gap-[11px] border-b border-pw-line px-4 py-3 last:border-b-0 hover:bg-pw-well"
              >
                <span className="grid h-8 w-8 flex-none place-items-center rounded-full bg-pw-badsoft text-pw-bad">
                  <ShieldAlert size={16} aria-hidden="true" />
                </span>
                <span className="min-w-0">
                  <p className="truncate text-[13.5px]">{truncate(a.preview ?? "", 80)}</p>
                  <small className="text-xs text-pw-faint">
                    score {a.risk_score} · {(a.owasp_tags ?? []).join(", ") || a.direction} · {a.timestamp ? timeAgo(a.timestamp) : ""}
                  </small>
                </span>
              </a>
            </motion.li>
          ))}
        </ul>
      )}
    </motion.div>
  );
}

export function Layout({
  route,
  socket,
  events,
  subscribe,
  children,
}: {
  route: Route;
  socket: SocketStatus;
  events: TelemetryEvent[];
  subscribe: (fn: (e: TelemetryEvent) => void) => () => void;
  children: ReactNode;
}) {
  const settings = useSettings();
  const { theme } = useAppearance();
  const festive = useFestive();
  const health = useAsync(() => api.health(), [], 30_000);
  // Fails with 401 when the key saved in this browser is wrong or was revoked.
  const workspace = useAsync(() => (settings.adminKey ? api.workspace() : Promise.resolve(null)), []);
  const keyRejected = Boolean(settings.adminKey) && (workspace.error?.status === 401 || workspace.error?.status === 403);
  const hosted = health.data?.multi_tenant ?? false;
  const connected = (Boolean(settings.adminKey) && !keyRejected) || (health.data ? !health.data.admin_auth : false);
  // The playground is for visitors without a workspace; a signed-in console has the Inspector.
  const tabs = health.data?.public_playground && !connected ? [TRY_TAB, ...TABS] : TABS;
  // Ask for the admin key instead of showing a page that can only fail with 401.
  const needsKey = hosted || Boolean(health.data?.admin_auth);
  const gated = needsKey && (!settings.adminKey || keyRejected) && !PUBLIC_ROUTES.includes(route);
  const stats = useAsync(() => api.stats(24).catch(() => null), [], 60_000);
  const [liveCount, setLiveCount] = useState<number | null>(null);
  const [bell, setBell] = useState(false);
  const [seen, setSeen] = useState(0);
  const dockRef = useRef<HTMLElement>(null);

  // Events in the last 24 h, counting up as new ones stream in.
  useEffect(() => {
    if (stats.data) setLiveCount(stats.data.total_events);
  }, [stats.data]);
  useEffect(() => subscribe((e) => e.type === "inspection" && setLiveCount((n) => (n ?? 0) + 1)), [subscribe]);

  const alerts = events.filter((e) => e.verdict === "BLOCK");
  const unread = Math.max(0, alerts.length - seen);
  useEffect(() => {
    if (bell) setSeen(alerts.length);
  }, [bell, alerts.length]);
  useEffect(() => {
    if (!bell) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setBell(false);
    const onDown = (e: PointerEvent) => !dockRef.current?.contains(e.target as Node) && setBell(false);
    window.addEventListener("keydown", onKey);
    window.addEventListener("pointerdown", onDown);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("pointerdown", onDown);
    };
  }, [bell]);

  const live = SOCKET[socket];
  const docsUrl = `${publicBaseUrl(settings)}/docs`;

  return (
    <div className="relative isolate min-h-screen w-full overflow-x-clip lg:h-[100dvh] lg:overflow-hidden">
      <div className="mesh pointer-events-none fixed inset-0 -z-10 overflow-hidden" aria-hidden="true">
        <i />
        <i />
        <i />
      </div>
      {festive.season && festive.on && <Festive />}

      <div className="relative mx-auto flex w-full max-w-[100rem] flex-col lg:h-full">
        {/* the dock: a dark pill at the left edge, a bar at the bottom on small screens */}
        <div className="fixed inset-x-0 bottom-[max(12px,env(safe-area-inset-bottom))] z-40 flex justify-center lg:absolute lg:inset-x-auto lg:bottom-0 lg:left-5 lg:top-0 lg:items-center">
          <motion.nav
            ref={dockRef}
            aria-label="Tools"
            className="relative flex gap-1 rounded-full bg-[var(--pw-dock)] p-1.5 text-[var(--pw-on-dock)] shadow-[0_20px_40px_-18px_rgba(10,20,30,.5)] backdrop-blur-[18px] lg:flex-col lg:p-2"
            initial={{ opacity: 0, scale: 0.9 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ duration: 0.7, ease: EXPO, delay: 0.1 }}
          >
            <a href="#/settings" aria-current={route === "settings" ? "page" : undefined} aria-label="Connection" className="dock-btn">
              <KeyRound size={18} aria-hidden="true" />
              <span className="dock-tip">Connection & keys</span>
            </a>
            <a href={docsUrl} target="_blank" rel="noreferrer" aria-label="API reference (opens in a new tab)" className="dock-btn">
              <BookOpen size={18} aria-hidden="true" />
              <span className="dock-tip">API reference</span>
            </a>
            <span className="mx-1 my-2.5 w-px bg-white/15 lg:mx-2.5 lg:my-1 lg:h-px lg:w-auto" aria-hidden="true" />
            <button type="button" aria-label="Blocked events" aria-expanded={bell} aria-haspopup="dialog" onClick={() => setBell((b) => !b)} className="dock-btn">
              <Bell size={18} aria-hidden="true" />
              {unread > 0 && (
                <span className="absolute right-px top-0.5 h-[18px] min-w-[18px] rounded-full bg-[var(--pw-coral)] px-[5px] text-center text-[11px] font-bold leading-[18px] text-[#13202a]">
                  {unread > 9 ? "9+" : unread}
                </span>
              )}
              <span className="dock-tip">Blocked events</span>
            </button>
            <button
              type="button"
              aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
              onClick={(e) => setTheme(theme === "dark" ? "light" : "dark", e.currentTarget)}
              className="dock-btn"
            >
              <motion.span key={theme} className="inline-flex" initial={{ opacity: 0, scale: 0.8, rotate: -30 }} animate={{ opacity: 1, scale: 1, rotate: 0 }} transition={{ duration: 0.45, ease: CALM }}>
                {theme === "dark" ? <Sun size={18} aria-hidden="true" /> : <Moon size={18} aria-hidden="true" />}
              </motion.span>
              <span className="dock-tip">Theme</span>
            </button>
            {festive.season && (
              <button type="button" aria-label="Snow" aria-pressed={festive.on} onClick={festive.toggle} className="dock-btn">
                <Snowflake size={18} className={festive.on ? undefined : "opacity-40"} aria-hidden="true" />
                <span className="dock-tip">{festive.on ? "Stop the snow" : "Let it snow"}</span>
              </button>
            )}

            <AnimatePresence>
              {bell && (
                <div className="absolute bottom-[calc(100%+10px)] left-1/2 w-[min(380px,calc(100vw-24px))] -translate-x-1/2 lg:bottom-auto lg:left-[calc(100%+14px)] lg:top-1/2 lg:translate-x-0 lg:-translate-y-1/2">
                  <AlertsPanel alerts={alerts} onClose={() => setBell(false)} />
                </div>
              )}
            </AnimatePresence>
          </motion.nav>
        </div>

        {/* top bar */}
        <motion.header
          className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3.5 px-4 pb-3 pt-4 sm:px-6 lg:grid-cols-[auto_1fr_auto] lg:gap-5 lg:pb-5 lg:pl-[104px] lg:pr-7 lg:pt-[22px]"
          initial={{ opacity: 0, y: -10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.7, ease: EXPO }}
        >
          <a href="#/overview" className="inline-flex min-w-0 items-center gap-2.5 rounded-[14px]" aria-label="PromptWall overview">
            <span className="grid h-10 w-10 flex-none place-items-center rounded-[13px] bg-pw-pill text-pw-onpill">
              <Logo className="h-5 w-5" />
            </span>
            <span className="grid min-w-0 leading-[1.2]">
              <b className="truncate text-[17px] font-bold tracking-[-0.02em]">PromptWall</b>
              <small className="whitespace-nowrap text-xs text-pw-muted max-2xl:hidden">LLM security firewall</small>
            </span>
          </a>

          <div className="hidden min-w-0 justify-center lg:flex">
            <PillTabs route={route} id="wide" tabs={tabs} />
          </div>

          <div className="flex items-center gap-2 justify-self-end">
            {health.data && !hosted && health.data.action_mode && (
              <span className="inline-flex h-[34px] items-center gap-1.5 rounded-full bg-pw-glass2 px-3 text-[12.5px] font-semibold shadow-[inset_0_0_0_1px_var(--pw-line)] max-md:hidden lg:max-2xl:hidden" title="Active action mode and upstream">
                <span className="text-pw-faint">mode</span> {health.data.action_mode}
                <span className="text-pw-faint">· upstream</span> {health.data.upstream_mode}
              </span>
            )}
            {hosted && workspace.data && (
              <a href="#/settings" className="inline-flex h-[34px] max-w-[220px] items-center gap-2 rounded-full bg-pw-glass2 px-3 text-[12.5px] font-semibold shadow-[inset_0_0_0_1px_var(--pw-line)] max-md:hidden" title={`Workspace ${workspace.data.id}`}>
                <span className="grid h-5 w-5 flex-none place-items-center rounded-full bg-pw-pill text-[10px] font-bold text-pw-onpill">{workspace.data.name.slice(0, 1).toUpperCase()}</span>
                <span className="truncate">{workspace.data.name}</span>
              </a>
            )}
            {hosted && !settings.adminKey && health.data?.signup_enabled && (
              <a href="#/signup" className="btn btn-ink btn-sm max-sm:hidden">
                Create workspace
              </a>
            )}
            {connected && <span
              className="inline-flex h-[34px] items-center gap-[7px] rounded-full bg-[var(--pw-mint)] pl-3 pr-[13px] text-[13.5px] font-semibold text-[#13202a]"
              title={`Telemetry: ${live.text}. Events inspected in the last 24 hours.`}
            >
              <span className={cx("relative h-[7px] w-[7px] rounded-full", socket === "open" && "ping")} style={{ background: socket === "open" ? "currentColor" : live.color }} aria-hidden="true" />
              {liveCount !== null ? <Odometer value={liveCount} /> : <span>—</span>}
              <span className="sr-only">{liveCount} events in the last 24 hours, telemetry {live.text}</span>
              <span className="font-medium max-sm:hidden">{socket === "open" ? "events · 24h" : live.text}</span>
            </span>}
          </div>

          <div className="col-span-2 lg:hidden">
            <PillTabs route={route} id="narrow" tabs={tabs} />
          </div>
        </motion.header>

        <main className="min-w-0 flex-1 px-4 pb-[120px] sm:px-6 lg:overflow-y-auto lg:pb-10 lg:pl-[104px] lg:pr-7">
          {health.error && (
            <div className="mb-4 rounded-[18px] bg-pw-badsoft px-4 py-2.5 text-[13px] font-semibold text-pw-bad" role="alert">
              The PromptWall backend is unreachable. Start it, or fix the API base URL on the{" "}
              <button className="underline" onClick={() => navigate("settings")}>
                Connection
              </button>{" "}
              page.
            </div>
          )}
          {health.data && !health.data.admin_auth && (
            <div className="mb-4 rounded-[18px] bg-pw-warnsoft px-4 py-2.5 text-[13px] font-semibold text-pw-warn">
              ADMIN_API_KEY is not set: anyone who can reach the backend can change policy and read logs. Fine for local development only.
            </div>
          )}
          <AnimatePresence mode="wait" initial={false}>
            <motion.div key={gated ? "welcome" : route} exit={{ opacity: 0, y: -8, transition: { duration: 0.18 } }}>
              {gated ? (
                <Welcome hosted={hosted} signup={health.data?.signup_enabled ?? false} playground={health.data?.public_playground ?? false} rejected={keyRejected} />
              ) : (
                children
              )}
            </motion.div>
          </AnimatePresence>
        </main>
      </div>
    </div>
  );
}
