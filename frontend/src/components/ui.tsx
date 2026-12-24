import { AlertTriangle, Check, Copy, Loader2, X } from "lucide-react";
import { AnimatePresence, animate, motion, useMotionValue, useReducedMotion, useTransform } from "motion/react";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type ReactNode,
} from "react";
import { VIEW_ONLY_MESSAGE, useViewOnly, type ApiError } from "../lib/api";
import type { Decision, Severity } from "../lib/types";

/* motion vocabulary: arrive fast, settle long, never overshoot */
export const EXPO: [number, number, number, number] = [0.16, 1, 0.3, 1];
export const IN_OUT: [number, number, number, number] = [0.65, 0, 0.35, 1];
export const CALM: [number, number, number, number] = [0.22, 1, 0.36, 1];

export function cx(...classes: Array<string | false | null | undefined>): string {
  return classes.filter(Boolean).join(" ");
}

// ----------------------------------------------------------------------------- page structure

/** Letters rise out of a per-word mask. */
export function RiseTitle({ text }: { text: string }) {
  const words = text.split(" ");
  let n = 0;
  return (
    <h1 aria-label={text} className="whitespace-nowrap text-[28px] font-semibold leading-[1.04] tracking-[-0.025em] lg:text-[clamp(28px,2.4vw,38px)]">
      {words.map((w, wi) => (
        <span key={`${text}-${wi}`} aria-hidden="true">
          <span className="-mb-[.08em] inline-block overflow-hidden pb-[.08em] align-top">
            {[...w].map((c, ci) => {
              const delay = n++ * 0.02;
              return (
                <motion.span key={ci} className="inline-block" initial={{ y: "110%" }} animate={{ y: 0 }} transition={{ duration: 0.8, ease: EXPO, delay }}>
                  {c}
                </motion.span>
              );
            })}
          </span>
          {wi < words.length - 1 ? " " : null}
        </span>
      ))}
    </h1>
  );
}

export function PageHeader({ title, description, actions, aside }: { title: string; description?: ReactNode; actions?: ReactNode; aside?: ReactNode }) {
  return (
    <div className="mb-5">
      <div className="flex min-h-12 flex-wrap items-center gap-x-[clamp(20px,2.4vw,36px)] gap-y-3">
        <RiseTitle key={title} text={title} />
        {aside}
        {actions && <div className="ml-auto flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {description && (
        <motion.p
          className="mt-2 max-w-3xl text-[13.5px] text-pw-muted"
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6, ease: EXPO, delay: 0.15 }}
        >
          {description}
        </motion.p>
      )}
    </div>
  );
}

/** A glass pane that lands in reading order. */
export function Card({
  title,
  subtitle,
  actions,
  children,
  className,
  bodyClassName,
  i = 0,
  tone,
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
  i?: number;
  tone?: "deep";
}) {
  return (
    <motion.section
      className={cx(tone === "deep" ? "tile-deep" : "pane", className)}
      initial={{ opacity: 0, y: 22, scale: 0.985 }}
      animate={{ opacity: 1, y: 0, scale: 1 }}
      transition={{ duration: 0.85, ease: EXPO, delay: 0.05 + i * 0.07 }}
    >
      {(title || actions) && (
        <header className="flex flex-wrap items-start justify-between gap-3 px-5 pt-5">
          <div className="min-w-0">
            {title && <h2 className="text-[15px] font-semibold tracking-[-0.01em]">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-[12.5px] text-pw-faint">{subtitle}</p>}
          </div>
          {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={cx("p-5", bodyClassName)}>{children}</div>
    </motion.section>
  );
}

export function EmptyState({ icon, title, children }: { icon?: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-4 py-12 text-center">
      {icon && <div className="grid h-12 w-12 place-items-center rounded-2xl bg-pw-well text-pw-faint">{icon}</div>}
      <p className="font-semibold">{title}</p>
      {children && <div className="max-w-md text-[12.5px] text-pw-faint">{children}</div>}
    </div>
  );
}

export function ErrorBanner({ error, onRetry }: { error: ApiError | Error | null | undefined; onRetry?: () => void }) {
  if (!error) return null;
  const status = "status" in error ? (error as ApiError).status : undefined;
  const hint =
    status === 401 ? "Add the admin key on the Connection page." : status === 0 ? "Is the backend running? Check the API base URL on the Connection page." : undefined;
  return (
    <motion.div
      initial={{ opacity: 0, y: -6 }}
      animate={{ opacity: 1, y: 0 }}
      className="mb-4 flex items-start gap-3 rounded-[18px] bg-pw-badsoft px-4 py-3 text-[13.5px] text-pw-bad"
      role="alert"
    >
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
      <div className="min-w-0 flex-1">
        <p className="break-words font-semibold">{error.message}</p>
        {hint && <p className="mt-0.5 text-[12.5px] opacity-90">{hint}</p>}
      </div>
      {onRetry && (
        <button onClick={onRetry} className="text-[12.5px] font-semibold underline underline-offset-2">
          Retry
        </button>
      )}
    </motion.div>
  );
}

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cx("h-4 w-4 animate-spin", className)} />;
}

// ----------------------------------------------------------------------------- inputs

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";

export function Button({
  variant = "secondary",
  size,
  loading,
  icon,
  children,
  className,
  disabled,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant; size?: "sm"; loading?: boolean; icon?: ReactNode }) {
  const styles: Record<ButtonVariant, string> = { primary: "btn-ink", secondary: "", ghost: "btn-ghost", danger: "btn-danger" };
  return (
    <button {...rest} disabled={disabled || loading} className={cx("btn", styles[variant], size === "sm" && "btn-sm", className)}>
      {loading ? <Spinner /> : icon}
      {children}
    </button>
  );
}

export const inputClass = "input";

export function Field({ label, hint, children, error }: { label: string; hint?: ReactNode; children: ReactNode; error?: string | null }) {
  return (
    <label className="grid min-w-0 gap-1.5">
      <span className="text-[12.5px] font-semibold text-pw-muted">{label}</span>
      {children}
      {error ? <span className="text-[12px] font-semibold text-pw-bad">{error}</span> : hint ? <span className="text-[12px] text-pw-faint">{hint}</span> : null}
    </label>
  );
}

export function Switch({ on, onChange, label, disabled }: { on: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!on)}
      className={cx(
        "relative inline-flex h-7 w-12 flex-none items-center rounded-full p-[3px] transition-colors duration-300 disabled:opacity-40",
        on ? "bg-pw-pill" : "bg-pw-line2",
      )}
    >
      <motion.span
        aria-hidden="true"
        className={cx("block h-[22px] w-[22px] rounded-full shadow-[0_1px_3px_rgba(0,0,0,.2)]", on ? "bg-pw-onpill" : "bg-white")}
        initial={false}
        animate={{ x: on ? 20 : 0 }}
        transition={{ duration: 0.4, ease: CALM }}
      />
    </button>
  );
}

/** A setting row: title and description on the left, a control on the right. */
export function Toggle({
  checked,
  onChange,
  label,
  description,
  disabled,
}: {
  checked: boolean;
  onChange: (value: boolean) => void;
  label: string;
  description?: ReactNode;
  disabled?: boolean;
}) {
  return (
    <div className={cx("flex items-center justify-between gap-4", disabled && "opacity-50")}>
      <span className="grid min-w-0 gap-px">
        <b className="font-semibold">{label}</b>
        {description && <small className="text-[12.5px] text-pw-faint">{description}</small>}
      </span>
      <Switch on={checked} onChange={onChange} label={label} disabled={disabled} />
    </div>
  );
}

/** Segmented control whose pill glides between options. */
export function Segmented<T extends string>({
  options,
  value,
  onChange,
  small,
  label,
}: {
  options: Array<{ value: T; label: ReactNode; count?: number }>;
  value: T;
  onChange: (value: T) => void;
  small?: boolean;
  label?: string;
}) {
  const id = useId();
  return (
    <div role="radiogroup" aria-label={label} className="relative inline-flex rounded-full bg-pw-well p-[3px]">
      {options.map((opt) => {
        const on = value === opt.value;
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={on}
            onClick={() => onChange(opt.value)}
            className={cx(
              "relative inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-full font-semibold transition-colors",
              small ? "h-7 px-[11px] text-xs" : "h-8 px-3.5 text-[12.5px]",
              on ? "text-pw-text" : "text-pw-muted hover:text-pw-text",
            )}
          >
            {on && (
              <motion.span
                layoutId={`seg-${id}`}
                className="absolute inset-0 rounded-full bg-pw-glass3 shadow-[0_2px_8px_rgba(20,40,56,.12)]"
                transition={{ duration: 0.5, ease: EXPO }}
              />
            )}
            <span className="relative z-[1]">{opt.label}</span>
            {opt.count !== undefined && (
              <span className={cx("relative z-[1] min-w-5 rounded-full px-1.5 text-center text-[11px] leading-[18px]", on ? "bg-pw-psoft text-pw-primary" : "bg-pw-well text-pw-faint")}>
                {opt.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      onClick={() => {
        void navigator.clipboard?.writeText(text).then(() => {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1500);
        });
      }}
      className="inline-flex h-8 items-center gap-1.5 rounded-full px-3 text-[12.5px] font-semibold text-pw-muted transition-colors hover:bg-pw-well hover:text-pw-text"
    >
      <motion.span key={String(copied)} initial={{ scale: 0.7 }} animate={{ scale: 1 }} transition={{ duration: 0.45, ease: CALM }} className="inline-flex">
        {copied ? <Check className="h-3.5 w-3.5 text-pw-ok" /> : <Copy className="h-3.5 w-3.5" />}
      </motion.span>
      {copied ? "Copied" : label}
    </button>
  );
}

// ----------------------------------------------------------------------------- numbers & status

/** A figure that counts up to its value. */
export function Count({ value, format = (n) => Math.round(n).toLocaleString(), duration = 1.1, delay = 0 }: { value: number; format?: (n: number) => string; duration?: number; delay?: number }) {
  const reduce = useReducedMotion();
  const mv = useMotionValue(0);
  const text = useTransform(mv, (v) => format(v));
  useEffect(() => {
    if (reduce) {
      mv.set(value);
      return;
    }
    const c = animate(mv, value, { duration, delay, ease: [0.33, 1, 0.68, 1] });
    return () => c.stop();
  }, [value, duration, delay, reduce, mv]);
  return <motion.span>{text}</motion.span>;
}

/** Rolling digits, for a live counter. */
export function Odometer({ value }: { value: number }) {
  const s = Math.round(value).toLocaleString("en-US");
  return (
    <span className="inline-flex h-[1.3em] overflow-hidden leading-[1.3]" aria-hidden="true">
      {[...s].map((ch, i) =>
        /\d/.test(ch) ? (
          <span key={s.length - i} className="inline-block h-[1.3em] w-[.6em] overflow-hidden text-center">
            <motion.span className="flex flex-col" initial={false} animate={{ y: `${-Number(ch) * 1.3}em` }} transition={{ duration: 0.9, ease: EXPO }}>
              {"0123456789".split("").map((d) => (
                <span key={d} className="h-[1.3em]">
                  {d}
                </span>
              ))}
            </motion.span>
          </span>
        ) : (
          <span key={`s${s.length - i}`}>{ch}</span>
        ),
      )}
    </span>
  );
}

export const DECISION_VAR: Record<Decision, string> = { ALLOW: "var(--pw-ok)", REDACT: "var(--pw-warn)", BLOCK: "var(--pw-bad)" };
const DECISION_SOFT: Record<Decision, string> = { ALLOW: "bg-pw-oksoft text-pw-ok", REDACT: "bg-pw-warnsoft text-pw-warn", BLOCK: "bg-pw-badsoft text-pw-bad" };
const DECISION_LABEL: Record<Decision, string> = { ALLOW: "Allowed", REDACT: "Redacted", BLOCK: "Blocked" };

export function DecisionBadge({ decision, size = "sm" }: { decision: Decision; size?: "sm" | "lg" }) {
  return (
    <span className={cx("inline-flex items-center gap-1.5 whitespace-nowrap rounded-full font-semibold", size === "lg" ? "h-9 px-4 text-[15px]" : "h-6 px-2.5 text-[12px]", DECISION_SOFT[decision])}>
      <span className={cx("rounded-full", size === "lg" ? "h-2.5 w-2.5" : "h-1.5 w-1.5")} style={{ background: DECISION_VAR[decision] }} aria-hidden="true" />
      {DECISION_LABEL[decision]}
    </span>
  );
}

const SEVERITY_STYLES: Record<Severity, string> = {
  low: "text-pw-faint",
  medium: "text-pw-warn",
  high: "text-pw-bad",
  critical: "text-pw-bad font-bold",
};

export function SeverityText({ severity }: { severity: Severity }) {
  return <span className={cx("text-[12.5px] font-semibold capitalize", SEVERITY_STYLES[severity])}>{severity}</span>;
}

export type Tone = "neutral" | "ok" | "warn" | "bad" | "info" | "primary";
const TONES: Record<Tone, string> = {
  neutral: "bg-pw-well text-pw-muted",
  ok: "bg-pw-oksoft text-pw-ok",
  warn: "bg-pw-warnsoft text-pw-warn",
  bad: "bg-pw-badsoft text-pw-bad",
  info: "bg-pw-infosoft text-pw-info",
  primary: "bg-pw-psoft text-pw-primary",
};

export function Tag({ children, tone = "neutral", title, mono }: { children: ReactNode; tone?: Tone; title?: string; mono?: boolean }) {
  return (
    <span title={title} className={cx("inline-flex h-[22px] items-center whitespace-nowrap rounded-full px-2.5 text-[11.5px] font-semibold", mono && "font-mono text-[11px]", TONES[tone])}>
      {children}
    </span>
  );
}

export function scoreVar(score: number, threshold = 60): string {
  if (score >= threshold) return "var(--pw-bad)";
  if (score >= 30) return "var(--pw-warn)";
  return "var(--pw-ok)";
}

export function ScoreBar({ value, max = 100, threshold, color, height = 8 }: { value: number; max?: number; threshold?: number; color?: string; height?: number }) {
  const width = Math.max(0, Math.min(100, (value / max) * 100));
  return (
    <div className="relative w-full overflow-hidden rounded-full bg-pw-well" style={{ height }}>
      <motion.div
        className="h-full rounded-full"
        style={{ background: color ?? scoreVar(value, threshold) }}
        initial={{ width: 0 }}
        animate={{ width: `${width}%` }}
        transition={{ duration: 1, ease: EXPO }}
      />
      {threshold !== undefined && (
        <div className="absolute inset-y-0 w-[2px] rounded-full bg-pw-text opacity-60" style={{ left: `${(threshold / max) * 100}%` }} title={`Threshold ${threshold}`} />
      )}
    </div>
  );
}

export type TileTone = "sky" | "mint" | "lemon" | "coral";

export function Stat({ label, value, hint, tone, i = 0, children }: { label: string; value: ReactNode; hint?: ReactNode; tone?: TileTone; i?: number; children?: ReactNode }) {
  return (
    <motion.div
      className={cx(tone ? `tile tile-${tone}` : "pane", "grid min-w-0 content-start gap-1.5 rounded-[22px] px-5 py-[18px] max-sm:p-4")}
      initial={{ opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.6, ease: CALM, delay: 0.15 + i * 0.07 }}
      whileHover={{ y: -3, transition: { duration: 0.45, ease: CALM } }}
    >
      <p className="text-[12.5px] font-semibold text-pw-muted">{label}</p>
      <div className="flex items-end justify-between gap-3">
        <div className="min-w-0">
          <p className="whitespace-nowrap text-[26px] font-semibold leading-[1.1] tracking-[-0.025em] max-sm:text-[22px]">{value}</p>
          {hint && <p className="mt-1 truncate text-[12.5px] text-pw-faint">{hint}</p>}
        </div>
        {children && <div className="flex h-11 flex-none items-end max-sm:hidden" aria-hidden="true">{children}</div>}
      </div>
    </motion.div>
  );
}

export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <pre className={cx("max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-[16px] bg-pw-well p-3.5 font-mono text-[12px] leading-relaxed", className)}>
      {children}
    </pre>
  );
}

// ----------------------------------------------------------------------------- overlays

/** A side sheet that floats inside the window. */
export function Sheet({ open, onClose, title, children, footer }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode; footer?: ReactNode }) {
  const closeRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    const back = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const t = window.setTimeout(() => closeRef.current?.focus(), 60);
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => {
      window.clearTimeout(t);
      window.removeEventListener("keydown", onKey);
      back?.focus();
    };
  }, [open, onClose]);
  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-[70]">
          <motion.div
            className="absolute inset-0 bg-[rgba(12,22,30,.3)] backdrop-blur-[6px]"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.25 }}
            onClick={onClose}
          />
          <motion.div
            role="dialog"
            aria-modal="true"
            aria-label={typeof title === "string" ? title : "Details"}
            className="float absolute bottom-3 right-3 top-3 flex w-[min(620px,calc(100vw-24px))] flex-col overflow-hidden rounded-[28px] max-sm:inset-0 max-sm:w-full max-sm:rounded-none"
            initial={{ x: "105%" }}
            animate={{ x: 0 }}
            exit={{ x: "105%" }}
            transition={{ duration: 0.55, ease: EXPO }}
          >
            <div className="flex items-center gap-2.5 border-b border-pw-line px-[22px] py-5">
              <h2 className="text-[22px] font-bold tracking-[-0.02em]">{title}</h2>
              <button
                ref={closeRef}
                type="button"
                onClick={onClose}
                aria-label="Close"
                className="ml-auto grid h-9 w-9 place-items-center rounded-full text-pw-muted transition-colors hover:bg-pw-well hover:text-pw-text"
              >
                <X size={18} aria-hidden="true" />
              </button>
            </div>
            <div className="grid flex-1 content-start gap-[22px] overflow-y-auto p-[22px]">{children}</div>
            {footer && <div className="flex items-center justify-end gap-2 border-t border-pw-line px-[22px] py-3.5">{footer}</div>}
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}

// ----------------------------------------------------------------------------- toasts

interface ToastItem {
  id: number;
  text: string;
  tone: "ok" | "bad";
}
const ToastContext = createContext<(text: string, tone?: "ok" | "bad") => void>(() => undefined);

export function useToast() {
  return useContext(ToastContext);
}

/** Call before a change: with a view-only key it says so and returns true. The server refuses too. */
export function useChangeRefused(): () => boolean {
  const toast = useToast();
  const viewOnly = useViewOnly();
  return () => {
    if (viewOnly) toast(VIEW_ONLY_MESSAGE, "bad");
    return viewOnly;
  };
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const push = useCallback((text: string, tone: "ok" | "bad" = "ok") => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t.slice(-2), { id, text, tone }]);
    window.setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 3200);
  }, []);
  return (
    <ToastContext.Provider value={push}>
      {children}
      <div className="pointer-events-none fixed inset-x-3 bottom-[92px] z-[90] grid justify-items-center gap-2 lg:bottom-[18px]" role="status" aria-live="polite">
        <AnimatePresence>
          {toasts.map((t) => (
            <motion.div
              key={t.id}
              layout
              className="pointer-events-auto flex max-w-[min(440px,calc(100vw-36px))] items-center gap-2.5 rounded-full bg-pw-pill py-2.5 pl-2.5 pr-4 text-[13.5px] font-semibold text-pw-onpill shadow-[var(--pw-shadow-pop)]"
              initial={{ opacity: 0, y: 16, scale: 0.96 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: 8, scale: 0.98, transition: { duration: 0.2 } }}
              transition={{ duration: 0.45, ease: CALM }}
            >
              <span
                className="grid h-[26px] w-[26px] flex-none place-items-center rounded-full text-[#13202a]"
                style={{ background: t.tone === "ok" ? "var(--pw-mint)" : "var(--pw-coral)" }}
              >
                {t.tone === "ok" ? <Check size={14} strokeWidth={2.4} aria-hidden="true" /> : <AlertTriangle size={14} strokeWidth={2.4} aria-hidden="true" />}
              </span>
              {t.text}
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
    </ToastContext.Provider>
  );
}
