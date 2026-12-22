export const OWASP_LABELS: Record<string, string> = {
  LLM01: "Prompt injection",
  LLM02: "Sensitive data disclosure",
  LLM06: "Excessive agency / commands",
  LLM07: "System prompt leakage",
};

export const PII_TYPES = ["NIK_ID", "CREDIT_CARD", "API_KEY", "PRIVATE_KEY", "DB_URI", "SSN_US", "EMAIL", "PHONE"];

export const PII_LABELS: Record<string, string> = {
  NIK_ID: "Indonesian NIK",
  CREDIT_CARD: "Credit card (Luhn)",
  API_KEY: "API keys & tokens",
  PRIVATE_KEY: "Private keys (PEM)",
  DB_URI: "Database URIs",
  SSN_US: "US SSN",
  EMAIL: "Email addresses",
  PHONE: "Indonesian phone numbers",
};

export const CATEGORIES = [
  "prompt_injection",
  "jailbreak",
  "system_prompt_leak",
  "pii_exfiltration",
  "code_smuggling",
  "indirect_injection",
] as const;

export const CATEGORY_TO_OWASP: Record<string, string> = {
  prompt_injection: "LLM01",
  jailbreak: "LLM01",
  indirect_injection: "LLM01",
  system_prompt_leak: "LLM07",
  pii_exfiltration: "LLM02",
  code_smuggling: "LLM06",
};

export function humanize(value: string): string {
  // Obfuscation corpus categories: "known:base32" (PromptWall has a decoder), "unseen:rot47" (none).
  const disguise = /^(known|unseen):(.+)$/.exec(value);
  if (disguise) return `${humanize(disguise[2])} · ${disguise[1] === "known" ? "decoder" : "no decoder"}`;
  return value
    .replace(/_/g, " ")
    .replace(/\b(pii|ast|llm|api)\b/gi, (w) => w.toUpperCase())
    .replace(/^\w/, (c) => c.toUpperCase());
}

export function pct(value: number, digits = 1): string {
  return `${(value * 100).toFixed(digits)}%`;
}

export function ms(value: number): string {
  if (value >= 1000) return `${(value / 1000).toFixed(2)} s`;
  if (value >= 10) return `${value.toFixed(0)} ms`;
  return `${value.toFixed(2)} ms`;
}

export function formatTime(iso: string): string {
  const d = new Date(iso);
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function timeAgo(iso: string): string {
  const seconds = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

export function truncate(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}
