import { BrainCircuit, Plus, RefreshCw, Search, Trash2 } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useMemo, useState } from "react";
import { LearnPatternForm } from "../components/Evidence";
import { Button, CALM, Card, Count, EmptyState, ErrorBanner, PageHeader, Segmented, SeverityText, Sheet, Stat, Tag, cx, inputClass, useChangeRefused, useToast } from "../components/ui";
import { ApiError, api } from "../lib/api";
import { useAsync } from "../lib/hooks";
import { CATEGORIES, humanize } from "../lib/format";
import type { PatternEntry } from "../lib/types";

type SourceFilter = "all" | "curated" | "learned";

export function Patterns() {
  const toast = useToast();
  const refused = useChangeRefused();
  const patterns = useAsync(() => api.listPatterns(), []);
  const [source, setSource] = useState<SourceFilter>("all");
  const [category, setCategory] = useState("");
  const [query, setQuery] = useState("");
  const [adding, setAdding] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [actionError, setActionError] = useState<ApiError | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);

  const all = patterns.data?.patterns ?? [];
  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return all.filter(
      (p) =>
        (source === "all" || p.source === source) &&
        (!category || p.category === category) &&
        (!q || p.sample.toLowerCase().includes(q) || p.id.toLowerCase().includes(q) || p.description.toLowerCase().includes(q)),
    );
  }, [all, source, category, query]);
  const categoryCounts = useMemo(() => {
    const c: Record<string, number> = {};
    all.forEach((p) => (c[p.category] = (c[p.category] ?? 0) + 1));
    return c;
  }, [all]);

  const reload = () => {
    if (refused()) return;
    setBusy("reload");
    setActionError(null);
    api
      .reloadPatterns()
      .then(({ patterns_loaded }) => {
        toast(`Re-indexed ${patterns_loaded} patterns`);
        patterns.reload();
      })
      .catch((err: ApiError) => setActionError(err))
      .finally(() => setBusy(null));
  };

  const remove = (p: PatternEntry) => {
    if (refused()) return;
    if (!window.confirm(`Delete learned pattern ${p.id}? It is removed from this workspace's threat memory.`)) return;
    setBusy(p.id);
    setActionError(null);
    api
      .deletePattern(p.id)
      .then(() => {
        toast(`${p.id} deleted`);
        patterns.reload();
      })
      .catch((err: ApiError) => setActionError(err))
      .finally(() => setBusy(null));
  };

  return (
    <>
      <PageHeader
        title="Threat memory"
        description="Known attack patterns. Prompts are compared to these by TF-IDF similarity, so variants of a learned attack are caught too. Curated sets ship with PromptWall (backend/data/patterns/*.json); learned ones are stored per workspace in the database."
        actions={
          <>
            <Button onClick={reload} loading={busy === "reload"} icon={<RefreshCw className="h-4 w-4" />} title="Re-read every dataset file and rebuild the index">
              Reload datasets
            </Button>
            <Button variant="primary" onClick={() => setAdding(true)} icon={<Plus className="h-4 w-4" />}>
              Add pattern
            </Button>
          </>
        }
      />
      <ErrorBanner error={patterns.error ?? actionError} onRetry={patterns.reload} />

      <section className="mb-4 grid grid-cols-2 gap-4 max-sm:gap-2.5 xl:grid-cols-4" aria-label="Pattern figures">
        <Stat i={0} tone="sky" label="Patterns indexed" value={patterns.data ? <Count value={patterns.data.total} /> : "—"} hint="across every dataset file" />
        <Stat i={1} label="Curated" value={patterns.data ? <Count value={patterns.data.curated} /> : "—"} hint="shipped with PromptWall" />
        <Stat i={2} label="Learned" value={patterns.data ? <Count value={patterns.data.learned} /> : "—"} hint="taught from live traffic" />
        <Stat i={3} label="Categories" value={patterns.data ? <Count value={Object.keys(categoryCounts).length} /> : "—"} hint="attack families covered" />
      </section>

      <motion.div className="mb-4 flex flex-wrap items-center gap-2.5" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.6, delay: 0.2 }}>
        <Segmented<SourceFilter>
          label="Source"
          value={source}
          onChange={setSource}
          options={[
            { value: "all", label: "All", count: all.length },
            { value: "curated", label: "Curated", count: patterns.data?.curated },
            { value: "learned", label: "Learned", count: patterns.data?.learned },
          ]}
        />
        <select value={category} onChange={(e) => setCategory(e.target.value)} className={inputClass + " h-9 min-h-0 w-auto rounded-full py-0 text-[12.5px]"} aria-label="Category">
          <option value="">Every category</option>
          {CATEGORIES.map((c) => (
            <option key={c} value={c}>
              {humanize(c)} ({categoryCounts[c] ?? 0})
            </option>
          ))}
        </select>
        <label className="relative ml-auto min-w-0 flex-[1_1_240px] sm:max-w-[340px]">
          <span className="sr-only">Search patterns</span>
          <Search size={16} className="pointer-events-none absolute left-[13px] top-1/2 -translate-y-1/2 text-pw-faint" aria-hidden="true" />
          <input className={inputClass + " rounded-full pl-9"} placeholder="Search samples, ids, descriptions" value={query} onChange={(e) => setQuery(e.target.value)} />
        </label>
      </motion.div>

      {rows.length === 0 ? (
        <Card i={3}>
          <EmptyState icon={<BrainCircuit size={22} />} title={patterns.loading ? "Loading…" : "No patterns match"} />
        </Card>
      ) : (
        <div className="grid gap-3 md:grid-cols-2 2xl:grid-cols-3">
          <AnimatePresence initial={false}>
            {rows.map((p, i) => (
              <motion.article
                key={p.id}
                layout
                className={cx("pane flex flex-col gap-3 p-4", p.source === "learned" && "shadow-[inset_0_0_0_1.5px_var(--pw-ok),var(--pw-shadow)]")}
                initial={{ opacity: 0, y: 14 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, scale: 0.97, transition: { duration: 0.2 } }}
                transition={{ duration: 0.5, ease: CALM, delay: Math.min(i, 12) * 0.03 }}
              >
                <header className="flex items-start gap-2">
                  <div className="min-w-0 flex-1">
                    <p className="font-mono text-[12.5px] font-semibold">{p.id}</p>
                    <p className="mt-0.5 truncate text-[11.5px] text-pw-faint">{p.file_name}</p>
                  </div>
                  <Tag tone={p.source === "learned" ? "ok" : "neutral"}>{p.source}</Tag>
                  {p.source === "learned" && (
                    <button
                      type="button"
                      onClick={() => remove(p)}
                      disabled={busy === p.id}
                      aria-label={`Delete ${p.id}`}
                      className="-mr-1 -mt-1 grid h-8 w-8 place-items-center rounded-full text-pw-muted transition-colors hover:bg-pw-badsoft hover:text-pw-bad disabled:opacity-40"
                    >
                      <Trash2 size={15} aria-hidden="true" />
                    </button>
                  )}
                </header>
                <button
                  type="button"
                  onClick={() => setExpanded((cur) => (cur === p.id ? null : p.id))}
                  className="rounded-[14px] bg-pw-well p-3 text-left font-mono text-[12px] leading-relaxed transition-colors hover:bg-pw-glass2"
                  aria-expanded={expanded === p.id}
                >
                  <span className={expanded === p.id ? "whitespace-pre-wrap break-words" : "line-clamp-3 break-words"}>{p.sample}</span>
                </button>
                {p.description && <p className="text-[12.5px] text-pw-muted">{p.description}</p>}
                <footer className="mt-auto flex flex-wrap items-center gap-1.5 border-t border-dashed border-pw-line2 pt-3">
                  <Tag>{humanize(p.category)}</Tag>
                  <Tag tone="info" mono>
                    {p.owasp}
                  </Tag>
                  <span className="ml-auto flex items-center gap-2 text-[12px] text-pw-faint">
                    <SeverityText severity={p.severity} /> · weight {p.weight}
                  </span>
                </footer>
              </motion.article>
            ))}
          </AnimatePresence>
        </div>
      )}

      <Sheet open={adding} onClose={() => setAdding(false)} title="New attack pattern">
        <p className="-mt-2 text-[13px] text-pw-muted">Use a real attack you saw, not a generic phrase: broad samples cause false positives on legitimate prompts.</p>
        <LearnPatternForm
          sample=""
          onDone={() => {
            patterns.reload();
            window.setTimeout(() => setAdding(false), 900);
          }}
        />
      </Sheet>
    </>
  );
}
