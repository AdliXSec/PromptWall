import { useSyncExternalStore } from "react";

export type Theme = "light" | "dark";
export type Palette = "pastel" | "mono" | "ocean";

export interface Appearance {
  theme: Theme;
  palette: Palette;
}

const KEY = "promptwall.appearance.v1";
const root = document.documentElement;

let current: Appearance = {
  // index.html sets these before first paint
  theme: root.dataset.theme === "dark" ? "dark" : "light",
  palette: (["pastel", "mono", "ocean"] as const).includes(root.dataset.palette as Palette)
    ? (root.dataset.palette as Palette)
    : "pastel",
};
const listeners = new Set<() => void>();

function commit(next: Appearance) {
  current = next;
  root.dataset.theme = next.theme;
  root.dataset.palette = next.palette;
  try {
    window.localStorage.setItem(KEY, JSON.stringify(next));
  } catch {
    // storage unavailable: the choice lasts for this page view only
  }
  listeners.forEach((fn) => fn());
}

export function useAppearance(): Appearance {
  return useSyncExternalStore(
    (fn) => {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    () => current,
  );
}

export function setPalette(palette: Palette) {
  commit({ ...current, palette });
}

/** Switches theme with a circular wipe from `origin` where the browser supports view transitions. */
export function setTheme(theme: Theme, origin?: HTMLElement | null) {
  if (theme === current.theme) return;
  const flip = () => commit({ ...current, theme });
  const doc = document as Document & { startViewTransition?: (cb: () => void) => { ready: Promise<void> } };
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!doc.startViewTransition || reduce || !origin) {
    flip();
    return;
  }
  const r = origin.getBoundingClientRect();
  const x = r.left + r.width / 2;
  const y = r.top + r.height / 2;
  const end = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
  doc
    .startViewTransition(flip)
    .ready.then(() => {
      root.animate(
        { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${end}px at ${x}px ${y}px)`] },
        { duration: 600, easing: "cubic-bezier(.65,0,.35,1)", pseudoElement: "::view-transition-new(root)" },
      );
    })
    .catch(() => undefined);
}
