import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { ApiError, telemetrySocket, useSettings } from "./api";
import type { TelemetryEvent } from "./types";

// ----------------------------------------------------------------------------- hash router

export type Route = "overview" | "inspector" | "logs" | "patterns" | "policy" | "evaluation" | "settings" | "try" | "signup";
export const ROUTES: Route[] = ["overview", "inspector", "logs", "patterns", "policy", "evaluation", "settings", "try", "signup"];
/** Pages anyone can open, without a workspace key. */
export const PUBLIC_ROUTES: Route[] = ["try", "signup", "settings"];

function readRoute(): { route: Route; param: string | null } {
  const [name, param] = window.location.hash.replace(/^#\/?/, "").split("/");
  return { route: (ROUTES as string[]).includes(name) ? (name as Route) : "overview", param: param ?? null };
}

export function useRoute() {
  const hash = useSyncExternalStore(
    (fn) => {
      window.addEventListener("hashchange", fn);
      return () => window.removeEventListener("hashchange", fn);
    },
    () => window.location.hash,
  );
  void hash;
  return readRoute();
}

export function navigate(route: Route, param?: string | number) {
  window.location.hash = param !== undefined ? `/${route}/${param}` : `/${route}`;
}

// ----------------------------------------------------------------------------- data loading

export interface AsyncState<T> {
  data: T | undefined;
  error: ApiError | null;
  loading: boolean;
  reload: () => void;
}

/** Runs `load` on mount, whenever deps or the connection settings change, and on `reload()`. */
export function useAsync<T>(load: () => Promise<T>, deps: unknown[] = [], intervalMs?: number): AsyncState<T> {
  const settings = useSettings();
  const [data, setData] = useState<T>();
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  const loadRef = useRef(load);
  loadRef.current = load;

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    loadRef
      .current()
      .then((value) => {
        if (!cancelled) {
          setData(value);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof ApiError ? err : new ApiError(0, String(err)));
      })
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [settings, tick, ...deps]);

  useEffect(() => {
    if (!intervalMs) return;
    const id = window.setInterval(() => setTick((t) => t + 1), intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, reload };
}

// ----------------------------------------------------------------------------- telemetry

export type SocketStatus = "connecting" | "open" | "closed" | "unauthorized";

/** Live security events from WS /ws/telemetry, reconnecting with backoff. */
export function useTelemetry(maxEvents = 100) {
  const settings = useSettings();
  const [events, setEvents] = useState<TelemetryEvent[]>([]);
  const [status, setStatus] = useState<SocketStatus>("connecting");
  const listeners = useRef(new Set<(e: TelemetryEvent) => void>());

  useEffect(() => {
    let socket: WebSocket | null = null;
    let retry: number | undefined;
    let attempt = 0;
    let stopped = false;

    const connect = () => {
      setStatus("connecting");
      try {
        const { url, protocols } = telemetrySocket(settings);
        socket = new WebSocket(url, protocols);
      } catch {
        setStatus("closed");
        return;
      }
      socket.onopen = () => {
        attempt = 0;
        setStatus("open");
      };
      socket.onmessage = (msg) => {
        try {
          const event = JSON.parse(msg.data as string) as TelemetryEvent;
          if (event.type === "hello") return;
          listeners.current.forEach((fn) => fn(event));
          if (event.type === "inspection") setEvents((prev) => [event, ...prev].slice(0, maxEvents));
        } catch {
          // ignore malformed frames
        }
      };
      socket.onclose = (ev) => {
        if (stopped) return;
        if (ev.code === 4401) {
          setStatus("unauthorized");
          return;
        }
        setStatus("closed");
        attempt += 1;
        retry = window.setTimeout(connect, Math.min(10_000, 500 * 2 ** attempt));
      };
    };

    connect();
    return () => {
      stopped = true;
      window.clearTimeout(retry);
      socket?.close();
    };
  }, [settings, maxEvents]);

  const subscribe = useCallback((fn: (e: TelemetryEvent) => void) => {
    listeners.current.add(fn);
    return () => {
      listeners.current.delete(fn);
    };
  }, []);

  return { events, status, subscribe };
}
