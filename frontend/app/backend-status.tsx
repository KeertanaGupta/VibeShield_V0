"use client";

import { useEffect, useState } from "react";

type Health = { database: string; redis: string };
type State = { kind: "loading" } | { kind: "ok" | "degraded"; health: Health } | { kind: "down" };

const POLL_MS = 5000;

export default function BackendStatus() {
  const [state, setState] = useState<State>({ kind: "loading" });

  useEffect(() => {
    let cancelled = false;

    async function check() {
      try {
        const res = await fetch("/api/health/", { cache: "no-store" });
        const health = (await res.json()) as Health;
        if (!cancelled) setState({ kind: res.ok ? "ok" : "degraded", health });
      } catch {
        if (!cancelled) setState({ kind: "down" });
      }
    }

    check();
    const timer = setInterval(check, POLL_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, []);

  const label =
    state.kind === "loading"
      ? "Backend: checking…"
      : state.kind === "ok"
        ? "Backend: healthy"
        : state.kind === "degraded"
          ? "Backend: degraded"
          : "Backend: unreachable";

  const dot =
    state.kind === "ok"
      ? "bg-emerald-500"
      : state.kind === "loading"
        ? "bg-zinc-400"
        : "bg-red-500";

  return (
    <section
      data-testid="backend-status"
      className="flex items-center gap-3 rounded-lg border border-zinc-200 bg-white px-4 py-3 dark:border-zinc-800 dark:bg-zinc-900"
    >
      <span className={`h-2.5 w-2.5 rounded-full ${dot}`} aria-hidden />
      <span className="font-medium">{label}</span>
      {"health" in state && (
        <span className="ml-auto text-sm text-zinc-500">
          database: {state.health.database} · redis: {state.health.redis}
        </span>
      )}
    </section>
  );
}
