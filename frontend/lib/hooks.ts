"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";

import { api, ApiError } from "./api";
import type { User } from "./types";

/** Fetch `path` and re-fetch every `intervalMs` while `active` is true (Feature 15: polling). */
export function usePoll<T>(path: string | null, intervalMs = 3000, active = true) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | Error | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const load = useCallback(async () => {
    if (!path) return;
    try {
      setData(await api<T>(path));
      setError(null);
    } catch (e) {
      setError(e as Error);
    }
  }, [path]);

  useEffect(() => {
    let cancelled = false;
    async function tick() {
      await load();
      if (!cancelled && active) timer.current = setTimeout(tick, intervalMs);
    }
    tick();
    return () => {
      cancelled = true;
      if (timer.current) clearTimeout(timer.current);
    };
  }, [load, intervalMs, active]);

  return { data, error, reload: load };
}

/** Current user; redirects to /login when the session is missing. */
export function useRequireUser() {
  const router = useRouter();
  const [user, setUser] = useState<User | null>(null);
  useEffect(() => {
    api<User>("/api/auth/me/")
      .then(setUser)
      .catch(() => router.replace("/login/"));
  }, [router]);
  return user;
}
