import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError } from "../api/client";

/** Loads now and then every `interval` ms. Keeps the last data while an attempt fails. */
export function usePolling<T>(load: () => Promise<T>, interval: number) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const latest = useRef(0);

  /** Puts newer data on screen. Answers still under way are older, so they are dropped. */
  const replace = useCallback((value: T) => {
    latest.current++;
    setData(value);
    setError(null);
  }, []);

  useEffect(() => {
    let timer: number;
    let stopped = false;
    async function tick() {
      const mine = ++latest.current;
      try {
        const value = await load();
        if (!stopped && mine === latest.current) {
          setData(value);
          setError(null);
        }
      } catch (problem) {
        if (!stopped && mine === latest.current) {
          setError(problem instanceof ApiError ? problem : new ApiError("unknown", String(problem)));
        }
      }
      if (!stopped) timer = window.setTimeout(tick, interval);
    }
    tick();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [load, interval]);

  return { data, error, replace };
}
