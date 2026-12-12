import { useState } from "react";

import { ApiError } from "../api/client";

/** Runs one write at a time and keeps what went wrong, for showing next to the button. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setProblem(null);
    try {
      await action();
    } catch (error) {
      setProblem(error instanceof ApiError ? error.message : "Something went wrong. Please try again.");
      if (!(error instanceof ApiError)) console.error(error);
    } finally {
      setBusy(false);
    }
  }
  return { busy, problem, run };
}
