import { createContext, type ReactNode, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";

import { api, type ApiError } from "../api/client";
import type { Health, Org, OrgId } from "../api/types";
import { usePolling } from "./usePolling";

export const ORG_IDS: OrgId[] = ["northpeak", "lumen", "sentinel"];
const FALLBACK_NAMES: Record<OrgId, string> = {
  northpeak: "NorthPeak IT",
  lumen: "Lumen Clinic",
  sentinel: "Sentinel Forensics",
};

export interface Toast {
  id: number;
  text: string;
  tone: "ok" | "fail";
}

interface Session {
  acting: OrgId;
  actAs: (org: OrgId) => void;
  health: Health | null;
  unreachable: ApiError | null;
  /** The organisations are still being registered on the chain, so nothing can be written yet. */
  starting: boolean;
  nameOf: (org: OrgId) => string;
  toasts: Toast[];
  notify: (text: string, tone?: Toast["tone"]) => void;
}

const SessionContext = createContext<Session | null>(null);

export function useSession(): Session {
  const session = useContext(SessionContext);
  if (!session) throw new Error("useSession needs a SessionProvider");
  return session;
}

function savedOrg(): OrgId {
  const saved = localStorage.getItem("witness.actingAs") as OrgId | null;
  return saved && ORG_IDS.includes(saved) ? saved : "northpeak";
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [acting, setActing] = useState(savedOrg);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const nextToast = useRef(0);
  const { data: health, error: unreachable } = usePolling(api.health, 4000);
  const { data: orgs } = usePolling(api.orgs, 4000);

  useEffect(() => localStorage.setItem("witness.actingAs", acting), [acting]);

  const notify = useCallback((text: string, tone: Toast["tone"] = "ok") => {
    const id = nextToast.current++;
    setToasts((shown) => [...shown, { id, text, tone }]);
    setTimeout(() => setToasts((shown) => shown.filter((toast) => toast.id !== id)), 6000);
  }, []);

  const session = useMemo<Session>(
    () => ({
      acting,
      actAs: setActing,
      health,
      unreachable,
      starting: !unreachable && !!orgs?.some((org: Org) => !org.tarId),
      nameOf: (id) => orgs?.find((org) => org.orgId === id)?.name ?? FALLBACK_NAMES[id] ?? id,
      toasts,
      notify,
    }),
    [acting, health, unreachable, orgs, toasts, notify],
  );
  return <SessionContext value={session}>{children}</SessionContext>;
}
