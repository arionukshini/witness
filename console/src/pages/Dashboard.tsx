import { ArrowRightLeft, Plus } from "lucide-react";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { api } from "../api/client";
import { Servers } from "../dashboard/Servers";
import { Warnings } from "../dashboard/Warnings";
import type { CustodyEvent, IncidentSummary } from "../api/types";
import { Button, Dialog, inputStyle, OrgName, Problem } from "../components/ui";
import { ago, clock } from "../lib/format";
import { useSession } from "../lib/session";
import { useAction } from "../lib/useAction";
import { usePolling } from "../lib/usePolling";

const LAST_EVENT: Record<CustodyEvent, string> = {
  OPENED: "Opened",
  SEALED: "Evidence sealed",
  NOTE: "Note added",
  HANDOVER_OFFERED: "Hand-off offered",
  HANDOVER_ACCEPTED: "Hand-off accepted",
  CLOSED: "Closed",
  SILENCE: "Server went silent",
  SHARED: "Warning shared",
  REDACTED: "Redacted copy made",
  REPORTED: "Report filed",
};

export function Dashboard() {
  const { data: incidents, error } = usePolling(api.incidents, 2000);
  const { notify } = useSession();
  const [opening, setOpening] = useState(false);
  const known = useRef<Set<string> | null>(null);

  useEffect(() => {
    document.title = "Incidents · Witness";
  }, []);

  useEffect(() => {
    if (!incidents) return;
    for (const { incidentId, title } of incidents) {
      if (known.current && !known.current.has(incidentId)) notify(`New incident: ${title}`);
    }
    known.current = new Set(incidents.map((incident) => incident.incidentId));
  }, [incidents, notify]);

  return (
    <>
      <div className="mb-6 flex flex-wrap items-center justify-between gap-4">
        <h1 className="text-3xl font-semibold tracking-tight">Incidents</h1>
        <Button onClick={() => setOpening(true)}>
          <Plus className="size-4" aria-hidden />
          Open incident
        </Button>
      </div>

      <div className="grid grid-cols-1 items-start gap-6 xl:grid-cols-[minmax(0,1.55fr)_minmax(0,1fr)]">
        <div>
          {!incidents && !error && <p className="text-muted">Loading…</p>}
          {!incidents && error && error.code !== "unreachable" && <Problem>{error.message}</Problem>}
          {incidents?.length === 0 && (
            <div className="rounded-2xl border border-line px-8 py-20 text-center">
              <p className="text-xl font-medium">No incidents</p>
              <p className="mx-auto mt-2 max-w-lg text-muted">
                When the agent detects an attack, it seals the logs at once and the incident appears here.
              </p>
            </div>
          )}
          <ul className="grid grid-cols-1 gap-4">
            {incidents?.map((incident) => (
              <IncidentCard key={incident.incidentId} incident={incident} />
            ))}
          </ul>
        </div>
        <div className="grid grid-cols-1 gap-6">
          <Servers />
          <Warnings />
        </div>
      </div>
      {opening && <OpenIncident onClose={() => setOpening(false)} />}
    </>
  );
}

function IncidentCard({ incident }: { incident: IncidentSummary }) {
  const { incidentId, title, status, holder, pendingHandover, lastEvent, counts } = incident;
  const { nameOf } = useSession();
  return (
    <li className="arrive relative flex flex-wrap items-center gap-x-10 gap-y-5 rounded-2xl border border-line bg-panel p-6 hover:border-[#44474e]">
      <div className="min-w-0 flex-1 basis-72 sm:basis-96">
        <h2 className="text-[21px] font-semibold tracking-tight">
          {/* The link covers the card, so the whole card can be clicked */}
          <Link to={`/incidents/${incidentId}`} className="after:absolute after:inset-0 after:rounded-2xl">
            {title}
          </Link>
        </h2>
        <p className="mt-1.5 flex flex-wrap items-center gap-x-5 gap-y-1 text-muted">
          <span className="font-mono text-[15px]">{incidentId}</span>
          <span>{status === "closed" ? "Closed" : "Open"}</span>
          <span title={clock(lastEvent.at)}>
            {LAST_EVENT[lastEvent.event] ?? lastEvent.event} {ago(lastEvent.at)}
          </span>
        </p>
        <p className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2">
          <span className="flex items-center gap-2.5">
            <span className="text-muted">Held by</span> <OrgName org={holder} />
          </span>
          {pendingHandover && (
            <span className="flex items-center gap-2 rounded-full bg-warn/12 px-3 py-1 text-[15px] text-warn">
              <ArrowRightLeft className="size-4" aria-hidden />
              Waiting for {nameOf(pendingHandover.to)}
            </span>
          )}
        </p>
      </div>
      <dl className="flex gap-2 sm:gap-3">
        <Count label="Evidence records" value={counts.evidence} />
        <Count label="Verified" value={counts.verified} tone="text-ok" />
        <Count label="Compromised" value={counts.compromised} tone="text-fail" />
      </dl>
    </li>
  );
}

function Count({ label, value, tone = "" }: { label: string; value: number; tone?: string }) {
  return (
    <div className="flex flex-col-reverse justify-end rounded-xl bg-page px-3 py-3 sm:w-40 sm:px-4">
      <dt className="text-[13px] text-muted sm:text-[15px]">{label}</dt>
      <dd className={`text-3xl font-semibold tabular-nums ${value ? tone : "text-muted"}`}>{value}</dd>
    </div>
  );
}

function OpenIncident({ onClose }: { onClose: () => void }) {
  const { acting, nameOf } = useSession();
  const { busy, problem, run } = useAction();
  const navigate = useNavigate();

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    run(async () => {
      const opened = await api.open(acting, String(form.get("title")).trim(), String(form.get("description")).trim());
      navigate(`/incidents/${opened.incidentId}`);
    });
  }
  return (
    <Dialog title="Open incident" onClose={onClose}>
      <form onSubmit={submit} className="grid gap-5">
        <label className="grid gap-2">
          What happened?
          <input
            name="title"
            required
            maxLength={200}
            pattern=".*\S.*"
            className={inputStyle}
            placeholder="Suspicious email opened at reception"
          />
        </label>
        <label className="grid gap-2">
          Details, if you have any
          <textarea name="description" rows={4} maxLength={8000} className={inputStyle} />
        </label>
        <p className="text-muted">{nameOf(acting)} opens it, signs the first record and holds custody.</p>
        <Problem>{problem}</Problem>
        <Button type="submit" look="primary" busy={busy} className="justify-self-start">
          {busy ? "Signing and anchoring…" : "Open incident"}
        </Button>
      </form>
    </Dialog>
  );
}
