import { ArrowLeft, ExternalLink } from "lucide-react";
import { type ReactNode, useCallback, useEffect, useRef } from "react";
import { Link } from "react-router-dom";

import { api } from "../api/client";
import type { CustodyVersion, IncidentDetail, OrgId } from "../api/types";
import { CopyButton, OrgName, Problem } from "../components/ui";
import { Actions } from "../incident/Actions";
import { ChainCheck } from "../incident/ChainCheck";
import { Evidence } from "../incident/Evidence";
import { HandoverBanner } from "../incident/HandoverBanner";
import { Reports } from "../incident/Reports";
import { Timeline } from "../incident/Timeline";
import { hostName, sealFacts, shortTar } from "../lib/format";
import { useSession } from "../lib/session";
import { usePolling } from "../lib/usePolling";

const STATUS = { open: "Open", handed_over: "Handed over", closed: "Closed" };

export function IncidentPage({ id }: { id: string }) {
  const load = useCallback(() => api.incident(id), [id]);
  const { data: incident, error, replace } = usePolling(load, 2000);
  const markSeen = useAnnouncements(incident);

  useEffect(() => {
    document.title = `${id} · Witness`;
  }, [id]);

  if (!incident) {
    return (
      <>
        <BackLink />
        {!error && <p className="text-muted">Loading…</p>}
        {error && error.code !== "unreachable" && <Problem>{error.message}</Problem>}
      </>
    );
  }

  function update(changed: IncidentDetail) {
    markSeen(changed); // our own event needs no announcement, but it should be in view
    replace(changed);
    requestAnimationFrame(() =>
      document.getElementById(`event-${changed.versions.length}`)?.scrollIntoView({ block: "nearest", behavior: "smooth" }),
    );
  }
  return (
    <>
      <BackLink />
      <header className="mb-6">
        <h1 className="text-[32px] leading-tight font-semibold tracking-tight text-balance">{incident.title}</h1>
        <dl className="mt-3 flex flex-wrap items-center gap-x-8 gap-y-2">
          <Fact label="Incident">
            <span className="font-mono text-[15px]">{incident.incidentId}</span>
          </Fact>
          <Fact label="Status">{STATUS[incident.status]}</Fact>
          <Fact label="Held by">
            <OrgName org={incident.holder} />
          </Fact>
          <Fact label="TAR">
            {incident.tarId ? (
              <>
                <span className="font-mono text-[15px]" title={incident.tarId}>
                  {shortTar(incident.tarId)}
                </span>
                <CopyButton value={incident.tarId} label="Copy the TAR id" />
              </>
            ) : (
              "being created…"
            )}
          </Fact>
          {incident.explorerUrl && (
            <div>
              <a
                href={incident.explorerUrl}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 underline underline-offset-4"
              >
                Block explorer <ExternalLink className="size-4" aria-hidden />
              </a>
            </div>
          )}
        </dl>
        {incident.description && <p className="mt-2 max-w-4xl whitespace-pre-wrap text-muted">{incident.description}</p>}
        <Actions incident={incident} onChange={update} />
      </header>

      <HandoverBanner incident={incident} onChange={update} />

      <div className="grid grid-cols-1 items-start gap-6 xl:grid-cols-2 min-[106rem]:grid-cols-[minmax(0,1.42fr)_minmax(0,1fr)]">
        <Timeline incident={incident} />
        <div className="grid grid-cols-1 gap-6 xl:sticky xl:top-6">
          {/* A new event makes the last answer old, so the check starts over */}
          <ChainCheck key={incident.versions.length} incidentId={id} />
          <Evidence incident={incident} />
          <Reports incident={incident} onChange={update} />
        </div>
      </div>
    </>
  );
}

function BackLink() {
  return (
    <Link to="/" className="mb-4 inline-flex items-center gap-2 rounded text-muted hover:text-ink">
      <ArrowLeft className="size-4" aria-hidden />
      Incidents
    </Link>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-center gap-2.5">
      <dt className="text-muted">{label}</dt>
      <dd className="flex items-center gap-1">{children}</dd>
    </div>
  );
}

/** Says what others did: the agent, another organisation, or somebody on the server. */
function useAnnouncements(incident: IncidentDetail | null) {
  const { notify, nameOf } = useSession();
  const seen = useRef<{ versions: number; changed: Set<string> } | null>(null);

  const markSeen = useCallback((detail: IncidentDetail) => {
    const before = seen.current;
    const changed = detail.evidence.filter((item) => item.status === "source_modified").map((item) => item.source);
    seen.current = { versions: detail.versions.length, changed: new Set(changed) };
    return before;
  }, []);

  useEffect(() => {
    const before = incident && markSeen(incident);
    if (!before) return;
    for (const version of incident.versions.slice(before.versions)) notify(announce(version, nameOf));
    for (const source of seen.current!.changed) {
      if (!before.changed.has(source)) notify(`${source} was changed after it was sealed`, "fail");
    }
  }, [incident, notify, nameOf, markSeen]);

  return markSeen;
}

function announce(version: CustodyVersion, nameOf: (org: OrgId) => string): string {
  const { event, actor, handover } = version.record;
  const who = nameOf(actor.orgId);
  switch (event) {
    case "OPENED":
      return `${who} opened the incident`;
    case "SEALED": {
      const { delay } = sealFacts(version);
      return delay ? `Evidence sealed ${delay} after detection` : `${who} added evidence`;
    }
    case "NOTE":
      return `${who} added a note`;
    case "HANDOVER_OFFERED":
      return `${who} offers the evidence to ${nameOf(handover!.to)}`;
    case "HANDOVER_ACCEPTED":
      return `${who} accepted custody`;
    case "CLOSED":
      return `${who} closed the incident`;
    case "SILENCE":
      return `${version.record.silence ? hostName(version.record.silence.hostId) : "A server"} went silent. That is on record now`;
    case "SHARED":
      return `${who} warned the other organisations`;
    case "REDACTED":
      return `${who} made a copy without private data`;
    case "REPORTED":
      return `${who} filed a report with the authorities`;
    default:
      return `New custody event: ${event}`;
  }
}
