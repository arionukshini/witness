import { CircleCheck, ShieldBan, ShieldX, Siren } from "lucide-react";
import { useEffect, useRef } from "react";
import { Link } from "react-router-dom";

import { api } from "../api/client";
import type { Threat } from "../api/types";
import { OrgName } from "../components/ui";
import { ago, clock, shortTar } from "../lib/format";
import { useSession } from "../lib/session";
import { usePolling } from "../lib/usePolling";

/** Section 13: warnings in Compellio's BCBCTI, with the three checks each one has to pass. */
export function Warnings() {
  const { data: threats } = usePolling(api.threats, 3000);
  useAnnouncements(threats);
  return (
    <section aria-label="Warnings" className="rounded-2xl border border-line bg-panel p-6">
      <h2 className="flex items-center gap-2.5 text-xl font-semibold tracking-tight">
        <Siren className="size-5 text-muted" aria-hidden /> Warnings
      </h2>
      <p className="mt-1 text-[15px] text-muted">
        Shared through Compellio BCBCTI. Agents only follow warnings that are anchored and signed by an organisation we know.
      </p>
      {threats?.length === 0 && <p className="mt-4 text-muted">No warnings yet.</p>}
      <ul className="mt-4 grid gap-3">
        {threats?.map((threat) => (
          <Warning key={threat.stixId} threat={threat} />
        ))}
      </ul>
    </section>
  );
}

function Warning({ threat }: { threat: Threat }) {
  const { nameOf } = useSession();
  return (
    <li className={`rounded-xl border px-4 py-3.5 ${threat.trusted ? "border-transparent bg-page" : "border-fail/40 bg-fail/8"}`}>
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1">
        <span className="font-mono text-[17px] font-medium break-all">{threat.value ?? threat.name}</span>
        {threat.trusted ? (
          <span className="flex items-center gap-1.5 text-[15px] text-ok">
            <CircleCheck className="size-4" aria-hidden /> Trusted
          </span>
        ) : (
          <span className="flex items-center gap-1.5 text-[15px] font-medium text-fail">
            <ShieldX className="size-4" aria-hidden /> Refused
          </span>
        )}
      </div>
      <p className="mt-1.5 flex flex-wrap items-center gap-x-2 text-[15px] text-muted">
        {threat.sharedBy ? <OrgName org={threat.sharedBy} /> : <span className="text-fail">Unknown sender</span>}
        <span>· {ago(threat.sharedAt)} ·</span>
        <span className="font-mono" title={threat.tarId}>
          {shortTar(threat.tarId)}
        </span>
        {threat.incidentId && (
          <Link to={`/incidents/${threat.incidentId}`} className="underline underline-offset-4">
            {threat.incidentId}
          </Link>
        )}
      </p>
      {!threat.trusted && threat.problem && <p className="mt-1.5 text-[15px] text-fail">{threat.problem}</p>}
      {threat.rejectedVersions > 0 && (
        <p className="mt-1.5 text-[15px] text-warn">
          {threat.rejectedVersions} forged newer version{threat.rejectedVersions === 1 ? " was" : "s were"} refused
        </p>
      )}
      {threat.sightings.map((sighting) => (
        <p key={`${sighting.hostname}-${sighting.at}`} className="mt-1.5 flex items-center gap-2 text-[15px] text-ok">
          <ShieldBan className="size-4 shrink-0" aria-hidden />
          {sighting.hostname} of {nameOf(sighting.orgId)} {sighting.action === "blocked" ? "blocked it" : "saw it"} at{" "}
          {clock(sighting.at)}
        </p>
      ))}
    </li>
  );
}

/** Tells the viewer when a warning helped somewhere, or when a false one was refused. */
function useAnnouncements(threats: Threat[] | null) {
  const { notify, nameOf } = useSession();
  const seen = useRef<Set<string> | null>(null);
  useEffect(() => {
    if (!threats) return;
    const now = new Set<string>();
    const news: [string, "ok" | "fail"][] = [];
    for (const threat of threats) {
      const id = `threat:${threat.stixId}`;
      now.add(id);
      if (seen.current && !seen.current.has(id) && !threat.trusted)
        news.push(["A warning nobody we know signed was refused", "fail"]);
      for (const sighting of threat.sightings) {
        const key = `sighting:${threat.stixId}:${sighting.hostname}:${sighting.at}`;
        now.add(key);
        if (seen.current && !seen.current.has(key) && sighting.action === "blocked") {
          news.push([`${sighting.hostname} of ${nameOf(sighting.orgId)} blocked ${threat.value ?? "the attacker"}`, "ok"]);
        }
      }
    }
    seen.current = now;
    for (const [text, tone] of news) notify(text, tone);
  }, [threats, notify, nameOf]);
}
