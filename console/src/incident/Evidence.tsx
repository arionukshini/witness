import { useEffect, useState } from "react";

import { api, ApiError } from "../api/client";
import type { EvidenceDiff, EvidenceItem, EvidenceStatus, IncidentDetail } from "../api/types";
import { Button, Dialog, OrgName, Problem } from "../components/ui";
import { clock, fileSize, plural, shortHash } from "../lib/format";

const STATUS: Record<EvidenceStatus, { text: string; look: string }> = {
  verified: { text: "Verified", look: "text-ok" },
  source_modified: { text: "Changed on server after sealing", look: "text-warn" },
  copy_altered: { text: "Our stored copy altered", look: "text-fail" },
  missing: { text: "Missing", look: "text-fail" },
};

export function Evidence({ incident }: { incident: IncidentDetail }) {
  const [compared, setCompared] = useState<EvidenceItem | null>(null);
  return (
    <section aria-label="Evidence" className="rounded-2xl border border-line bg-panel p-6 sm:p-7">
      <h2 className="text-xl font-semibold tracking-tight">Evidence</h2>
      {incident.evidence.length === 0 ? (
        <p className="mt-2 text-muted">Nothing registered yet. Whoever holds custody can add files.</p>
      ) : (
        <ul className="mt-2">
          {incident.evidence.map((item) => (
            <Item key={item.evidenceId} item={item} onCompare={() => setCompared(item)} />
          ))}
        </ul>
      )}
      {compared && <Changes incidentId={incident.incidentId} item={compared} onClose={() => setCompared(null)} />}
    </section>
  );
}

function Item({ item, onCompare }: { item: EvidenceItem; onCompare: () => void }) {
  const status = STATUS[item.status];
  return (
    <li className="grid gap-1 border-b border-line py-3.5 last:border-0 last:pb-0">
      <div className="flex flex-wrap items-baseline justify-between gap-x-5">
        <p className="flex flex-wrap items-baseline gap-x-3">
          <span className="font-semibold wrap-anywhere">{item.name}</span>
          <span className="font-mono text-[13px] wrap-anywhere text-muted">{item.source}</span>
        </p>
        <p className={`font-medium ${status.look}`}>{status.text}</p>
      </div>
      <div className="flex flex-wrap items-baseline justify-between gap-x-5">
        <p className="flex flex-wrap items-baseline gap-x-4 text-[15px] text-muted">
          <OrgName org={item.collectedBy} className="text-ink" />
          <span className="tabular-nums">{clock(item.collectedAt)}</span>
          <span>{fileSize(item.size)}</span>
          <span className="font-mono text-sm" title={`SHA-256 ${item.sha256}`}>
            {shortHash(item.sha256)}
          </span>
        </p>
        {item.status === "source_modified" && (
          <button type="button" onClick={onCompare} className="rounded underline underline-offset-4 hover:text-warn">
            See what changed
          </button>
        )}
      </div>
    </li>
  );
}

interface ChangesProps {
  incidentId: string;
  item: EvidenceItem;
  onClose: () => void;
}

function Changes({ incidentId, item, onClose }: ChangesProps) {
  const [diff, setDiff] = useState<EvidenceDiff | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  useEffect(() => {
    api.diff(incidentId, item.evidenceId).then(setDiff, (error) => {
      setProblem(error instanceof ApiError ? error.message : "The changes could not be loaded.");
    });
  }, [incidentId, item.evidenceId]);

  return (
    <Dialog title={`${item.name}: what changed on the server`} onClose={onClose} wide>
      <Problem>{problem}</Problem>
      {!diff && !problem && <p className="text-muted">Loading…</p>}
      {diff && (
        <>
          <p className="text-[17px]">
            {describe(diff)} The copy sealed at {clock(item.collectedAt)} still has the original.
          </p>
          <ul className="mt-4 rounded-xl bg-page py-3 font-mono text-sm leading-relaxed">
            {diff.removed.map((line, index) => (
              <Line key={`removed-${index}`} removed line={line} />
            ))}
            {diff.added.map((line, index) => (
              <Line key={`added-${index}`} line={line} />
            ))}
          </ul>
          <Button className="mt-5" onClick={onClose}>
            Close
          </Button>
        </>
      )}
    </Dialog>
  );
}

function describe({ removed, added }: EvidenceDiff): string {
  if (!added.length) return `${plural(removed.length, "line")} ${removed.length === 1 ? "was" : "were"} deleted.`;
  if (!removed.length) return `${plural(added.length, "line")} ${added.length === 1 ? "was" : "were"} inserted.`;
  return `${plural(removed.length, "line")} removed, ${plural(added.length, "line")} new since.`;
}

function Line({ removed = false, line }: { removed?: boolean; line: string }) {
  return (
    <li className={`flex gap-3 px-4 py-0.5 ${removed ? "bg-fail/12 text-fail" : "bg-ok/10 text-ok"}`}>
      <span className="select-none">
        <span aria-hidden>{removed ? "−" : "+"}</span>
        <span className="sr-only">{removed ? "Removed:" : "Added:"}</span>
      </span>
      <span className="break-all whitespace-pre-wrap">{line}</span>
    </li>
  );
}
