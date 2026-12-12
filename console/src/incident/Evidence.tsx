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
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left">
            <thead className="text-[15px] text-muted">
              <tr className="border-b border-line *:py-2 *:pr-4 *:font-normal">
                <th>File</th>
                <th>Collected</th>
                <th>SHA-256</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {incident.evidence.map((item) => (
                <tr key={item.evidenceId} className="border-b border-line align-top *:py-3 *:pr-4 last:border-0">
                  <td>
                    <p className="font-medium break-words">{item.name}</p>
                    <p className="font-mono text-[13px] break-all text-muted">{item.source}</p>
                  </td>
                  <td className="whitespace-nowrap">
                    <p className="tabular-nums">{clock(item.collectedAt)}</p>
                    <OrgName org={item.collectedBy} className="text-[15px]" />
                  </td>
                  <td className="whitespace-nowrap">
                    <p className="font-mono text-[15px]" title={item.sha256}>
                      {shortHash(item.sha256)}
                    </p>
                    <p className="text-[15px] text-muted">{fileSize(item.size)}</p>
                  </td>
                  <td>
                    <p className={`font-medium ${STATUS[item.status].look}`}>{STATUS[item.status].text}</p>
                    {item.status === "source_modified" && (
                      <button
                        type="button"
                        onClick={() => setCompared(item)}
                        className="rounded underline underline-offset-4 hover:text-warn"
                      >
                        See what changed
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {compared && <Changes incidentId={incident.incidentId} item={compared} onClose={() => setCompared(null)} />}
    </section>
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
  return `${plural(removed.length, "line")} removed, ${added.length} added.`;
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
