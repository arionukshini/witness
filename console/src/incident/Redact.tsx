import { type FormEvent, useEffect, useMemo, useRef, useState } from "react";

import { api, ApiError } from "../api/client";
import type { EvidenceLines, IncidentDetail } from "../api/types";
import { Button, Dialog, inputStyle, Problem } from "../components/ui";
import { clock } from "../lib/format";
import { useSession } from "../lib/session";
import { useAction } from "../lib/useAction";

interface Props {
  incident: IncidentDetail;
  onChange: (incident: IncidentDetail) => void;
  onClose: () => void;
}

/** Section 14: a copy of a log with private lines hidden. Every line still shown stays provable. */
export function RedactedCopy({ incident, onChange, onClose }: Props) {
  const { acting, nameOf } = useSession();
  const [evidenceId, setEvidenceId] = useState(incident.evidence[0]?.evidenceId ?? "");
  const [lines, setLines] = useState<EvidenceLines | null>(null);
  const [loadProblem, setLoadProblem] = useState<string | null>(null);
  const [hidden, setHidden] = useState<Set<number>>(new Set());
  const [recipient, setRecipient] = useState("Insurer");
  const [reason, setReason] = useState("Patient data");
  const { busy, problem, run } = useAction();
  const list = useRef<HTMLOListElement>(null);

  useEffect(() => {
    setLines(null);
    setLoadProblem(null);
    if (!evidenceId) return;
    api
      .lines(incident.incidentId, evidenceId)
      .then((loaded) => {
        setLines(loaded);
        setHidden(new Set(loaded.lines.filter((line) => line.personal).map((line) => line.n)));
      })
      .catch((error) => setLoadProblem(error instanceof ApiError ? error.message : "The lines could not be loaded."));
  }, [incident.incidentId, evidenceId]);

  // Show where the first private line is, so nobody has to scroll for it
  useEffect(() => {
    const first = list.current?.querySelector<HTMLElement>("[data-hidden]");
    if (first && list.current) list.current.scrollTop = first.offsetTop - 60;
  }, [lines]);

  const suggested = useMemo(() => lines?.lines.filter((line) => line.personal).length ?? 0, [lines]);

  function toggle(n: number) {
    const next = new Set(hidden);
    if (!next.delete(n)) next.add(n);
    setHidden(next);
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    run(async () => {
      const detail = await api.redact(incident.incidentId, acting, recipient.trim(), reason.trim(), {
        [evidenceId]: [...hidden].sort((a, b) => a - b),
      });
      onChange(detail);
      await api.downloadRedacted(incident.incidentId, detail.versions.at(-1)!.version);
      onClose();
    });
  }

  return (
    <Dialog title="Copy without private data" onClose={onClose} wide>
      <form onSubmit={submit} className="grid gap-5">
        <div className="grid gap-4 sm:grid-cols-3">
          <label className="grid gap-2">
            Evidence
            <select value={evidenceId} onChange={(event) => setEvidenceId(event.target.value)} className={inputStyle}>
              {incident.evidence.map((item) => (
                <option key={item.evidenceId} value={item.evidenceId}>
                  {item.name} · {item.evidenceId} · {clock(item.collectedAt)}
                </option>
              ))}
            </select>
          </label>
          <label className="grid gap-2">
            For
            <input
              value={recipient}
              onChange={(event) => setRecipient(event.target.value)}
              required
              maxLength={200}
              className={inputStyle}
            />
          </label>
          <label className="grid gap-2">
            Why lines are hidden
            <input
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              required
              maxLength={200}
              className={inputStyle}
            />
          </label>
        </div>
        {!lines && !loadProblem && evidenceId && <p className="text-muted">Loading the lines…</p>}
        <Problem>{loadProblem}</Problem>
        {lines && (
          <>
            <p className="text-muted">
              {hidden.size} of {lines.lines.length} lines hidden
              {suggested > 0 && <>, {suggested} of them because they look like private data</>}. Click a line to hide or show it.
            </p>
            <ol
              ref={list}
              className="relative max-h-[30vh] overflow-auto rounded-xl bg-page py-2 font-mono text-[13.5px] leading-6"
            >
              {lines.lines.map((line) => {
                const off = hidden.has(line.n);
                return (
                  <li key={line.n} data-hidden={line.personal ? "" : undefined}>
                    <label className="flex cursor-pointer gap-3 px-3 hover:bg-white/4">
                      <input type="checkbox" className="sr-only" checked={off} onChange={() => toggle(line.n)} />
                      <span className="w-9 shrink-0 text-right text-muted select-none">{line.n}</span>
                      {off ? (
                        <span
                          className="my-1 flex-1 rounded-sm bg-black text-transparent select-none"
                          title={line.personal ?? "hidden"}
                        >
                          hidden
                        </span>
                      ) : (
                        <span className="min-w-0 flex-1 break-words whitespace-pre-wrap">{line.text || " "}</span>
                      )}
                      {line.personal && <span className="shrink-0 font-sans text-warn">{line.personal}</span>}
                    </label>
                  </li>
                );
              })}
            </ol>
          </>
        )}
        <p className="text-muted">
          {nameOf(acting)} signs the copy, and it goes on record. The receiver can check every shown line against the blockchain
          without seeing the hidden ones.
        </p>
        <Problem>{problem}</Problem>
        <div className="flex flex-wrap gap-3">
          <Button type="submit" look="primary" busy={busy} disabled={!lines}>
            {busy ? "Signing and anchoring…" : "Make the copy and download it"}
          </Button>
          <Button onClick={onClose}>Cancel</Button>
        </div>
      </form>
    </Dialog>
  );
}
