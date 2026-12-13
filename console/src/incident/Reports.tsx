import { CircleCheck, Clock, Download, Landmark, TriangleAlert } from "lucide-react";
import { type FormEvent, useCallback, useEffect, useState } from "react";

import { api, ApiError } from "../api/client";
import type { IncidentDetail, ReportDraft, ReportOverview, ReportStage } from "../api/types";
import { Button, Dialog, inputStyle, OrgName, Problem } from "../components/ui";
import { clock, day, shortHash } from "../lib/format";
import { useSession } from "../lib/session";
import { useAction } from "../lib/useAction";

interface Props {
  incident: IncidentDetail;
  onChange: (incident: IncidentDetail) => void;
}

/** Section 15: NIS2 deadlines, and the exact report put on record. Witness sends nothing to anybody. */
export function Reports({ incident, onChange }: Props) {
  const [overview, setOverview] = useState<ReportOverview | null>(null);
  const [filing, setFiling] = useState<ReportStage | null>(null);
  const download = useAction();
  const load = useCallback(
    () =>
      api
        .reports(incident.incidentId)
        .then(setOverview)
        .catch(() => {}),
    [incident.incidentId],
  );

  // A new custody event may be a report, so look again
  useEffect(() => {
    load();
  }, [load, incident.versions.length]);

  if (!overview) return null;
  const closed = incident.status === "closed";
  return (
    <section aria-label="Reports to the authorities" className="rounded-2xl border border-line bg-panel p-6 sm:p-7">
      <h2 className="flex items-center gap-2.5 text-xl font-semibold tracking-tight">
        <Landmark className="size-5 text-muted" aria-hidden /> Reports to the authorities
      </h2>
      <p className="mt-1 text-[15px] text-muted">
        {overview.framework} deadlines, counted from {day(overview.awareAt)} {clock(overview.awareAt)}. A filed report is hashed
        into the chain of custody, so nobody can argue later about what was said, and when.
      </p>
      <ul className="mt-4 grid gap-3">
        {overview.stages.map((stage) => {
          const filed = stage.filed;
          return (
            <li
              key={stage.stage}
              className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 rounded-xl bg-page px-4 py-3.5"
            >
              <div className="min-w-0">
                <p className="font-medium">{stage.title}</p>
                {filed ? (
                  <p
                    className={`mt-1 flex flex-wrap items-center gap-x-2 text-[15px] ${stage.state === "filed" ? "text-ok" : "text-warn"}`}
                  >
                    <CircleCheck className="size-4" aria-hidden />
                    {stage.state === "filed" ? "Filed on time" : "Filed late"} {clock(filed.at)} by <OrgName org={filed.by} /> · v
                    {filed.seq} · <span className="font-mono">{shortHash(filed.documentSha256)}</span>
                  </p>
                ) : (
                  <p
                    className={`mt-1 flex items-center gap-2 text-[15px] ${stage.state === "overdue" ? "text-fail" : "text-muted"}`}
                  >
                    {stage.state === "overdue" ? (
                      <TriangleAlert className="size-4" aria-hidden />
                    ) : (
                      <Clock className="size-4" aria-hidden />
                    )}
                    {stage.state === "overdue" ? "Overdue since" : "Due"} {day(stage.dueAt)} {clock(stage.dueAt)}
                  </p>
                )}
              </div>
              {filed ? (
                <Button
                  busy={download.busy}
                  onClick={() => download.run(() => api.downloadReport(incident.incidentId, stage.stage))}
                >
                  <Download className="size-4" aria-hidden /> Report
                </Button>
              ) : (
                !closed && <Button onClick={() => setFiling(stage.stage)}>File…</Button>
              )}
            </li>
          );
        })}
      </ul>
      <Problem>{download.problem}</Problem>
      {filing && (
        <FileReport
          incident={incident}
          stage={filing}
          onClose={() => setFiling(null)}
          onChange={(detail) => {
            onChange(detail);
            load();
          }}
        />
      )}
    </section>
  );
}

interface FileProps extends Props {
  stage: ReportStage;
  onClose: () => void;
}

function FileReport({ incident, stage, onChange, onClose }: FileProps) {
  const { acting, nameOf } = useSession();
  const [draft, setDraft] = useState<ReportDraft | null>(null);
  const [loadProblem, setLoadProblem] = useState<string | null>(null);
  const [values, setValues] = useState<Record<string, string>>({});
  const [recipient, setRecipient] = useState("Cyber Security Agency");
  const { busy, problem, run } = useAction();

  useEffect(() => {
    api
      .reportDraft(incident.incidentId, stage)
      .then((loaded) => {
        setDraft(loaded);
        setValues(Object.fromEntries(loaded.fields.map((field) => [field.key, field.value])));
      })
      .catch((error) => setLoadProblem(error instanceof ApiError ? error.message : "The draft could not be loaded."));
  }, [incident.incidentId, stage]);

  const complete = draft?.fields.every((field) => values[field.key]?.trim()) ?? false;

  function submit(event: FormEvent) {
    event.preventDefault();
    run(async () => {
      onChange(await api.fileReport(incident.incidentId, acting, stage, recipient.trim(), values));
      onClose();
    });
  }

  return (
    <Dialog title={draft ? `File the ${draft.title.toLowerCase()}` : "File a report"} onClose={onClose} wide>
      <form onSubmit={submit} className="grid gap-5">
        {!draft && !loadProblem && <p className="text-muted">Filling in the draft from the sealed facts…</p>}
        <Problem>{loadProblem}</Problem>
        {draft && (
          <>
            <p className="text-muted">{draft.basis}</p>
            <label className="grid gap-2">
              Sent to
              <input
                value={recipient}
                onChange={(event) => setRecipient(event.target.value)}
                required
                maxLength={200}
                className={inputStyle}
              />
            </label>
            {draft.fields.map((field) => (
              <label key={field.key} className="grid gap-2">
                {field.label}
                {field.choices.length > 0 ? (
                  <select
                    value={values[field.key] ?? ""}
                    onChange={(event) => setValues({ ...values, [field.key]: event.target.value })}
                    className={inputStyle}
                  >
                    <option value="" disabled>
                      Choose…
                    </option>
                    {field.choices.map((choice) => (
                      <option key={choice}>{choice}</option>
                    ))}
                  </select>
                ) : (
                  <textarea
                    value={values[field.key] ?? ""}
                    onChange={(event) => setValues({ ...values, [field.key]: event.target.value })}
                    rows={3}
                    className={inputStyle}
                  />
                )}
              </label>
            ))}
            <div className="rounded-xl bg-page px-4 py-3 text-[15px] text-muted">
              Attached from the record, not editable: {draft.facts.custodyVersions} custody events, first sealed{" "}
              {clock(draft.facts.firstSealedAt)}, {draft.facts.evidence.length} evidence files with their hashes.
            </div>
            <p className="text-muted">
              {nameOf(acting)} signs it and it goes on record. Witness does not send it: hand it to {recipient || "the authority"}{" "}
              the usual way.
            </p>
          </>
        )}
        <Problem>{problem}</Problem>
        <div className="flex flex-wrap gap-3">
          <Button type="submit" look="primary" busy={busy} disabled={!complete || !recipient.trim()}>
            {busy ? "Signing and anchoring…" : "Put it on record"}
          </Button>
          <Button onClick={onClose}>Cancel</Button>
        </div>
      </form>
    </Dialog>
  );
}
