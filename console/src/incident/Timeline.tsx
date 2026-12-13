import { CircleCheck, Download, FileText, LoaderCircle, Radio, ShieldAlert } from "lucide-react";

import { api } from "../api/client";
import type { CustodyVersion, IncidentDetail, OrgId } from "../api/types";
import { Button, CopyButton, orgColor, OrgName, Problem } from "../components/ui";
import { addedFiles, ago, clock, day, hostName, plural, sealFacts, shortHash, shortTar, STAGE_TITLE } from "../lib/format";
import { useSession } from "../lib/session";
import { useAction } from "../lib/useAction";

/** The line runs in the colour of whoever held the evidence at that time. */
export function Timeline({ incident }: { incident: IncidentDetail }) {
  let holder = incident.versions[0]?.record.actor.orgId;
  const events = incident.versions.map((version, index) => {
    const before = holder;
    if (version.record.event === "HANDOVER_ACCEPTED") holder = version.record.handover!.to;
    return { version, previous: incident.versions[index - 1], before, after: holder };
  });
  return (
    <section aria-label="Chain of custody" className="rounded-2xl border border-line bg-panel p-6 sm:p-7">
      <h2 className="mb-5 text-xl font-semibold tracking-tight">Chain of custody</h2>
      <ol>
        {events.map((event, index) => (
          <Event key={event.version.version} incidentId={incident.incidentId} last={index === events.length - 1} {...event} />
        ))}
      </ol>
    </section>
  );
}

interface EventProps {
  incidentId: string;
  version: CustodyVersion;
  previous?: CustodyVersion;
  before: OrgId;
  after: OrgId;
  last: boolean;
}

function Event({ incidentId, version, previous, before, after, last }: EventProps) {
  const { nameOf } = useSession();
  const { record, anchored, checksum } = version;
  const { delay, what } = sealFacts(version);
  const files = addedFiles(version, previous);
  const old = Date.now() - Date.parse(record.at) > 86_400_000;
  return (
    <li id={`event-${version.version}`} className="arrive scroll-my-8 grid grid-cols-[5.6rem_1.5rem_minmax(0,1fr)] gap-x-3">
      <div className="text-right">
        <time dateTime={record.at} className="text-[17px] leading-7 font-medium tabular-nums">
          {clock(record.at)}
        </time>
        <p className="text-[15px] text-muted">{old ? day(record.at) : ago(record.at)}</p>
      </div>
      <div className="relative flex justify-center" aria-hidden>
        {previous && <span className="absolute top-0 h-2 w-[3px]" style={{ background: orgColor(before) }} />}
        {!last && <span className="absolute top-5 bottom-0 w-[3px]" style={{ background: orgColor(after) }} />}
        <span
          className="relative mt-1.5 size-4 rounded-full border-[3px] border-panel"
          style={{ background: orgColor(after), boxShadow: `0 0 0 2px ${orgColor(after)}` }}
        />
      </div>
      <div className={last ? "" : "pb-6"}>
        <div className="flex flex-wrap items-start justify-between gap-x-4">
          <h3 className="text-[18px] leading-7 font-semibold">{eventLabel(version, nameOf)}</h3>
          <p className="flex items-center gap-3 text-[15px] leading-7 whitespace-nowrap">
            <span className="text-muted">v{version.version}</span>
            {anchored ? (
              <span className="inline-flex items-center gap-1.5 text-ok">
                <CircleCheck className="size-4" aria-hidden /> Anchored
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 text-muted">
                <LoaderCircle className="size-4 animate-spin" aria-hidden /> Anchoring…
              </span>
            )}
          </p>
        </div>
        <p className="flex flex-wrap items-center gap-x-3 text-[15px]">
          <OrgName org={record.actor.orgId} />
          {record.trigger && <span className="text-muted">{record.actor.by}</span>}
        </p>
        {record.trigger && (
          <>
            <p className="mt-1.5">
              {what}
              {delay && <span className="font-semibold">, sealed {delay} after detection</span>}
            </p>
            <p
              className="mt-1.5 rounded-lg bg-page px-3 py-2 font-mono text-[13.5px] leading-relaxed break-words text-muted"
              title={`Rule: ${record.trigger.rule}`}
            >
              {record.trigger.line}
            </p>
          </>
        )}
        {!record.trigger && SAYS_WHAT.has(record.event) && <p className="mt-2 break-words whitespace-pre-wrap">{what}</p>}
        <Extra incidentId={incidentId} version={version} />
        <details className="group mt-2 text-[15px]">
          <summary className="flex list-none flex-wrap items-center gap-x-5 rounded text-muted hover:text-ink [&::-webkit-details-marker]:hidden">
            {files.map((name, index) => (
              <span key={index} className="inline-flex items-center gap-1.5 font-mono text-ink">
                <FileText className="size-4 text-muted" aria-hidden />
                {name}
              </span>
            ))}
            <span className="font-mono text-sm">{shortHash(checksum)}</span>
            <span className="underline underline-offset-4 group-open:hidden">Signed record</span>
            <span className="hidden underline underline-offset-4 group-open:inline">Hide signed record</span>
          </summary>
          <SignedRecord incidentId={incidentId} version={version} />
        </details>
      </div>
    </li>
  );
}

/** Events whose summary is worth reading. Unknown events too, so nothing new is ever blank. */
const QUIET = new Set(["OPENED", "HANDOVER_OFFERED", "HANDOVER_ACCEPTED", "CLOSED"]);
const SAYS_WHAT = { has: (event: string) => !QUIET.has(event) };

function eventLabel({ record }: CustodyVersion, nameOf: (org: OrgId) => string): string {
  switch (record.event) {
    case "OPENED":
      return "Incident opened";
    case "SEALED":
      return record.trigger ? "Evidence sealed automatically" : "Evidence added";
    case "NOTE":
      return "Note";
    case "HANDOVER_OFFERED":
      return `Hand-off offered to ${nameOf(record.handover!.to)}`;
    case "HANDOVER_ACCEPTED":
      return `Accepted by ${nameOf(record.handover!.to)}, countersigned`;
    case "CLOSED":
      return "Incident closed";
    case "SILENCE":
      return record.silence ? `${hostName(record.silence.hostId)} went silent` : "A server went silent";
    case "SHARED":
      return "Other organisations warned";
    case "REDACTED":
      return record.redaction ? `Copy without private data, for ${record.redaction.recipient}` : "Copy without private data";
    case "REPORTED":
      return record.report
        ? `${STAGE_TITLE[record.report.stage] ?? "Report"} filed with ${record.report.recipient}`
        : "Report filed";
    default:
      return String(record.event);
  }
}

/** What only some events carry: the recorder, a silence, a warning, a redacted copy, a report. */
function Extra({ incidentId, version }: { incidentId: string; version: CustodyVersion }) {
  const { record } = version;
  const { busy, problem, run } = useAction();
  const box = "mt-2 rounded-lg bg-page px-3 py-2.5 text-[15px]";
  if (record.recorder) {
    return (
      <p className="mt-2 flex items-center gap-2 text-[15px] text-muted">
        <Radio className="size-4 shrink-0 text-ok" aria-hidden />
        Linked to checkpoint {record.recorder.seq} of {hostName(record.recorder.hostId)}, the last one before this seal
      </p>
    );
  }
  if (record.silence) {
    return (
      <p className={`${box} flex items-start gap-2 text-warn`}>
        <ShieldAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
        <span>
          Last checkpoint {record.silence.lastSeq} at {clock(record.silence.lastAt)}. Whatever happened after that was not
          watched, and the gap is now on record for good.
        </span>
      </p>
    );
  }
  if (record.share) {
    return (
      <ul className={`${box} grid gap-1.5`}>
        {record.share.indicators.map((item) => (
          <li key={item.stixId} className="flex flex-wrap items-center gap-x-3">
            <span className="font-mono text-ink">{item.value}</span>
            <span className="text-muted">
              sent through {record.share!.via} as <span className="font-mono">{shortTar(item.tarId)}</span>
            </span>
          </li>
        ))}
      </ul>
    );
  }
  if (record.redaction) {
    const { files } = record.redaction;
    return (
      <div className={`${box} grid gap-2`}>
        {files.map((file) => {
          const name = record.evidence.find((item) => item.evidenceId === file.evidenceId)?.name ?? file.evidenceId;
          return (
            <p key={file.evidenceId}>
              <span className="font-mono">{name}</span>: {plural(file.lines - file.hidden, "line")} shown,{" "}
              {file.hidden} hidden. Every shown line can still be proven original.
            </p>
          );
        })}
        <Button busy={busy} className="justify-self-start" onClick={() => run(() => api.downloadRedacted(incidentId, version.version))}>
          <Download className="size-4" aria-hidden /> Download this copy
        </Button>
        <Problem>{problem}</Problem>
      </div>
    );
  }
  if (record.report) {
    const { onTime, dueAt, stage } = record.report;
    return (
      <div className={`${box} grid gap-2`}>
        <p className={onTime ? "text-ok" : "text-warn"}>
          {onTime ? "On time" : "Late"}: due {day(dueAt)} {clock(dueAt)}. The exact report is hashed in this record.
        </p>
        <Button busy={busy} className="justify-self-start" onClick={() => run(() => api.downloadReport(incidentId, stage))}>
          <Download className="size-4" aria-hidden /> Download the report
        </Button>
        <Problem>{problem}</Problem>
      </div>
    );
  }
  return null;
}

function SignedRecord({ incidentId, version }: { incidentId: string; version: CustodyVersion }) {
  const { record, checksum } = version;
  const { nameOf } = useSession();
  const { busy, problem, run } = useAction();
  const json = JSON.stringify(record, null, 2);
  return (
    <div className="mt-3 grid grid-cols-[minmax(0,1fr)] gap-3 rounded-xl bg-page p-4">
      <Hash label="Checksum" value={checksum} />
      <Hash label={`Ed25519 signature of ${nameOf(record.signature.orgId)}`} value={record.signature.value} />
      <div>
        <div className="flex items-center justify-between text-muted">
          Record
          <CopyButton value={json} label="Copy the record" />
        </div>
        <pre className="max-h-80 overflow-auto font-mono text-[13px] leading-relaxed">{json}</pre>
      </div>
      {record.event === "HANDOVER_OFFERED" && (
        <>
          <Button busy={busy} className="justify-self-start" onClick={() => run(() => api.downloadPackage(incidentId, record.seq))}>
            <Download className="size-4" aria-hidden />
            Download the package as it was offered
          </Button>
          <Problem>{problem}</Problem>
        </>
      )}
    </div>
  );
}

function Hash({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <div className="flex items-center justify-between text-muted">
        {label}
        <CopyButton value={value} label={`Copy: ${label}`} />
      </div>
      <p className="font-mono text-[13px] break-all">{value}</p>
    </div>
  );
}
