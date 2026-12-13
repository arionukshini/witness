import {
  ArrowRightLeft,
  Download,
  EyeOff,
  ExternalLink,
  FilePlus,
  Lock,
  MessageSquarePlus,
  Siren,
  Upload,
  X,
} from "lucide-react";
import { type DragEvent, type FormEvent, type ReactNode, useState } from "react";

import { api, VERIFY_URL } from "../api/client";
import type { IncidentDetail, OrgId } from "../api/types";
import { Button, Dialog, inputStyle, OrgName, Problem } from "../components/ui";
import { fileSize } from "../lib/format";
import { ORG_IDS, useSession } from "../lib/session";
import { useAction } from "../lib/useAction";
import { RedactedCopy } from "./Redact";
import { WarnOthers } from "./Share";

interface Props {
  incident: IncidentDetail;
  onChange: (incident: IncidentDetail) => void;
}

/** Only the holder can add evidence, hand over or close, and not while an offer is waiting. */
export function Actions({ incident, onChange }: Props) {
  const { acting, nameOf } = useSession();
  const download = useAction();
  const [open, setOpen] = useState<"handover" | "evidence" | "note" | "close" | "share" | "redact" | null>(null);
  const closed = incident.status === "closed";
  const inControl = !closed && incident.holder === acting && !incident.pendingHandover;
  const dialog = { incident, onChange, onClose: () => setOpen(null) };
  return (
    <>
      <div className="mt-5 flex flex-wrap items-center gap-3">
        {inControl && (
          <>
            <Button look="primary" onClick={() => setOpen("handover")}>
              <ArrowRightLeft className="size-4" aria-hidden /> Hand over to…
            </Button>
            <Button onClick={() => setOpen("evidence")}>
              <FilePlus className="size-4" aria-hidden /> Add evidence
            </Button>
          </>
        )}
        {!closed && (
          <>
            <Button onClick={() => setOpen("note")}>
              <MessageSquarePlus className="size-4" aria-hidden /> Add note
            </Button>
            <Button onClick={() => setOpen("share")} disabled={incident.evidence.length === 0}>
              <Siren className="size-4" aria-hidden /> Warn the others
            </Button>
            <Button onClick={() => setOpen("redact")} disabled={incident.evidence.length === 0}>
              <EyeOff className="size-4" aria-hidden /> Copy without private data
            </Button>
          </>
        )}
        {inControl && (
          <Button onClick={() => setOpen("close")}>
            <Lock className="size-4" aria-hidden /> Close incident
          </Button>
        )}
        {!closed && !inControl && !incident.pendingHandover && (
          <p className="text-muted">Only {nameOf(incident.holder)} can add evidence or hand it over.</p>
        )}
        <div className="flex flex-wrap gap-3 xl:ml-auto">
          <Button
            busy={download.busy}
            disabled={!incident.tarId}
            onClick={() => download.run(() => api.downloadPackage(incident.incidentId))}
          >
            <Download className="size-4" aria-hidden /> Download evidence package
          </Button>
          <a
            href={VERIFY_URL}
            target="_blank"
            rel="noreferrer"
            className="inline-flex min-h-10 items-center gap-2 rounded-lg border border-line px-4 py-2 hover:bg-white/5"
          >
            Verify independently <ExternalLink className="size-4" aria-hidden />
          </a>
        </div>
      </div>
      <Problem>{download.problem}</Problem>
      {open === "handover" && <HandOver {...dialog} />}
      {open === "evidence" && <AddEvidence {...dialog} />}
      {open === "note" && <AddNote {...dialog} />}
      {open === "close" && <CloseIncident {...dialog} />}
      {open === "share" && <WarnOthers {...dialog} />}
      {open === "redact" && <RedactedCopy {...dialog} />}
    </>
  );
}

interface FormProps extends Props {
  onClose: () => void;
}

interface EventFormProps {
  title: string;
  button: string;
  ready?: boolean;
  onClose: () => void;
  action: () => Promise<void>;
  children: ReactNode;
}

/** A dialog with one button that writes a custody event. */
function EventForm({ title, button, ready = true, onClose, action, children }: EventFormProps) {
  const { busy, problem, run } = useAction();
  function submit(event: FormEvent) {
    event.preventDefault();
    run(async () => {
      await action();
      onClose();
    });
  }
  return (
    <Dialog title={title} onClose={onClose}>
      <form onSubmit={submit} className="grid gap-5">
        {children}
        <Problem>{problem}</Problem>
        <div className="flex gap-3">
          <Button type="submit" look="primary" busy={busy} disabled={!ready}>
            {busy ? "Signing and anchoring…" : button}
          </Button>
          <Button onClick={onClose}>Cancel</Button>
        </div>
      </form>
    </Dialog>
  );
}

function HandOver({ incident, onChange, onClose }: FormProps) {
  const { acting, nameOf } = useSession();
  const [to, setTo] = useState<OrgId | null>(null);
  return (
    <EventForm
      title="Hand over the evidence"
      button={to ? `Hand over to ${nameOf(to)}` : "Hand over"}
      ready={to !== null}
      onClose={onClose}
      action={async () => onChange(await api.offerHandover(incident.incidentId, acting, to!))}
    >
      <fieldset className="grid gap-3">
        <legend className="mb-3">Who takes custody next?</legend>
        {ORG_IDS.filter((org) => org !== acting).map((org) => (
          <label
            key={org}
            className="flex cursor-pointer items-center rounded-xl border border-line px-4 py-3.5 text-[17px] hover:bg-white/4 has-checked:border-ink has-checked:bg-white/7 has-focus-visible:outline-2 has-focus-visible:outline-ok"
          >
            <input type="radio" name="to" className="sr-only" checked={to === org} onChange={() => setTo(org)} />
            <OrgName org={org} />
          </label>
        ))}
      </fieldset>
      <p className="text-muted">
        {nameOf(acting)} signs the offer together with the hash of the evidence package. Custody moves only when the receiver
        countersigns.
      </p>
    </EventForm>
  );
}

function AddEvidence({ incident, onChange, onClose }: FormProps) {
  const { acting } = useSession();
  const [files, setFiles] = useState<File[]>([]);
  const [summary, setSummary] = useState("");
  const [over, setOver] = useState(false);
  const add = (more: FileList) => {
    const chosen = [...more]; // the list empties itself when the input is reset
    setFiles((now) => [...now, ...chosen]);
  };

  function drag(event: DragEvent) {
    event.preventDefault();
    setOver(event.type === "dragover");
    if (event.type === "drop") add(event.dataTransfer.files);
  }
  return (
    <EventForm
      title="Add evidence"
      button="Seal evidence"
      ready={files.length > 0}
      onClose={onClose}
      action={async () => onChange(await api.addEvidence(incident.incidentId, acting, files, summary.trim()))}
    >
      <label
        onDragOver={drag}
        onDragLeave={drag}
        onDrop={drag}
        className={`relative grid cursor-pointer place-items-center gap-2 rounded-xl border-2 border-dashed px-6 py-9 text-center has-focus-visible:outline-2 has-focus-visible:outline-ok ${
          over ? "border-ok bg-ok/5" : "border-[#3a3d43]"
        }`}
      >
        <Upload className="size-6 text-muted" aria-hidden />
        Drop files here, or click to choose
        <input
          type="file"
          multiple
          className="sr-only"
          onChange={({ target }) => {
            if (target.files) add(target.files);
            target.value = "";
          }}
        />
      </label>
      {files.length > 0 && (
        <ul className="grid gap-1.5">
          {files.map((file, index) => (
            <li key={index} className="flex items-center gap-3">
              <span className="min-w-0 truncate font-mono text-[15px]">{file.name}</span>
              <span className="text-[15px] whitespace-nowrap text-muted">{fileSize(file.size)}</span>
              <button
                type="button"
                aria-label={`Remove ${file.name}`}
                className="ml-auto rounded p-1 text-muted hover:text-ink"
                onClick={() => setFiles(files.filter((_, other) => other !== index))}
              >
                <X className="size-4" aria-hidden />
              </button>
            </li>
          ))}
        </ul>
      )}
      <label className="grid gap-2">
        What is it, and where does it come from?
        <input
          value={summary}
          onChange={(event) => setSummary(event.target.value)}
          maxLength={1000}
          className={inputStyle}
          placeholder="Firewall export from the clinic's router"
        />
      </label>
    </EventForm>
  );
}

function AddNote({ incident, onChange, onClose }: FormProps) {
  const { acting, nameOf } = useSession();
  const [text, setText] = useState("");
  return (
    <EventForm
      title="Add note"
      button="Sign note"
      ready={text.trim().length > 0}
      onClose={onClose}
      action={async () => onChange(await api.addNote(incident.incidentId, acting, text.trim()))}
    >
      <label className="grid gap-2">
        Note from {nameOf(acting)}
        <textarea
          value={text}
          onChange={(event) => setText(event.target.value)}
          rows={5}
          maxLength={2000}
          className={inputStyle}
        />
      </label>
      <p className="text-muted">A note is signed and anchored like everything else. It cannot be edited or deleted later.</p>
    </EventForm>
  );
}

function CloseIncident({ incident, onChange, onClose }: FormProps) {
  const { acting } = useSession();
  return (
    <EventForm
      title="Close this incident?"
      button="Close incident"
      onClose={onClose}
      action={async () => onChange(await api.close(incident.incidentId, acting))}
    >
      <p>Nothing can be added after that. The evidence and its history stay available and can still be verified.</p>
    </EventForm>
  );
}
