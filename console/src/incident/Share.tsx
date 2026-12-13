import { CircleCheck } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";

import { api, ApiError } from "../api/client";
import type { IncidentDetail, IndicatorCandidate } from "../api/types";
import { Button, Dialog, Problem } from "../components/ui";
import { shortTar } from "../lib/format";
import { useSession } from "../lib/session";
import { useAction } from "../lib/useAction";

const KIND = { ip: "Address", user: "User account", url: "Web address" };

interface Props {
  incident: IncidentDetail;
  onChange: (incident: IncidentDetail) => void;
  onClose: () => void;
}

/** Section 13: pick what to share from the sealed evidence. Each pick becomes a signed STIX object and a TAR. */
export function WarnOthers({ incident, onChange, onClose }: Props) {
  const { acting, nameOf } = useSession();
  const [found, setFound] = useState<IndicatorCandidate[] | null>(null);
  const [loadProblem, setLoadProblem] = useState<string | null>(null);
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const { busy, problem, run } = useAction();
  const key = (item: IndicatorCandidate) => `${item.kind}:${item.value}`;

  useEffect(() => {
    api
      .indicators(incident.incidentId)
      .then((items) => {
        setFound(items);
        setChosen(new Set(items.filter((item) => item.suggested && !item.shared).map(key)));
      })
      .catch((error) => setLoadProblem(error instanceof ApiError ? error.message : "The suggestions could not be loaded."));
  }, [incident.incidentId]);

  function submit(event: FormEvent) {
    event.preventDefault();
    const picked = found!.filter((item) => chosen.has(key(item))).map(({ kind, value }) => ({ kind, value }));
    run(async () => {
      onChange(await api.share(incident.incidentId, acting, picked));
      onClose();
    });
  }

  function toggle(item: IndicatorCandidate) {
    const next = new Set(chosen);
    if (!next.delete(key(item))) next.add(key(item));
    setChosen(next);
  }

  return (
    <Dialog title="Warn the other organisations" onClose={onClose} wide>
      <form onSubmit={submit} className="grid gap-5">
        <p className="text-muted">
          Found in the sealed evidence. {nameOf(acting)} signs each warning, and Compellio BCBCTI anchors it as a TAR. Agents of
          the other organisations block what they trust within seconds.
        </p>
        {!found && !loadProblem && <p className="text-muted">Looking through the evidence…</p>}
        <Problem>{loadProblem}</Problem>
        {found?.length === 0 && <p>Nothing in the evidence looks like an attacker's address or account.</p>}
        {found && found.length > 0 && (
          <ul className="grid max-h-[50vh] gap-2.5 overflow-auto">
            {found.map((item) => (
              <li key={key(item)}>
                <label
                  className={`flex items-start gap-4 rounded-xl border px-4 py-3.5 ${
                    item.shared
                      ? "border-line opacity-80"
                      : "cursor-pointer border-line hover:bg-white/4 has-checked:border-ok/60 has-checked:bg-ok/5"
                  }`}
                >
                  <input
                    type="checkbox"
                    className="mt-1.5 size-4 accent-[#b5f05a]"
                    checked={!!item.shared || chosen.has(key(item))}
                    disabled={!!item.shared || busy}
                    onChange={() => toggle(item)}
                  />
                  <span className="grid min-w-0 gap-1">
                    <span className="flex flex-wrap items-center gap-x-3">
                      <span className="font-mono text-[17px] font-medium">{item.value}</span>
                      <span className="text-[15px] text-muted">
                        {KIND[item.kind] ?? item.kind} · in {item.lines} log line{item.lines === 1 ? "" : "s"}
                      </span>
                      {item.suggested && !item.shared && <span className="text-[15px] text-warn">part of the attack</span>}
                      {item.shared && (
                        <span className="flex items-center gap-1.5 text-[15px] text-ok">
                          <CircleCheck className="size-4" aria-hidden /> Shared as {shortTar(item.shared.tarId)}
                        </span>
                      )}
                    </span>
                    <span className="truncate font-mono text-[13.5px] text-muted" title={item.example}>
                      {item.example}
                    </span>
                  </span>
                </label>
              </li>
            ))}
          </ul>
        )}
        <Problem>{problem}</Problem>
        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" look="primary" busy={busy} disabled={chosen.size === 0 || !found}>
            {busy ? "Signing and registering, about 5 s each…" : `Warn the others${chosen.size > 1 ? ` (${chosen.size})` : ""}`}
          </Button>
          <Button onClick={onClose}>Cancel</Button>
        </div>
      </form>
    </Dialog>
  );
}
