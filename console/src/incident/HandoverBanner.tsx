import { ArrowRightLeft } from "lucide-react";

import { api } from "../api/client";
import type { IncidentDetail } from "../api/types";
import { Button, Problem } from "../components/ui";
import { useSession } from "../lib/session";
import { useAction } from "../lib/useAction";

interface Props {
  incident: IncidentDetail;
  onChange: (incident: IncidentDetail) => void;
}

export function HandoverBanner({ incident, onChange }: Props) {
  const { acting, nameOf } = useSession();
  const { busy, problem, run } = useAction();
  const pending = incident.pendingHandover;
  if (!pending) return null;
  const receiving = acting === pending.to;
  return (
    <section
      aria-label="Hand-off"
      className="arrive mb-6 flex flex-wrap items-center gap-x-6 gap-y-4 rounded-2xl border border-warn/50 bg-warn/8 p-5 sm:px-7"
    >
      <ArrowRightLeft className="size-6 shrink-0 text-warn" aria-hidden />
      <div className="flex-1 basis-80 text-[18px]">
        {receiving ? (
          <>
            <p className="font-semibold">{nameOf(pending.from)} handed this evidence to you.</p>
            <p>Review it and accept to take custody.</p>
          </>
        ) : (
          <>
            <p className="font-semibold">Waiting for {nameOf(pending.to)} to countersign.</p>
            <p>Until then, {nameOf(pending.from)} holds custody.</p>
          </>
        )}
        <Problem>{problem}</Problem>
      </div>
      {receiving && (
        <Button
          look="primary"
          busy={busy}
          className="text-[17px]"
          onClick={() => run(async () => onChange(await api.acceptHandover(incident.incidentId, acting)))}
        >
          {busy ? "Signing and anchoring…" : "Accept and sign"}
        </Button>
      )}
    </section>
  );
}
