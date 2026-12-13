import { Radio } from "lucide-react";
import { Link } from "react-router-dom";

import { api } from "../api/client";
import type { HostSummary } from "../api/types";
import { OrgName } from "../components/ui";
import { ago, clock, plural } from "../lib/format";
import { usePolling } from "../lib/usePolling";

const STATE = {
  recording: { text: "Recording", look: "text-ok", dot: "bg-ok animate-pulse" },
  silent: { text: "Silent", look: "text-fail", dot: "bg-fail" },
  stopped: { text: "Stopped", look: "text-muted", dot: "bg-muted" },
};

/** Section 12: every server keeps a signed checkpoint of its logs, every few seconds. */
export function Servers() {
  const { data: hosts } = usePolling(api.hosts, 2000);
  return (
    <section aria-label="Servers" className="rounded-2xl border border-line bg-panel p-6">
      <h2 className="flex items-center gap-2.5 text-xl font-semibold tracking-tight">
        <Radio className="size-5 text-muted" aria-hidden /> Flight recorder
      </h2>
      <p className="mt-1 text-[15px] text-muted">Every log, checkpointed and anchored all the time, also before an attack.</p>
      {hosts?.length === 0 && <p className="mt-4 text-muted">No server is recording yet. Start an agent.</p>}
      <ul className="mt-4 grid gap-3">
        {hosts?.map((host) => (
          <Server key={host.hostId} host={host} />
        ))}
      </ul>
    </section>
  );
}

function Server({ host }: { host: HostSummary }) {
  const state = STATE[host.state] ?? STATE.stopped;
  const lastGap = host.gaps.at(-1);
  const lastChange = host.changes.at(-1);
  return (
    <li className="rounded-xl bg-page px-4 py-3.5">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1">
        <p className="flex items-center gap-3">
          <span className="font-mono text-[17px] font-medium">{host.hostname}</span>
          <OrgName org={host.orgId} className="text-[15px]" />
        </p>
        <p className={`flex items-center gap-2 text-[15px] font-medium ${state.look}`}>
          <span className={`size-2 rounded-full ${state.dot}`} aria-hidden />
          {state.text}
          {host.state === "silent" && <span className="font-normal"> for {host.secondsSinceLast} s</span>}
        </p>
      </div>
      <p className="mt-1.5 text-[15px] text-muted">
        Checkpoint {host.checkpointCount} · every {host.intervalSeconds} s · {host.anchoredCount} anchored ·{" "}
        {plural(host.files.length, "file")} watched
      </p>
      {lastGap && (
        <p className="mt-1.5 text-[15px] text-warn">
          Not watched for {lastGap.seconds} s at {clock(lastGap.from)}
          {lastGap.changed.length > 0 && (
            <>. Changed meanwhile: {lastGap.changed.map((source) => source.split("/").pop()).join(", ")}</>
          )}
        </p>
      )}
      {lastChange && !lastGap && (
        <p className="mt-1.5 text-[15px] text-warn">
          {lastChange.source.split("/").pop()} {lastChange.kind === "log" ? "lost lines" : "changed"}, checkpoint {lastChange.seq}
          , {ago(lastChange.at)}
        </p>
      )}
      {host.incidentId && (
        <Link to={`/incidents/${host.incidentId}`} className="mt-1.5 inline-block text-[15px] underline underline-offset-4">
          {host.incidentId}
        </Link>
      )}
    </li>
  );
}
