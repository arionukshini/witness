import { Check, CircleCheck, ShieldAlert, TriangleAlert, X } from "lucide-react";
import { useState } from "react";

import { api } from "../api/client";
import type { OnchainReport } from "../api/types";
import { Button, Problem } from "../components/ui";
import { clock, plural, shortHash } from "../lib/format";
import { useAction } from "../lib/useAction";

export function ChainCheck({ incidentId }: { incidentId: string }) {
  const [report, setReport] = useState<OnchainReport | null>(null);
  const { busy, problem, run } = useAction();
  return (
    <section aria-label="Blockchain check" className="rounded-2xl border border-line bg-panel p-6 sm:p-7">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex-1 basis-72">
          <h2 className="text-xl font-semibold tracking-tight">Blockchain check</h2>
          <p className="mt-1 text-muted">Hashes every record again and compares it with the Registry and the blockchain.</p>
        </div>
        <Button
          look={report ? "quiet" : "primary"}
          busy={busy}
          onClick={() => run(async () => setReport(await api.onchain(incidentId)))}
        >
          {report ? "Check again" : "Check against the blockchain"}
        </Button>
      </div>
      <div aria-live="polite">
        <Problem>{problem}</Problem>
        {report && !problem && (
          <div className="arrive mt-5" key={report.checkedAt}>
            <Verdict report={report} />
            <Comparison report={report} />
          </div>
        )}
      </div>
    </section>
  );
}

function Verdict({ report }: { report: OnchainReport }) {
  const { verdict, rows, chainId, checkedAt, chainTotalVersions, dbVersions } = report;
  const wrong = rows.filter((row) => !row.match).map((row) => row.version);
  const checked = `Chain ${chainId}, checked ${clock(checkedAt)}`;
  if (verdict === "db_tampered") {
    return (
      <div role="alert" className="flex gap-4 rounded-xl bg-fail p-5 text-[#2a0707]">
        <ShieldAlert className="mt-0.5 size-8 shrink-0" aria-hidden />
        <div>
          <p className="text-[21px] leading-snug font-bold">
            Our own database no longer matches what was anchored on the blockchain.
          </p>
          <p className="mt-1 text-[17px] font-medium">
            {wrong.length === 1 ? `Version ${wrong[0]} was` : `Versions ${wrong.join(", ")} were`} changed after being sealed.{" "}
            {checked}.
          </p>
        </div>
      </div>
    );
  }
  if (verdict === "consistent") {
    return (
      <div className="flex gap-4 rounded-xl border border-ok/40 bg-ok/8 p-5">
        <CircleCheck className="mt-0.5 size-7 shrink-0 text-ok" aria-hidden />
        <div>
          <p className="text-[19px] leading-snug font-semibold">
            {rows.length === 1 ? "The custody event matches" : `All ${rows.length} custody events match`} the blockchain.
          </p>
          <p className="mt-1 text-muted">{checked}</p>
        </div>
      </div>
    );
  }
  return (
    <div className="flex gap-4 rounded-xl border border-warn/50 bg-warn/8 p-5">
      <TriangleAlert className="mt-0.5 size-7 shrink-0 text-warn" aria-hidden />
      <div>
        <p className="text-[19px] leading-snug font-semibold">
          {verdict === "registry_mismatch"
            ? "The Registry's copy does not match the blockchain. Our database does."
            : `The blockchain knows ${plural(chainTotalVersions - dbVersions, "custody event")} that our database does not.`}
        </p>
        <p className="mt-1 text-muted">{checked}</p>
      </div>
    </div>
  );
}

function Comparison({ report }: { report: OnchainReport }) {
  return (
    <div className="mt-4 overflow-x-auto">
      <table className="w-full text-left">
        <thead className="text-[15px] text-muted">
          <tr className="border-b border-line *:py-2 *:pr-3 *:font-normal">
            <th>
              <span className="sr-only">Version</span>
            </th>
            <th>Our database</th>
            <th>Registry</th>
            <th>Blockchain</th>
            <th>
              <span className="sr-only">Same</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {report.rows.map((row) => (
            <tr key={row.version} className={`border-b border-line *:py-2.5 *:pr-3 last:border-0 ${row.match ? "" : "bg-fail/10"}`}>
              <td className="pl-1">v{row.version}</td>
              <td className={`font-mono text-[13px] whitespace-nowrap min-[106rem]:text-sm ${row.match ? "" : "font-semibold text-fail"}`}>
                {shortHash(row.dbChecksum)}
              </td>
              <td className="font-mono text-[13px] whitespace-nowrap min-[106rem]:text-sm">
                {row.registryChecksum ? shortHash(row.registryChecksum) : "nothing"}
              </td>
              <td className="font-mono text-[13px] whitespace-nowrap min-[106rem]:text-sm">
                {row.chainChecksum ? shortHash(row.chainChecksum) : "nothing yet"}
              </td>
              <td>
                {row.match ? (
                  <Check className="size-5 text-ok" aria-label="Same" />
                ) : (
                  <X className="size-5 text-fail" aria-label="Different" />
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
