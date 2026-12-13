import { Link } from "react-router-dom";

import { ORG_IDS, useSession } from "../lib/session";
import { orgColor } from "./ui";

export function TopBar() {
  return (
    <header className="border-b border-line">
      <div className="mx-auto flex max-w-[1760px] flex-wrap items-center gap-x-8 gap-y-3 px-5 py-3.5 sm:px-8">
        <Link to="/" className="flex items-center gap-3 rounded-md text-[22px] font-semibold tracking-tight">
          <img src="/eye.svg" alt="" className="size-8" />
          witness.
        </Link>
        <ActingAs />
        <Status />
      </div>
    </header>
  );
}

function ActingAs() {
  const { acting, actAs, nameOf } = useSession();
  return (
    <fieldset className="flex items-center gap-3 sm:ml-auto">
      <legend className="sr-only">Acting as</legend>
      <span className="hidden text-muted md:inline" aria-hidden>
        Acting as
      </span>
      <div className="flex flex-wrap rounded-xl border border-line bg-panel p-1">
        {ORG_IDS.map((org) => (
          <label
            key={org}
            className="flex cursor-pointer items-center gap-2 rounded-lg px-3 py-1.5 text-muted hover:text-ink has-checked:bg-white/9 has-checked:font-medium has-checked:text-ink has-focus-visible:outline-2 has-focus-visible:outline-ok"
          >
            <input type="radio" name="acting" className="sr-only" checked={acting === org} onChange={() => actAs(org)} />
            <span className="size-2.5 rounded-full" style={{ background: orgColor(org) }} aria-hidden />
            {nameOf(org)}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

function Status() {
  const { health, unreachable } = useSession();
  if (!unreachable && !health) return null;
  return (
    <ul className="flex items-center gap-5 text-[15px] text-muted" aria-label="Services">
      {unreachable || !health ? (
        <Service name="Backend" up={false} />
      ) : (
        <>
          <Service name="Registry" up={health.registry === "ok"} />
          <Service name="Chain" up={health.chain === "ok"} />
          {health.exchange && <Service name="BCBCTI" up={health.exchange === "ok"} />}
          <li>{health.network === "local" ? "local chain" : health.network}</li>
        </>
      )}
    </ul>
  );
}

function Service({ name, up }: { name: string; up: boolean }) {
  return (
    <li className={`flex items-center gap-2 ${up ? "" : "text-fail"}`}>
      <span className={`size-2 rounded-full ${up ? "bg-ok" : "bg-fail"}`} aria-hidden />
      {up ? name : `${name} down`}
    </li>
  );
}
