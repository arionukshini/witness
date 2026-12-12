import { CircleCheck, TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";
import { BrowserRouter, Link, Route, Routes, useParams } from "react-router-dom";

import { TopBar } from "./components/TopBar";
import { SessionProvider, useSession } from "./lib/session";
import { Dashboard } from "./pages/Dashboard";
import { IncidentPage } from "./pages/IncidentPage";

export function App() {
  return (
    <SessionProvider>
      <BrowserRouter>
        <TopBar />
        <ServiceNotice />
        <main className="mx-auto max-w-[1760px] px-5 py-8 sm:px-8">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/incidents/:id" element={<IncidentRoute />} />
            <Route path="*" element={<NotFound />} />
          </Routes>
        </main>
        <Toasts />
      </BrowserRouter>
    </SessionProvider>
  );
}

/** A new key per incident, so nothing from the last one stays on screen. */
function IncidentRoute() {
  const { id = "" } = useParams();
  return <IncidentPage key={id} id={id} />;
}

function NotFound() {
  return (
    <p className="text-muted">
      There is nothing here. <Link to="/" className="text-ink underline">Go to the incidents</Link>
    </p>
  );
}

function ServiceNotice() {
  const { unreachable, starting, health } = useSession();
  if (unreachable) return <Notice tone="fail">{unreachable.message} Trying again…</Notice>;
  if (health?.registry === "down" || health?.chain === "down") {
    const down = [health.registry === "down" && "The Registry", health.chain === "down" && "The blockchain"].filter(Boolean).join(" and ");
    return (
      <Notice tone="warn">
        {down} cannot be reached. New evidence is still sealed here, and anchored as soon as the connection is back.
      </Notice>
    );
  }
  if (starting) return <Notice tone="warn">Registry starting… The organisations are being registered. This takes about 30 seconds.</Notice>;
  return null;
}

function Notice({ tone, children }: { tone: "warn" | "fail"; children: ReactNode }) {
  const look = tone === "fail" ? "border-fail/40 bg-fail/10 text-fail" : "border-warn/40 bg-warn/10 text-warn";
  return (
    <p role="status" className={`border-b px-5 py-3 text-center ${look}`}>
      {children}
    </p>
  );
}

function Toasts() {
  const { toasts } = useSession();
  return (
    <div aria-live="polite" className="pointer-events-none fixed right-6 bottom-6 z-50 flex flex-col items-end gap-3">
      {toasts.map(({ id, text, tone }) => {
        const Icon = tone === "ok" ? CircleCheck : TriangleAlert;
        return (
          <p key={id} className="arrive flex max-w-md items-center gap-3 rounded-xl border border-line bg-[#222428] px-5 py-3.5 text-[17px] shadow-2xl">
            <Icon className={`size-5 shrink-0 ${tone === "ok" ? "text-ok" : "text-fail"}`} aria-hidden />
            {text}
          </p>
        );
      })}
    </div>
  );
}
