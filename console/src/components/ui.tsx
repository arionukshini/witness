import { Check, Copy, LoaderCircle, X } from "lucide-react";
import { type ButtonHTMLAttributes, type ReactNode, useEffect, useRef, useState } from "react";

import type { OrgId } from "../api/types";
import { useSession } from "../lib/session";

const BUTTONS = {
  primary: "bg-ok text-[#14180b] font-semibold hover:brightness-110",
  quiet: "border border-line text-ink hover:bg-white/5",
  danger: "border border-fail/50 text-fail hover:bg-fail/10",
};

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  look?: keyof typeof BUTTONS;
  busy?: boolean;
}

export function Button({ look = "quiet", busy = false, disabled, children, className = "", ...rest }: ButtonProps) {
  return (
    <button
      type="button"
      disabled={disabled || busy}
      className={`inline-flex min-h-10 items-center justify-center gap-2 rounded-lg px-4 py-2 whitespace-nowrap transition disabled:opacity-50 ${BUTTONS[look]} ${className}`}
      {...rest}
    >
      {busy && <LoaderCircle className="size-4 animate-spin" aria-hidden />}
      {children}
    </button>
  );
}

const ORG_COLORS: Record<OrgId, string> = {
  northpeak: "var(--color-northpeak)",
  lumen: "var(--color-lumen)",
  sentinel: "var(--color-sentinel)",
};
export const orgColor = (org: OrgId) => ORG_COLORS[org] ?? "var(--color-muted)";

/** An organisation, always in its own colour. */
export function OrgName({ org, className = "" }: { org: OrgId; className?: string }) {
  const { nameOf } = useSession();
  return (
    <span className={`inline-flex items-center gap-2 font-medium whitespace-nowrap ${className}`}>
      <span className="size-2.5 rounded-full" style={{ background: orgColor(org) }} aria-hidden />
      {nameOf(org)}
    </span>
  );
}

export function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  const Icon = copied ? Check : Copy;
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      className="inline-flex size-7 items-center justify-center rounded-md text-muted hover:bg-white/5 hover:text-ink"
      onClick={async () => {
        await navigator.clipboard.writeText(value);
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      }}
    >
      <Icon className="size-4" aria-hidden />
    </button>
  );
}

export function Problem({ children }: { children: ReactNode }) {
  return children ? (
    <p role="alert" className="text-fail">
      {children}
    </p>
  ) : null;
}

export const inputStyle = "w-full rounded-lg border border-line bg-page px-3.5 py-2.5 placeholder:text-muted";

interface DialogProps {
  title: string;
  onClose: () => void;
  children: ReactNode;
  wide?: boolean;
}

export function Dialog({ title, onClose, children, wide = false }: DialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current!;
    dialog.showModal(); // puts the cursor on the close button
    dialog.querySelector<HTMLElement>("input:not([type]), textarea")?.focus();
    return () => dialog.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={title}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onMouseDown={(event) => event.target === ref.current && onClose()}
      className={`m-auto max-h-[88vh] w-full rounded-2xl border border-line bg-panel text-ink ${wide ? "max-w-5xl" : "max-w-xl"}`}
    >
      <div className="p-6 sm:p-7">
        <div className="mb-5 flex items-start justify-between gap-4">
          <h2 className="text-xl font-semibold tracking-tight">{title}</h2>
          <button type="button" aria-label="Close" onClick={onClose} className="-m-1 rounded-md p-1 text-muted hover:text-ink">
            <X className="size-5" aria-hidden />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  );
}
