import type { CustodyVersion, ReportStage } from "../api/types";

/** "0x84a9c1f2…d91e74b0" */
export const shortHash = (hash: string) => (hash.length > 20 ? `${hash.slice(0, hash.startsWith("0x") ? 10 : 8)}…${hash.slice(-8)}` : hash);

export const shortTar = (tarId: string) => `${tarId.slice(0, tarId.lastIndexOf(":") + 7)}…${tarId.slice(-4)}`;

export const clock = (iso: string) => new Date(iso).toLocaleTimeString("en-GB");

export const day = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });

export function ago(iso: string, now = Date.now()): string {
  const seconds = Math.max(0, Math.round((now - Date.parse(iso)) / 1000));
  if (seconds < 5) return "just now";
  if (seconds < 60) return `${seconds} s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
  return `${Math.floor(seconds / 86400)} d ago`;
}

export function fileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
}

export const plural = (count: number, word: string) => `${count} ${word}${count === 1 ? "" : "s"}`;

/** Splits "Auto-sealed 31 ms after detection: Root login" into its two facts. */
export function sealFacts({ record }: CustodyVersion): { delay: string | null; what: string } {
  const found = /^Auto-sealed (.+?) after detection: (.*)$/s.exec(record.summary);
  return found ? { delay: found[1], what: found[2] } : { delay: null, what: record.summary };
}

/** The files a version added, compared with the version before it. */
export function addedFiles(version: CustodyVersion, previous?: CustodyVersion): string[] {
  const before = new Set(previous?.record.evidence.map((item) => item.evidenceId));
  return version.record.evidence.filter((item) => !before.has(item.evidenceId)).map((item) => item.name);
}

/** "northpeak.srv01" → "srv01" */
export const hostName = (hostId: string) => hostId.slice(hostId.indexOf(".") + 1);

export const STAGE_TITLE: Record<ReportStage, string> = {
  early_warning: "Early warning",
  notification: "Incident notification",
  final_report: "Final report",
};
