import type {
  EvidenceDiff,
  EvidenceLines,
  Health,
  HostSummary,
  IncidentDetail,
  IncidentSummary,
  IndicatorCandidate,
  OnchainReport,
  Org,
  OrgId,
  ReportDraft,
  ReportOverview,
  ReportStage,
  Threat,
} from "./types";

export const API_URL = (import.meta.env.VITE_API_URL ?? "http://localhost:8000").replace(/\/$/, "");
export const VERIFY_URL = import.meta.env.VITE_VERIFY_URL ?? "http://localhost:5174";

export class ApiError extends Error {
  constructor(
    readonly code: string,
    detail: string,
  ) {
    super(detail);
  }
}

async function request(path: string, init?: RequestInit): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(`${API_URL}${path}`, init);
  } catch {
    throw new ApiError("unreachable", `The Witness backend does not answer at ${API_URL}.`);
  }
  if (response.ok) return response;
  const problem = await response.json().catch(() => null);
  throw new ApiError(problem?.error ?? "unknown", problem?.detail ?? `The backend answered with status ${response.status}.`);
}

const get = async <T>(path: string): Promise<T> => (await request(path)).json();

/** Right after a start, the backend cannot write yet. That passes, so wait instead of failing. */
async function write<T>(path: string, init: RequestInit): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await (await request(path, { method: "POST", ...init })).json();
    } catch (error) {
      if (!(error instanceof ApiError) || error.code !== "registry_not_ready" || attempt === 30) throw error;
      await new Promise((resolve) => setTimeout(resolve, 2000));
    }
  }
}

const post = <T>(path: string, body: object) =>
  write<T>(path, { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

const incident = (id: string) => `/api/incidents/${encodeURIComponent(id)}`;

export const api = {
  health: () => get<Health>("/api/health"),
  orgs: () => get<Org[]>("/api/orgs"),
  incidents: () => get<IncidentSummary[]>("/api/incidents"),
  incident: (id: string) => get<IncidentDetail>(incident(id)),
  onchain: (id: string) => get<OnchainReport>(`${incident(id)}/onchain`),
  diff: (id: string, evidenceId: string) => get<EvidenceDiff>(`${incident(id)}/evidence/${evidenceId}/diff`),

  open: (actingOrg: OrgId, title: string, description: string) =>
    post<IncidentDetail>("/api/incidents", { actingOrg, title, description }),
  addNote: (id: string, actingOrg: OrgId, text: string) => post<IncidentDetail>(`${incident(id)}/notes`, { actingOrg, text }),
  offerHandover: (id: string, actingOrg: OrgId, to: OrgId) =>
    post<IncidentDetail>(`${incident(id)}/handover`, { actingOrg, to }),
  acceptHandover: (id: string, actingOrg: OrgId) => post<IncidentDetail>(`${incident(id)}/handover/accept`, { actingOrg }),
  close: (id: string, actingOrg: OrgId) => post<IncidentDetail>(`${incident(id)}/close`, { actingOrg }),

  addEvidence: (id: string, actingOrg: OrgId, files: File[], summary: string) => {
    const body = new FormData();
    body.set("actingOrg", actingOrg);
    body.set("summary", summary);
    for (const file of files) body.append("files[]", file);
    return write<IncidentDetail>(`${incident(id)}/evidence`, { body });
  },

  /** Saves the zip. With `offeredSeq`, the exact package that was handed over with that offer. */
  downloadPackage: (id: string, offeredSeq?: number) =>
    download(`${incident(id)}/package${offeredSeq ? `?offeredSeq=${offeredSeq}` : ""}`, `WITNESS-${id}.zip`),

  // Section 12: the recorder
  hosts: () => get<HostSummary[]>("/api/hosts"),

  // Section 13: the threat exchange
  threats: () => get<Threat[]>("/api/threats"),
  indicators: (id: string) => get<IndicatorCandidate[]>(`${incident(id)}/indicators`),
  share: (id: string, actingOrg: OrgId, indicators: { kind: string; value: string }[]) =>
    post<IncidentDetail>(`${incident(id)}/share`, { actingOrg, indicators }),

  // Section 14: redacted copies
  lines: (id: string, evidenceId: string) => get<EvidenceLines>(`${incident(id)}/evidence/${evidenceId}/lines`),
  redact: (id: string, actingOrg: OrgId, recipient: string, reason: string, files: Record<string, number[]>) =>
    post<IncidentDetail>(`${incident(id)}/redacted`, { actingOrg, recipient, reason, files }),
  downloadRedacted: (id: string, version: number) =>
    download(`${incident(id)}/redacted/${version}`, `WITNESS-${id}-redacted-v${version}.zip`),

  // Section 15: reports
  reports: (id: string) => get<ReportOverview>(`${incident(id)}/reports`),
  reportDraft: (id: string, stage: ReportStage) => get<ReportDraft>(`${incident(id)}/reports/${stage}/draft`),
  fileReport: (id: string, actingOrg: OrgId, stage: ReportStage, recipient: string, fields: Record<string, string>) =>
    post<IncidentDetail>(`${incident(id)}/reports`, { actingOrg, stage, recipient, fields }),
  downloadReport: (id: string, stage: ReportStage) => download(`${incident(id)}/reports/${stage}`, `${id}-${stage}.json`),
};

/** Saves what the backend sends under the name it gives, or `fallback`. */
async function download(path: string, fallback: string) {
  const response = await request(path);
  const name = /filename="(.+?)"/.exec(response.headers.get("Content-Disposition") ?? "")?.[1] ?? fallback;
  const url = URL.createObjectURL(await response.blob());
  Object.assign(document.createElement("a"), { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
