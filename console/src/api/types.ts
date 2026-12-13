// The shapes of the backend API, from docs/CONTRACT.md sections 5, 7 and 12 to 15.

export type OrgId = "northpeak" | "lumen" | "sentinel";

export type EvidenceStatus =
  | "verified" // stored copy hash == registered hash, source unchanged
  | "source_modified" // the file on the server was edited after sealing, not just appended to
  | "copy_altered" // our own stored copy no longer matches the registered hash
  | "missing"; // registered but stored copy is gone

export type CustodyEvent =
  | "OPENED"
  | "SEALED"
  | "NOTE"
  | "HANDOVER_OFFERED"
  | "HANDOVER_ACCEPTED"
  | "CLOSED"
  | "SILENCE"
  | "SHARED"
  | "REDACTED"
  | "REPORTED";

export interface Health {
  registry: "ok" | "down";
  chain: "ok" | "down";
  exchange?: "ok" | "down";
  chainId: number;
  network: string;
}

export interface Org {
  orgId: OrgId;
  name: string;
  role: string;
  tarId: string | null;
  publicKey: string;
}

export interface IncidentSummary {
  incidentId: string;
  title: string;
  status: "open" | "handed_over" | "closed";
  tarId: string | null;
  versions: number;
  lastEvent: { event: CustodyEvent; at: string; orgId: OrgId };
  counts: { evidence: number; verified: number; compromised: number };
  holder: OrgId;
  pendingHandover: { from: OrgId; to: OrgId; offeredSeq: number } | null;
}

/** The record as it was signed and anchored. Shown as received, never rebuilt. */
export interface CustodyRecord {
  incidentId: string;
  seq: number;
  event: CustodyEvent;
  at: string;
  actor: { orgId: OrgId; orgTar: string; by: string };
  summary: string;
  trigger: { rule: string; line: string } | null;
  evidence: { evidenceId: string; name: string }[];
  handover: { from: OrgId; to: OrgId; packageSha256: string; offeredSeq?: number } | null;
  signature: { alg: string; orgId: OrgId; value: string };
  // Only on the events that have them. Absent everywhere else.
  recorder?: { hostId: string; tarId: string; seq: number; checksum: string };
  silence?: { hostId: string; tarId: string; lastSeq: number; lastAt: string };
  share?: { via: string; indicators: SharedIndicator[] };
  redaction?: {
    recipient: string;
    reason: string;
    files: { evidenceId: string; lines: number; hidden: number }[];
    packageSha256: string;
  };
  report?: { framework: string; stage: ReportStage; recipient: string; dueAt: string; onTime: boolean; documentSha256: string };
}

export interface CustodyVersion {
  version: number;
  checksum: string;
  anchored: boolean;
  record: CustodyRecord;
}

export interface EvidenceItem {
  evidenceId: string;
  name: string;
  source: string;
  sha256: string;
  size: number;
  collectedAt: string;
  collectedBy: OrgId;
  status: EvidenceStatus;
  currentSha256: string | null;
}

export interface IncidentDetail extends Omit<IncidentSummary, "versions"> {
  description: string;
  versions: CustodyVersion[];
  evidence: EvidenceItem[];
  explorerUrl: string | null;
}

export interface EvidenceDiff {
  evidenceId: string;
  name: string;
  removed: string[];
  added: string[];
  unifiedDiff: string;
}

export interface OnchainReport {
  tarId: string;
  chainId: number;
  rpc: string;
  checkedAt: string;
  chainTotalVersions: number;
  dbVersions: number;
  rows: {
    version: number;
    dbChecksum: string;
    registryChecksum: string | null;
    chainChecksum: string | null;
    match: boolean;
  }[];
  verdict: "consistent" | "db_tampered" | "registry_mismatch" | "chain_has_newer_versions";
}

// Section 12: the recorder

export interface RecordedFile {
  source: string;
  kind: "log" | "file";
  size: number;
  sha256: string;
  intact: boolean;
}

export interface HostSummary {
  hostId: string;
  hostname: string;
  orgId: OrgId;
  tarId: string | null;
  state: "recording" | "silent" | "stopped";
  intervalSeconds: number;
  checkpointCount: number;
  anchoredCount: number;
  firstAt: string;
  lastAt: string;
  secondsSinceLast: number;
  files: RecordedFile[];
  gaps: { fromSeq: number; toSeq: number; from: string; to: string; seconds: number; changed: string[] }[];
  changes: { seq: number; at: string; source: string; kind: "log" | "file" }[];
  incidentId: string | null;
}

// Section 13: the threat exchange

export type IndicatorKind = "ip" | "user" | "url";

export interface SharedIndicator {
  kind: IndicatorKind;
  value: string;
  stixId: string;
  sha256: string;
  tarId: string;
  version: number;
}

export interface IndicatorCandidate {
  kind: IndicatorKind;
  value: string;
  pattern: string;
  suggested: boolean;
  lines: number;
  example: string;
  evidence: string[];
  shared: SharedIndicator | null;
}

export interface Threat {
  stixId: string;
  name: string;
  description: string;
  kind: IndicatorKind | null;
  value: string | null;
  pattern: string;
  sharedBy: OrgId | null;
  sharedAt: string;
  tarId: string;
  version: number;
  incidentId: string | null;
  checks: { content: boolean; chain: boolean; signature: boolean };
  trusted: boolean;
  problem: string | null;
  rejectedVersions: number;
  sightings: { orgId: OrgId; hostname: string; at: string; action: "seen" | "blocked"; line: string; tarId: string | null }[];
}

// Section 14: redacted copies

export interface EvidenceLines {
  evidenceId: string;
  name: string;
  source: string;
  lines: { n: number; text: string; personal: string | null }[];
}

// Section 15: reports to the authorities

export type ReportStage = "early_warning" | "notification" | "final_report";

export interface ReportOverview {
  framework: string;
  awareAt: string;
  stages: {
    stage: ReportStage;
    title: string;
    basis: string;
    dueAt: string;
    state: "open" | "overdue" | "filed" | "filed_late";
    filed: { at: string; by: OrgId; recipient: string; seq: number; documentSha256: string } | null;
  }[];
}

export interface ReportDraft {
  stage: ReportStage;
  title: string;
  basis: string;
  fields: { key: string; label: string; choices: string[]; value: string }[];
  facts: {
    incidentTar: string | null;
    custodyVersions: number;
    firstSealedAt: string;
    evidence: { evidenceId: string; name: string; source: string; sha256: string }[];
  };
}
