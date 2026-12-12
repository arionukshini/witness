// The shapes of the backend API, from docs/CONTRACT.md sections 5 and 7.

export type OrgId = "northpeak" | "lumen" | "sentinel";

export type EvidenceStatus =
  | "verified" // stored copy hash == registered hash, source unchanged
  | "source_modified" // the file on the server was edited after sealing, not just appended to
  | "copy_altered" // our own stored copy no longer matches the registered hash
  | "missing"; // registered but stored copy is gone

export type CustodyEvent = "OPENED" | "SEALED" | "NOTE" | "HANDOVER_OFFERED" | "HANDOVER_ACCEPTED" | "CLOSED";

export interface Health {
  registry: "ok" | "down";
  chain: "ok" | "down";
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
