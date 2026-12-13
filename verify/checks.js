// The checks of an evidence package. They believe nothing the package says about itself:
// every hash is computed here and compared with the blockchain.

import { ChainError, splitTarId } from "./chain.js";
import { canonicalize, checksum, sha256Hex, utf8 } from "./jcs.js";

export const EVENT_LABELS = {
  OPENED: "Incident opened",
  SEALED: "Evidence sealed",
  NOTE: "Note added",
  HANDOVER_OFFERED: "Hand-off offered",
  HANDOVER_ACCEPTED: "Hand-off accepted",
  CLOSED: "Incident closed",
  SILENCE: "Recording stopped",
  SHARED: "Others warned",
  REDACTED: "Redacted copy made",
  REPORTED: "Reported to the authority",
};

const STAGES = { early_warning: "early warning", notification: "notification", final_report: "final report" };

// If several checks fail, the first of these explains the verdict
const EXPLAINS_BEST = ["network", "files", "anchored", "custody", "signatures", "keys", "recorder", "reports", "handoffs", "hidden"];

export const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
export const plural = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;
export const clock = (iso) => `${String(iso).slice(11, 19)} UTC`;
const seconds = (from, to) => Math.round((Date.parse(to) - Date.parse(from)) / 1000);

/** A check is one line: ok, warn, fail or skip. `details` back it up. */
export const result = (state, text, details = []) => ({ state, text, details });

/** All problems of one check as a single line, or the good news. */
export function summarise(problems, good, details = []) {
  if (!problems.length) return result("ok", good, details);
  const [first, ...rest] = problems;
  return result("fail", first, [...rest.map((text) => ({ state: "fail", text })), ...details]);
}

export async function verifyPackage({ manifest, files, reports = new Map() }, node) {
  const { tarId } = manifest.incident;
  const records = await readRecords(manifest.incident.versions);
  const organisations = new Map(manifest.organizations.map((org) => [org.orgId, org]));
  const nameOf = (orgId) => organisations.get(orgId)?.data?.name ?? orgId ?? "somebody";
  const recorder = Array.isArray(manifest.recorder) ? manifest.recorder : [];
  const context = { tarId, records, organisations, nameOf, node, manifest, files, reports, recorder };
  const otherTars = [...manifest.organizations.map((org) => org.tarId), ...recorder.map((entry) => entry.tarId)];

  const checks = { network: await checkNetwork({ tarIds: [tarId, ...otherTars], node }) };
  const online = checks.network.state === "ok";
  if (online) {
    const anchors = await readAnchors(context);
    checks.anchored = checkAnchored(context, anchors);
    checks.hidden = checkNothingHidden(context, anchors);
    checks.keys = await checkKeys(context);
  } else {
    const skipped = result("skip", "Not checked, because the blockchain could not be asked");
    Object.assign(checks, { anchored: skipped, hidden: skipped, keys: skipped });
  }
  checks.custody = checkCustody(context);
  checks.signatures = await checkSignatures(context);
  checks.handoffs = checkHandoffs(context); // needs the signatures
  checks.files = await checkFiles(context);
  checks.recorder = await checkRecorder(context, online);
  checks.reports = await checkReports(context);

  return {
    ...verdict(checks, context),
    groups: [
      { title: "Network", checks: [checks.network] },
      { title: "Anchoring", checks: [checks.anchored, checks.hidden] },
      { title: "Chain of custody", checks: [checks.custody, checks.handoffs] },
      { title: "Signatures", checks: [checks.signatures, checks.keys] },
      { title: "Before the attack", checks: [checks.recorder] },
      { title: "Files", checks: [checks.files] },
      { title: "Reports to the authorities", checks: [checks.reports] },
    ],
    timeline: timeline(context),
  };
}

async function readRecords(versions) {
  return Promise.all(
    versions.map(async ({ version, data }) => {
      const record = { version, data: data ?? {}, computed: null, anchored: null, signed: false };
      try {
        record.computed = await checksum(record.data);
      } catch {
        // It stays null and matches nothing
      }
      return record;
    }),
  );
}

// 1. Network -----------------------------------------------------------------

export async function checkNetwork({ tarIds, node }) {
  try {
    const wanted = new Set(tarIds.map((id) => splitTarId(id).chainId));
    const found = await node.chainId();
    if (wanted.size === 1 && wanted.has(found)) return result("ok", `Connected to chain ${found}, where this package was anchored`);
    return result("fail", `Wrong blockchain: this package belongs to chain ${[...wanted].join(" and ")}, but ${node.url} is chain ${found}`);
  } catch (error) {
    if (error instanceof ChainError) return result("fail", error.message);
    throw error;
  }
}

// 2 and 3. Anchoring ---------------------------------------------------------

async function readAnchors({ tarId, records, node }) {
  try {
    const total = await node.totalVersions(tarId);
    const checksums = await Promise.all(
      records.map(({ version }) => (version >= 1 && version <= total ? node.checksum(tarId, version) : null)),
    );
    return { total, checksums };
  } catch (error) {
    if (error instanceof ChainError) return { total: 0, checksums: records.map(() => null), problem: error.message };
    throw error;
  }
}

function checkAnchored({ records }, { checksums, problem }) {
  const details = records.map((record, index) => {
    record.anchored = same(record.computed, checksums[index]);
    return {
      state: record.anchored ? "ok" : "fail",
      text: `Version ${record.version}`,
      compare: { here: record.computed, chain: checksums[index] },
    };
  });
  if (problem) return result("fail", problem, details);
  const wrong = records.filter((record) => !record.anchored).map((record) => record.version);
  if (!wrong.length) {
    const all = records.length === 1 ? "The custody record is" : `All ${records.length} custody records are`;
    return result("ok", `${all} exactly what was anchored on the blockchain`, details);
  }
  const which = wrong.length === 1 ? `Version ${wrong[0]} is` : `Versions ${wrong.join(", ")} are`;
  return result("fail", `${which} not what was anchored on the blockchain`, details);
}

function checkNothingHidden({ records }, { total, problem }) {
  if (problem) return result("skip", "Not checked, because the TAR contract could not be read");
  const missing = total - records.length;
  if (missing > 0) return result("warn", `The chain holds ${plural(missing, "newer custody event")} you were not given`);
  if (missing < 0) return result("fail", `The package shows ${records.length} events, but the chain only knows ${total}`);
  return result("ok", `Nothing is hidden: the chain knows the same ${plural(total, "event")}`);
}

// 4. Unbroken chain of custody -------------------------------------------------

function checkCustody({ records, manifest }) {
  const problems = [];
  const known = new Map(); // evidence id -> the version and entry that first registered it
  records.forEach(({ version, data }, index) => {
    const previous = records[index - 1];
    if (version !== index + 1 || data.seq !== index + 1) problems.push(`The events are not numbered 1, 2, 3 … (found ${data.seq} at place ${index + 1})`);
    if (data.incidentId !== manifest.incident.incidentId) problems.push(`Version ${version} belongs to another incident, ${data.incidentId}`);
    if (previous ? !same(data.prevChecksum, previous.computed) : data.prevChecksum !== null) {
      problems.push(previous ? `Version ${version} does not follow from version ${previous.version}` : "The first event points to an earlier one that is missing");
    }
    const listed = new Map((data.evidence ?? []).map((item) => [item.evidenceId, item]));
    for (const [id, first] of known) {
      const now = listed.get(id);
      if (!now) problems.push(`Version ${version} no longer lists ${first.item.name} (${id})`);
      else if (now.sha256 !== first.item.sha256) problems.push(`Version ${version} lists a different hash for ${first.item.name} (${id}) than version ${first.version}`);
    }
    for (const [id, item] of listed) if (!known.has(id)) known.set(id, { version, item });
  });
  const good = records.length === 1 ? "One custody event, and nothing before it" : `${records.length} custody events, each one locked to the event before it`;
  return summarise(problems, good);
}

// 7. Hand-offs ------------------------------------------------------------------

function checkHandoffs({ records, nameOf }) {
  const problems = [];
  const done = [];
  let holder = records[0].data.actor?.orgId;
  let offer = null;
  for (const { version, data, signed } of records) {
    const { from, to, offeredSeq, packageSha256 } = data.handover ?? {};
    if (data.event === "HANDOVER_OFFERED") {
      if (from !== holder || data.signature?.orgId !== from) problems.push(`Version ${version}: ${nameOf(from)} offered evidence it did not hold`);
      offer = { version, from, to, packageSha256 };
    } else if (data.event === "HANDOVER_ACCEPTED") {
      const matches = offer && offer.version === offeredSeq && offer.from === from && offer.to === to && offer.packageSha256 === packageSha256;
      if (!matches) problems.push(`Version ${version} accepts a hand-off that was never offered like this`);
      else if (data.signature?.orgId !== to) problems.push(`Version ${version}: the hand-off was not countersigned by ${nameOf(to)}`);
      else if (!signed) problems.push(`Version ${version}: the countersignature of ${nameOf(to)} is not valid`);
      else done.push(`${nameOf(from)} to ${nameOf(to)}`);
      holder = to;
      offer = null;
    }
  }
  if (problems.length) return summarise(problems, "");
  if (offer) return result("warn", `Hand-off pending: ${nameOf(offer.to)} has not accepted yet`);
  if (!done.length) return result("ok", `No hand-offs: ${nameOf(holder)} has held the evidence from the start`);
  return result("ok", `${done.length === 1 ? "The hand-off" : "Every hand-off"} was countersigned by the receiver (${done.join(", ")})`);
}

// 5 and 6. Signatures and keys ---------------------------------------------------

function fromBase64(text) {
  return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
}

export async function supportsEd25519() {
  try {
    await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    return true;
  } catch {
    return false;
  }
}

export async function signatureIsValid({ signature, ...signed }, publicKey) {
  try {
    const key = await crypto.subtle.importKey("raw", fromBase64(publicKey), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, fromBase64(signature.value), utf8(canonicalize(signed)));
  } catch {
    return false;
  }
}

async function checkSignatures({ records, organisations, nameOf }) {
  if (!(await supportsEd25519())) {
    return result("fail", "This browser cannot check Ed25519 signatures. Use a current Chrome, Edge or Firefox");
  }
  const problems = [];
  const counts = new Map();
  for (const record of records) {
    const signer = record.data.signature?.orgId;
    const org = organisations.get(signer);
    if (!org) problems.push(`Version ${record.version} is not signed by an organisation in this package`);
    else if (signer !== record.data.actor?.orgId) problems.push(`Version ${record.version} says ${nameOf(record.data.actor?.orgId)} acted, but ${nameOf(signer)} signed it`);
    else if (!(await signatureIsValid(record.data, org.data?.publicKey))) problems.push(`Version ${record.version} was changed after ${nameOf(signer)} signed it`);
    else {
      record.signed = true;
      counts.set(signer, (counts.get(signer) ?? 0) + 1);
    }
  }
  const who = [...counts].map(([orgId, count]) => `${nameOf(orgId)} ${count}`).join(", ");
  return summarise(problems, `Every event is signed by the organisation that acted (${who})`);
}

export async function checkKeys({ records, organisations, manifest, nameOf, node }) {
  const problems = [];
  const details = [];
  if (organisations.size !== manifest.organizations.length) problems.push("The package lists an organisation twice");
  for (const org of organisations.values()) {
    let here = null;
    let chain = null;
    try {
      here = await checksum(org.data);
      chain = await node.checksum(org.tarId, await node.totalVersions(org.tarId));
    } catch (error) {
      if (!(error instanceof ChainError) && here) throw error;
    }
    const genuine = same(here, chain) && org.data.orgId === org.orgId;
    if (!genuine) problems.push(`The identity of ${nameOf(org.orgId)} is not the one anchored on the blockchain`);
    details.push({ state: genuine ? "ok" : "fail", text: nameOf(org.orgId), compare: { here, chain }, note: org.tarId });
  }
  for (const { version, data } of records) {
    const org = organisations.get(data.actor?.orgId);
    if (org && org.tarId !== data.actor.orgTar) problems.push(`Version ${version} names a different identity for ${nameOf(org.orgId)}`);
  }
  return summarise(problems, "The signing keys are the ones each organisation anchored", details);
}

// 8. Files -------------------------------------------------------------------------

async function checkFiles({ records, manifest, files, nameOf, tarId }) {
  const problems = [];
  const details = [];
  const paths = new Map(manifest.files.map((file) => [file.evidenceId, file.path]));
  const expected = new Map(); // the version that first registered each file
  for (const { version, data, anchored } of records) {
    for (const item of data.evidence ?? []) {
      if (!expected.has(item.evidenceId)) expected.set(item.evidenceId, { version, anchored, item, by: data.actor?.orgId, at: data.at });
    }
  }
  for (const [id, { version, anchored, item, by, at }] of expected) {
    const content = files.get(paths.get(id));
    const here = content ? await sha256Hex(content) : null;
    const sealed = `${nameOf(by)} sealed at ${clock(at)} (version ${version}${anchored ? `, anchored on chain ${splitTarId(tarId).chainId}` : ""})`;
    if (!content) problems.push(`${item.name} (${id}) is missing from the package. It is part of what ${sealed}`);
    else if (here !== item.sha256) problems.push(`${item.name} (${id}) does not match what ${sealed}`);
    else if (anchored === false) problems.push(`${item.name} (${id}) matches version ${version}, but that version is not the anchored one`);
    details.push({ state: here === item.sha256 && anchored !== false ? "ok" : "fail", text: `${item.name} (${id})`, compare: { here, sealed: item.sha256 }, note: item.source });
  }
  const registered = new Set([...expected.keys()].map((id) => paths.get(id)));
  for (const path of files.keys()) {
    if (!registered.has(path)) problems.push(`${path.split("/").pop()} is in the package, but nobody registered it`);
  }
  const count = expected.size;
  if (!count && !problems.length) return result("ok", "No evidence files have been registered yet");
  return summarise(problems, count === 1 ? "The file is exactly what was sealed" : `All ${count} files are exactly what was sealed`, details);
}

// 9. The recorder agrees -----------------------------------------------------------

/** The files that a version registered for the first time: what that seal copied. */
function sealedIn(records, version) {
  const before = new Set(records.filter((record) => record.version < version).flatMap(({ data }) => (data.evidence ?? []).map((item) => item.evidenceId)));
  const record = records.find((candidate) => candidate.version === version);
  return (record?.data.evidence ?? []).filter((item) => !before.has(item.evidenceId));
}

async function checkRecorder({ records, recorder, organisations, manifest, files, nameOf, node }, online) {
  const named = records.filter(({ data }) => data.recorder);
  if (!recorder.length && !named.length) return result("skip", "This package holds no recorder checkpoints");
  if (!online) return result("skip", "Not checked, because the blockchain could not be asked");
  const problems = [];
  const warnings = [];
  const details = [];
  const paths = new Map(manifest.files.map((file) => [file.evidenceId, file.path]));
  const host = (entry) => entry.data?.hostname ?? entry.hostId ?? "the server";

  for (const entry of recorder) {
    const label = `Checkpoint ${entry.version} of ${host(entry)}`;
    let computed = null;
    let chain = null;
    try {
      computed = await checksum(entry.data ?? {});
      chain = await node.checksum(entry.tarId, entry.version);
    } catch (error) {
      if (!(error instanceof ChainError) && computed) throw error;
    }
    if (!same(computed, chain)) {
      problems.push(`${label} is not the one anchored on the blockchain`);
      details.push({ state: "fail", text: label, compare: { here: computed, chain }, note: entry.tarId });
      continue;
    }
    const signer = entry.data.signature?.orgId;
    const org = organisations.get(signer);
    if (!org || signer !== entry.data.actor?.orgId || !(await signatureIsValid(entry.data, org.data?.publicKey))) {
      problems.push(`${label} is not validly signed by the organisation that runs the server`);
      continue;
    }
    const by = records.find(({ data }) => data.recorder && data.recorder.tarId === entry.tarId && data.recorder.seq === entry.version && same(data.recorder.checksum, computed));
    if (!by) {
      problems.push(`${label} is in the package, but no custody record names it`);
      continue;
    }
    const sealed = sealedIn(records, by.version);
    for (const file of entry.data.files ?? []) {
      if (file.kind === "file") continue; // a configuration may change: that is what gets it sealed
      const item = sealed.find((candidate) => candidate.source === file.source);
      if (!item) continue; // this seal did not copy that log
      const content = files.get(paths.get(item.evidenceId));
      if (!content) continue; // the file check reports it as missing
      const between = `between the checkpoint at ${clock(entry.data.at)} and the seal at ${clock(by.data.at)} (version ${by.version})`;
      const fits = content.length >= file.size && (await sha256Hex(content.subarray(0, file.size))) === file.sha256;
      if (fits) {
        const later = seconds(entry.data.at, by.data.at);
        details.push({ state: "ok", text: `Nobody rewrote ${item.name} between the checkpoint at ${clock(entry.data.at)} and the seal ${Number.isFinite(later) ? `${later} s later` : `at ${clock(by.data.at)}`}`, note: file.source });
      } else {
        problems.push(`${item.name} was rewritten ${between}`);
        details.push({ state: "fail", text: `${item.name} was rewritten ${between}`, note: file.source });
      }
    }
  }
  for (const { version, data } of named) {
    const included = recorder.some((entry) => entry.tarId === data.recorder.tarId && entry.version === data.recorder.seq);
    if (!included) warnings.push(`Version ${version} names checkpoint ${data.recorder.seq} of ${data.recorder.hostId}, which is not in this package`);
  }
  if (problems.length) return summarise(problems, "", details);
  if (warnings.length) return result("warn", warnings[0], details);
  const proven = details.filter((detail) => detail.state === "ok");
  if (!proven.length) return result("ok", `${plural(recorder.length, "checkpoint")} anchored and signed by ${nameOf(recorder[0]?.data?.actor?.orgId)}`);
  if (proven.length === 1) return result("ok", proven[0].text, details);
  return result("ok", "Nobody rewrote a log between the last checkpoint and the seal that followed it", details);
}

// 10. Reports are the ones on record -------------------------------------------------

async function checkReports({ records, manifest, reports }) {
  const listed = Array.isArray(manifest.reports) ? manifest.reports : [];
  const filed = records.filter(({ data }) => data.event === "REPORTED");
  if (!listed.length && !filed.length && !reports.size) return result("skip", "No reports to the authorities in this package");
  const problems = [];
  const warnings = [];
  const details = [];
  for (const { stage, seq, path } of listed) {
    const record = records.find(({ version }) => version === seq);
    const report = record?.data.event === "REPORTED" ? record.data.report : null;
    const title = STAGES[report?.stage ?? stage] ?? stage;
    if (!report) {
      problems.push(`The package names a report at version ${seq}, but that event is not a report`);
      continue;
    }
    const content = reports.get(path);
    const here = content ? await sha256Hex(content) : null;
    const timing = report.onTime ? "filed on time" : "filed late";
    if (!content) problems.push(`The ${title} (version ${seq}) is missing from the package`);
    else if (here !== report.documentSha256) problems.push(`The ${title} to ${report.recipient} is not the one on record at version ${seq}. It was changed afterwards`);
    details.push({
      state: here === report.documentSha256 ? "ok" : "fail",
      text: `The ${title} to ${report.recipient}, version ${seq}, ${timing}${report.dueAt ? ` (due ${clock(report.dueAt)} on ${String(report.dueAt).slice(0, 10)})` : ""}`,
      compare: { here, sealed: report.documentSha256 },
    });
  }
  const named = new Set(listed.map(({ path }) => path));
  for (const path of reports.keys()) if (!named.has(path)) problems.push(`${path.split("/").pop()} is in the package, but no custody record names it`);
  for (const { version, data } of filed) {
    if (!listed.some(({ seq }) => seq === version)) warnings.push(`The ${STAGES[data.report?.stage] ?? "report"} of version ${version} is not in this package`);
  }
  if (problems.length) return summarise(problems, "", details);
  if (warnings.length) return result("warn", warnings[0], details);
  if (details.length === 1) return result("ok", `${details[0].text}: exactly the report on record`, details);
  return result("ok", `All ${listed.length} reports are exactly the ones on record`, details);
}

// Result ------------------------------------------------------------------------------

function verdict(checks, { records }) {
  const worst = (state) => EXPLAINS_BEST.map((name) => checks[name]).find((check) => check.state === state);
  if (checks.network.state === "fail") return { verdict: "NOT VERIFIED", state: "fail", reason: `${checks.network.text}. Nothing in this package is proven.` };
  const failed = worst("fail");
  if (failed) return { verdict: "NOT VERIFIED", state: "fail", reason: `${failed.text}.` };
  const warned = worst("warn");
  if (warned) return { verdict: "VERIFIED WITH WARNINGS", state: "warn", reason: `What you have is genuine. ${warned.text}.` };
  const files = new Set(records.flatMap(({ data }) => (data.evidence ?? []).map((item) => item.evidenceId))).size;
  return {
    verdict: "VERIFIED",
    state: "ok",
    reason: `${plural(files, "file")} and ${plural(records.length, "custody record")}: exactly what was sealed, confirmed by the blockchain.`,
  };
}

function timeline({ records, nameOf }) {
  const seen = new Set();
  let holder = records[0].data.actor?.orgId;
  return records.map(({ version, data, anchored, signed }) => {
    const added = (data.evidence ?? []).filter((item) => !seen.has(item.evidenceId));
    added.forEach((item) => seen.add(item.evidenceId));
    if (data.event === "HANDOVER_ACCEPTED") holder = data.handover?.to;
    return {
      version,
      label: EVENT_LABELS[data.event] ?? data.event,
      at: data.at,
      who: nameOf(data.actor?.orgId),
      summary: data.summary,
      files: added.map((item) => item.name),
      holder: nameOf(holder),
      state: anchored === null ? "skip" : anchored && signed ? "ok" : "fail",
    };
  });
}