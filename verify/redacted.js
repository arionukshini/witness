// Check 11: a redacted copy. Some lines are hidden, and every line that is shown must be
// provably original and in its original place.
//
//   leaf = SHA-256(salt + line)        root = SHA-256(all leaves, one after the other)
//
// A shown line gives its salt and text, a hidden one only its leaf. The root is in a
// line seal that is anchored on the blockchain. Section 14 of docs/CONTRACT.md.

import { ChainError, splitTarId } from "./chain.js";
import { checkKeys, checkNetwork, clock, plural, result, same, signatureIsValid, summarise, supportsEd25519 } from "./checks.js";
import { checksum, sha256Hex, utf8 } from "./jcs.js";

const SALT = /^[0-9a-f]{32}$/i; // 16 bytes, no more: a longer salt could swallow the start of a line
const LEAF = /^[0-9a-f]{64}$/i;

const hexBytes = (hex) => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));

function concat(parts) {
  const joined = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    joined.set(part, at);
    at += part.length;
  }
  return joined;
}

/**
 * Exactly one of two forms, with exact lengths. With a leaf next to a text, the genuine leaf
 * would cover up a changed text. With a longer salt, part of a line could hide in it.
 */
export function lineForm(line) {
  if (line === null || typeof line !== "object" || Array.isArray(line)) return null;
  const keys = Object.keys(line).sort().join(",");
  if (keys === "salt,text" && typeof line.salt === "string" && SALT.test(line.salt) && typeof line.text === "string") return "shown";
  if (keys === "leaf" && typeof line.leaf === "string" && LEAF.test(line.leaf)) return "hidden";
  return null;
}

function formProblem(line, number) {
  const keys = line && typeof line === "object" ? Object.keys(line) : [];
  if (keys.includes("leaf") && keys.includes("text")) return `line ${number} is shown and hidden at once. A genuine copy never has both`;
  if (typeof line?.salt === "string" && !SALT.test(line.salt)) return `line ${number} has a salt of ${line.salt.length} characters, not 32 hex digits`;
  if (typeof line?.leaf === "string" && !LEAF.test(line.leaf)) return `line ${number} has a hidden hash of ${line.leaf.length} characters, not 64 hex digits`;
  return `line ${number} is neither a shown nor a hidden line`;
}

/** The root of a file as the copy presents it, or the reason why it cannot be computed. */
export async function rootOf(lines) {
  if (!Array.isArray(lines) || !lines.length) return { problem: "it holds no lines" };
  const leaves = [];
  for (const [index, line] of lines.entries()) {
    const form = lineForm(line);
    if (!form) return { problem: formProblem(line, index + 1) };
    leaves.push(form === "hidden" ? hexBytes(line.leaf) : hexBytes(await sha256Hex(concat([hexBytes(line.salt), utf8(line.text)]))));
  }
  return { root: await sha256Hex(concat(leaves)) };
}

export async function verifyRedacted({ manifest }, node) {
  const { seal } = manifest;
  const organisations = new Map(manifest.organizations.map((org) => [org.orgId, org]));
  const nameOf = (orgId) => organisations.get(orgId)?.data?.name ?? orgId ?? "somebody";
  const signer = seal.data.signature?.orgId;

  const checks = { network: await checkNetwork({ tarIds: [seal.tarId, ...manifest.organizations.map((org) => org.tarId)], node }) };
  if (checks.network.state === "ok") {
    checks.anchored = await checkSealAnchored(manifest, node);
    checks.keys = await checkKeys({ records: [], organisations, manifest, nameOf, node });
  } else {
    const skipped = result("skip", "Not checked, because the blockchain could not be asked");
    Object.assign(checks, { anchored: skipped, keys: skipped });
  }
  checks.signature = await checkSealSigned(seal, organisations, nameOf);
  const documents = await Promise.all(manifest.files.map((file) => checkFile(file, seal.data, nameOf(manifest.createdBy))));
  checks.lines = summarise(
    documents.flatMap((document) => document.problems),
    documents.length === 1 ? documents[0].good : `${plural(documents.length, "file")}: every line shown is original and in its original place`,
    documents.map((document) => ({ state: document.problems.length ? "fail" : "ok", text: document.good ?? document.problems[0], note: document.source })),
  );
  if (seal.data.incidentId !== manifest.incidentId) {
    checks.lines = result("fail", `The line seal belongs to ${seal.data.incidentId}, not to ${manifest.incidentId}`);
  }

  const order = ["network", "lines", "anchored", "signature", "keys"];
  const failed = order.map((name) => checks[name]).find((check) => check.state === "fail");
  const proven = !failed && checks.network.state === "ok";
  const names = documents.map((document) => document.name).join(", ");
  return {
    verdict: proven ? "VERIFIED" : "NOT VERIFIED",
    state: proven ? "ok" : "fail",
    reason: proven
      ? `A redacted copy of ${names} for ${manifest.recipient}: every line shown is exactly what ${nameOf(signer)} sealed, confirmed by the blockchain.`
      : checks.network.state === "fail"
        ? `${checks.network.text}. Nothing in this copy is proven.`
        : `${failed.text}.`,
    groups: [
      { title: "Network", checks: [checks.network] },
      { title: "Lines", checks: [checks.lines] },
      { title: "Anchoring", checks: [checks.anchored] },
      { title: "Signatures", checks: [checks.signature, checks.keys] },
    ],
    // Text is only shown once it is proven. A copy that fails shows none of it
    documents: documents.map((document) => ({ ...document, lines: proven ? document.lines : null })),
    sealedAt: seal.data.at,
  };
}

async function checkSealAnchored({ seal }, node) {
  let here = null;
  let chain = null;
  try {
    here = await checksum(seal.data);
    chain = await node.checksum(seal.tarId, seal.version);
  } catch (error) {
    if (!(error instanceof ChainError) && here) throw error;
  }
  const detail = { state: same(here, chain) ? "ok" : "fail", text: `Line seal, version ${seal.version}`, compare: { here, chain }, note: seal.tarId };
  if (same(here, chain)) return result("ok", `The line seal is exactly what was anchored on chain ${splitTarId(seal.tarId).chainId}`, [detail]);
  return result("fail", "The line seal is not the one anchored on the blockchain", [detail]);
}

async function checkSealSigned(seal, organisations, nameOf) {
  if (!(await supportsEd25519())) return result("fail", "This browser cannot check Ed25519 signatures. Use a current Chrome, Edge or Firefox");
  const signer = seal.data.signature?.orgId;
  const org = organisations.get(signer);
  if (!org) return result("fail", "The line seal is not signed by an organisation in this copy");
  if (signer !== seal.data.actor?.orgId) return result("fail", `The line seal says ${nameOf(seal.data.actor?.orgId)} sealed it, but ${nameOf(signer)} signed it`);
  if (!(await signatureIsValid(seal.data, org.data?.publicKey))) return result("fail", `The line seal was changed after ${nameOf(signer)} signed it`);
  return result("ok", `The line seal is signed by ${nameOf(signer)}, at ${clock(seal.data.at)}`);
}

async function checkFile(file, sealData, hiddenBy) {
  const sealed = (sealData.files ?? []).find((candidate) => candidate.evidenceId === file.evidenceId);
  const name = sealed?.name ?? file.evidenceId ?? "a file";
  const document = { name, source: sealed?.source, problems: [], good: null, lines: null, shown: 0, hidden: 0, total: 0 };
  if (!sealed) {
    document.problems.push(`${name} is not in the line seal`);
    return document;
  }
  const lines = Array.isArray(file.lines) ? file.lines : [];
  const { root, problem } = await rootOf(lines);
  if (problem) {
    document.problems.push(`${name}: ${problem}`);
    return document;
  }
  if (lines.length !== sealed.lines) {
    document.problems.push(`${name} has ${plural(lines.length, "line")}, but ${sealed.lines} were sealed`);
    return document;
  }
  if (root !== sealed.root) {
    document.problems.push(`${name}: the lines are not the ones that were sealed. A line was changed, moved, added or removed`);
    return document;
  }
  document.total = lines.length;
  document.hidden = lines.filter((line) => lineForm(line) === "hidden").length;
  document.shown = document.total - document.hidden;
  document.lines = lines.map((line) => (lineForm(line) === "hidden" ? { hidden: true } : { text: line.text }));
  const hidden = document.hidden ? ` ${plural(document.hidden, "line")} ${document.hidden === 1 ? "was" : "were"} hidden by ${hiddenBy}.` : " Nothing was hidden.";
  document.good = `${name}: ${document.shown} of ${plural(document.total, "line")} shown. Each one is original and in its original place.${hidden}`;
  return document;
}