// Run from the repository root: node --test verify/tests/
// Part two: redacted copies, the recorder and the reports. Every forgery must end in NOT VERIFIED.

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { test } from "node:test";

import { ChainNode } from "../chain.js";
import { EVENT_LABELS, verifyPackage } from "../checks.js";
import { canonicalize, checksum, sha256Hex, utf8 } from "../jcs.js";
import { readPackage } from "../package.js";
import { rootOf, verifyRedacted } from "../redacted.js";

const JSZip = createRequire(import.meta.url)("../lib/jszip.min.js");
const CHAIN_ID = 31337;
const tar = (number) => `urn:tar:eip155.${CHAIN_ID}:0x${String(number).padStart(40, "0")}`;
const INCIDENT_TAR = tar(9);
const HOST_TAR = tar(10);
const LINES_TAR = tar(11);
const SOURCE = "srv01:/var/log/auth.log";

const base64 = (bytes) => Buffer.from(bytes).toString("base64");
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const bytesOf = (text) => Uint8Array.from(Buffer.from(text, "hex"));
const leafOf = async (salt, line) => sha256Hex(new Uint8Array([...bytesOf(salt), ...utf8(line)]));

/** Organisations, a fake chain, and signed, anchored records. */
class World {
  contracts = new Map([[INCIDENT_TAR, []], [HOST_TAR, []], [LINES_TAR, []]]);
  keys = new Map();
  organizations = [];

  static async create() {
    const world = new World();
    for (const [index, [orgId, name]] of [["northpeak", "NorthPeak IT"], ["lumen", "Lumen Clinic"]].entries()) {
      const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
      world.keys.set(orgId, pair.privateKey);
      const publicKey = base64(await crypto.subtle.exportKey("raw", pair.publicKey));
      const data = { "@context": "urn:tar:profile", type: "WitnessOrganization", orgId, name, alg: "Ed25519", publicKey };
      world.organizations.push({ orgId, tarId: tar(index + 1), version: 1, checksum: await checksum(data), data });
      world.contracts.set(tar(index + 1), [await checksum(data)]);
    }
    return world;
  }

  tarOf(orgId) {
    return this.organizations.find((org) => org.orgId === orgId).tarId;
  }

  async sign(record, signer) {
    const value = await crypto.subtle.sign({ name: "Ed25519" }, this.keys.get(signer), utf8(canonicalize(record)));
    return { ...record, signature: { alg: "Ed25519", orgId: signer, value: base64(value) } };
  }

  async anchor(contract, data) {
    this.contracts.get(contract).push(await checksum(data));
    return this.contracts.get(contract).length;
  }

  node(chainId = CHAIN_ID) {
    return new ChainNode("http://node", async (_, { body }) => {
      const { method, params } = JSON.parse(body);
      if (method === "eth_chainId") return { json: async () => ({ result: `0x${chainId.toString(16)}` }) };
      const known = this.contracts.get(`urn:tar:eip155.${CHAIN_ID}:${params[0].to}`);
      if (!known) return { json: async () => ({ result: "0x" }) };
      const asks = params[0].data;
      const result = asks === "0x0644f83a" ? `0x${known.length.toString(16).padStart(64, "0")}` : known[Number(`0x${asks.slice(10)}`)];
      return { json: async () => (result ? { result } : { error: { message: "version does not exist" } }) };
    });
  }
}

async function zipOf(name, json, extra = {}) {
  const zip = new JSZip();
  zip.file(name, JSON.stringify(json, null, 2));
  for (const [path, content] of Object.entries(extra)) zip.file(path, content);
  return readPackage("WITNESS.zip", await zip.generateAsync({ type: "uint8array" }), JSZip);
}

const failing = ({ groups }) => groups.flatMap((group) => group.checks).filter((check) => check.state === "fail");

// --- Redacted copies ----------------------------------------------------------------

const LOG = [
  "Dec 13 09:10:00 srv01 clinic-app[300]: patient Arta Hoxha opened by dr.krasniqi@lumen.example",
  "Dec 13 09:14:05 srv01 sshd[812]: Accepted password for root from 185.220.101.7 port 51122 ssh2",
  "Dec 13 09:14:09 srv01 sudo: root : COMMAND=/usr/sbin/useradd -m backdoor",
  "",
];
const HIDE = new Set([0]);

async function redactedWorld({ signer = "northpeak", anchor = true } = {}) {
  const world = await World.create();
  const salts = LOG.map((_, index) => hex(Buffer.alloc(16, index + 1)));
  const leaves = await Promise.all(LOG.map((line, index) => leafOf(salts[index], line)));
  const root = await sha256Hex(Uint8Array.from(Buffer.concat(leaves.map((leaf) => Buffer.from(leaf, "hex")))));
  const data = await world.sign({
    "@context": "urn:tar:profile", type: "WitnessLineSeal", schema: 1, incidentId: "INC-2026-0001", seq: 1, at: "2026-12-13T09:14:12Z",
    actor: { orgId: "northpeak", orgTar: world.tarOf("northpeak"), by: "witness-backend" },
    files: [{ evidenceId: "EV-0001", name: "auth.log", source: SOURCE, lines: LOG.length, root }],
    prevChecksum: null,
  }, signer);
  const version = anchor ? await world.anchor(LINES_TAR, data) : 1;
  const lines = LOG.map((text, index) => (HIDE.has(index) ? { leaf: leaves[index] } : { salt: salts[index], text }));
  const manifest = {
    format: "witness-redacted/1", createdAt: "2026-12-13T10:00:00Z", createdBy: "lumen", incidentId: "INC-2026-0001",
    recipient: "Insurer", reason: "Patient data",
    seal: { tarId: LINES_TAR, version, checksum: await checksum(data), data },
    organizations: world.organizations, chain: { chainId: CHAIN_ID, rpcHint: "http://127.0.0.1:8545" },
    files: [{ evidenceId: "EV-0001", path: "evidence/EV-0001__auth.log", hidden: 1, lines }],
  };
  const verify = async (edit = () => {}, chainId = CHAIN_ID) => {
    const copy = structuredClone(manifest);
    edit(copy.files[0].lines, copy);
    return verifyRedacted(await zipOf("witness-redacted.json", copy, { "evidence/EV-0001__auth.log": "readable copy" }), world.node(chainId));
  };
  return { world, verify, leaves, salts };
}

test("the shared redaction test vector", async () => {
  const vector = JSON.parse(await readFile(new URL("../../docs/redaction-test-vector.json", import.meta.url), "utf8"));
  assert.equal(vector.lines.length, vector.count);
  assert.equal((await rootOf(vector.lines)).root, vector.root);
});

test("a genuine redacted copy is verified and shows proven lines and bars", async () => {
  const { verify } = await redactedWorld();
  const result = await verify();
  assert.equal(result.verdict, "VERIFIED", result.reason);
  const [document] = result.documents;
  assert.equal(document.good, "auth.log: 3 of 4 lines shown. Each one is original and in its original place. 1 line was hidden by Lumen Clinic.");
  assert.deepEqual(document.lines[0], { hidden: true });
  assert.equal(document.lines[1].text, LOG[1]);
  assert.ok(!JSON.stringify(result).includes("Arta Hoxha"));
});

for (const [name, edit] of [
  ["one character changed in a visible line", (lines) => (lines[1].text = lines[1].text.replace("185.220.101.7", "185.220.101.8"))],
  ["a line removed", (lines) => lines.splice(2, 1)],
  ["two lines swapped", (lines) => ([lines[1], lines[2]] = [lines[2], lines[1]])],
  ["a line added", (lines) => lines.splice(2, 0, { salt: "ab".repeat(16), text: "nothing happened" })],
  ["a hidden line shown with a made-up text", (lines) => (lines[0].text = "patient nobody")],
  ["a genuine leaf next to a false text", (lines) => Object.assign(lines[1], { leaf: lines[0].leaf ?? "00".repeat(32) })],
  ["an empty line list", (lines) => lines.splice(0, lines.length)],
  ["a line that is neither form", (lines) => (lines[2] = { text: lines[2].text })],
  ["an upper-case extra key", (lines) => (lines[3].Salt = lines[3].salt)],
]) {
  test(`redacted: ${name} is not verified`, async () => {
    const { verify } = await redactedWorld();
    const result = await verify(edit);
    assert.equal(result.verdict, "NOT VERIFIED", result.reason);
    assert.equal(result.documents[0].lines, null); // nothing unproven is shown
  });
}

test("redacted: a salt longer than 16 bytes that swallows the start of a line", async () => {
  const { verify, salts } = await redactedWorld();
  // salt + "Dec 13 …" is the same bytes as (salt + "D") + "ec 13 …", so the leaf still fits
  const result = await verify((lines) => {
    lines[1] = { salt: salts[1] + hex(utf8("D")), text: LOG[1].slice(1) };
  });
  assert.equal(result.verdict, "NOT VERIFIED");
  assert.match(result.reason, /line 2 has a salt of 34 characters, not 32 hex digits/);
});

test("redacted: a leaf and a text together are refused by name", async () => {
  const { verify, leaves } = await redactedWorld();
  const result = await verify((lines) => Object.assign(lines[1], { leaf: leaves[1], text: "nothing to see" }));
  assert.match(result.reason, /line 2 is shown and hidden at once/);
});

test("redacted: a line seal that is not on the chain", async () => {
  const { verify } = await redactedWorld({ anchor: false });
  const result = await verify();
  assert.equal(result.verdict, "NOT VERIFIED");
  assert.match(result.reason, /not the one anchored on the blockchain/);
});

test("redacted: a line seal signed by somebody else", async () => {
  const { verify } = await redactedWorld({ signer: "lumen" });
  const result = await verify();
  assert.equal(result.verdict, "NOT VERIFIED");
  assert.match(result.reason, /says NorthPeak IT sealed it, but Lumen Clinic signed it/);
});

test("redacted: the seal of another incident", async () => {
  const { verify } = await redactedWorld();
  const result = await verify((_, copy) => (copy.incidentId = "INC-2026-0002"));
  assert.equal(result.verdict, "NOT VERIFIED");
});

test("redacted: the wrong chain is a network error", async () => {
  const { verify } = await redactedWorld();
  const result = await verify(() => {}, 1);
  assert.equal(result.verdict, "NOT VERIFIED");
  assert.match(result.reason, /^Wrong blockchain: this package belongs to chain 31337, but http:\/\/node is chain 1\. Nothing in this copy is proven\.$/);
  assert.equal(result.documents[0].lines, null);
});

// --- The recorder and the reports in an evidence package ------------------------------

const BEFORE = "Dec 13 09:13:00 srv01 sshd[700]: Accepted publickey for deploy from 10.0.0.14\n";
const SEALED = `${BEFORE}Dec 13 09:14:05 srv01 sshd[812]: Accepted password for root from 185.220.101.7\n`;
const REPORT = JSON.stringify({ type: "WitnessIncidentReport", stage: "early_warning", answers: [{ question: "What happened", answer: "A root login" }] });

async function incidentWorld({ recorded = BEFORE, extraCheckpoint = false } = {}) {
  const world = await World.create();
  const checkpoint = async (seq, content, at) =>
    world.sign({
      "@context": "urn:tar:profile", type: "WitnessCheckpoint", schema: 1, hostId: "northpeak.srv01", hostname: "srv01",
      seq, event: seq === 1 ? "STARTED" : "CHECKPOINT", at, actor: { orgId: "northpeak", orgTar: world.tarOf("northpeak"), by: "agent@srv01" },
      intervalSeconds: 3,
      files: [
        { source: SOURCE, kind: "log", size: utf8(content).length, sha256: await sha256Hex(utf8(content)), intact: true },
        { source: "srv01:/etc/ssh/sshd_config", kind: "file", size: 3, sha256: "00".repeat(32), intact: true },
      ],
      prevChecksum: null,
    }, "northpeak");
  const first = await checkpoint(1, recorded, "2026-12-13T09:14:02Z");
  await world.anchor(HOST_TAR, first);
  const recorder = [{ hostId: "northpeak.srv01", tarId: HOST_TAR, version: 1, checksum: await checksum(first), data: first }];
  if (extraCheckpoint) {
    const second = await checkpoint(2, SEALED, "2026-12-13T09:14:20Z");
    await world.anchor(HOST_TAR, second);
    recorder.push({ hostId: "northpeak.srv01", tarId: HOST_TAR, version: 2, checksum: await checksum(second), data: second });
  }

  const versions = [];
  const evidence = [{ evidenceId: "EV-0001", name: "auth.log", source: SOURCE, sha256: await sha256Hex(utf8(SEALED)), size: utf8(SEALED).length, collectedAt: "", collectedBy: "northpeak" }];
  const add = async (event, at, extra) => {
    const previous = versions.at(-1);
    const data = await world.sign({
      "@context": "urn:tar:profile", type: "WitnessCustodyRecord", schema: 1, incidentId: "INC-2026-0001", title: "x",
      seq: versions.length + 1, event, at, actor: { orgId: "northpeak", orgTar: world.tarOf("northpeak"), by: "agent@srv01" },
      summary: event, trigger: null, evidence, evidenceSetSha256: "", prevChecksum: previous ? previous.checksum : null, handover: null, ...extra,
    }, "northpeak");
    await world.anchor(INCIDENT_TAR, data);
    versions.push({ version: versions.length + 1, checksum: await checksum(data), data });
  };
  await add("SEALED", "2026-12-13T09:14:05Z", { recorder: { hostId: "northpeak.srv01", tarId: HOST_TAR, seq: 1, checksum: recorder[0].checksum } });
  await add("SILENCE", "2026-12-13T09:15:00Z", { silence: { hostId: "northpeak.srv01", tarId: HOST_TAR, lastSeq: 1, lastAt: "2026-12-13T09:14:02Z" } });
  await add("REPORTED", "2026-12-13T10:00:00Z", {
    report: { framework: "NIS2", stage: "early_warning", recipient: "Cyber Security Agency", dueAt: "2026-12-14T09:14:05Z", onTime: true, documentSha256: await sha256Hex(utf8(REPORT)) },
  });

  const manifest = {
    format: "witness-package/1", createdBy: "northpeak", organizations: world.organizations,
    incident: { incidentId: "INC-2026-0001", tarId: INCIDENT_TAR, versions }, chain: { chainId: CHAIN_ID },
    files: [{ evidenceId: "EV-0001", path: "evidence/EV-0001__auth.log" }],
    recorder,
    reports: [{ stage: "early_warning", seq: 3, path: "reports/early_warning.json" }],
  };
  const verify = async (edit = () => {}) => {
    const copy = structuredClone(manifest);
    const files = { "evidence/EV-0001__auth.log": utf8(SEALED), "reports/early_warning.json": utf8(REPORT) };
    edit(copy, files);
    return verifyPackage(await zipOf("witness-package.json", copy, files), world.node());
  };
  return { verify };
}

const check = (result, title) => result.groups.find((group) => group.title === title).checks[0];

test("a package with a checkpoint, a silence and a report is verified", async () => {
  const result = await (await incidentWorld()).verify();
  assert.equal(result.verdict, "VERIFIED", result.reason);
  assert.equal(check(result, "Before the attack").text, "Nobody rewrote auth.log between the checkpoint at 09:14:02 UTC and the seal 3 s later");
  assert.match(check(result, "Reports to the authorities").text, /^The early warning to Cyber Security Agency, version 3, filed on time/);
  assert.deepEqual(result.timeline.map((event) => event.label), ["Evidence sealed", "Recording stopped", "Reported to the authority"]);
});

test("recorder: a log rewritten between the checkpoint and the seal", async () => {
  const recorded = BEFORE.replace("deploy", "mira");
  const result = await (await incidentWorld({ recorded })).verify();
  assert.equal(result.verdict, "NOT VERIFIED");
  assert.equal(result.reason, "auth.log was rewritten between the checkpoint at 09:14:02 UTC and the seal at 09:14:05 UTC (version 1).");
});

test("recorder: a checkpoint that no custody record names", async () => {
  const result = await (await incidentWorld({ extraCheckpoint: true })).verify();
  assert.equal(result.verdict, "NOT VERIFIED");
  assert.match(result.reason, /Checkpoint 2 of srv01 is in the package, but no custody record names it/);
});

test("recorder: a checkpoint swapped for one that is not on the chain", async () => {
  const result = await (await incidentWorld()).verify((manifest) => (manifest.recorder[0].data.files[0].size -= 1));
  assert.equal(result.verdict, "NOT VERIFIED");
  assert.match(check(result, "Before the attack").text, /not the one anchored on the blockchain/);
});

test("recorder: a missing checkpoint is a warning, not a failure", async () => {
  const result = await (await incidentWorld()).verify((manifest) => (manifest.recorder = []));
  assert.equal(result.verdict, "VERIFIED WITH WARNINGS", result.reason);
});

test("reports: one changed word", async () => {
  const result = await (await incidentWorld()).verify((_, files) => (files["reports/early_warning.json"] = utf8(REPORT.replace("A root login", "A routine login"))));
  assert.equal(result.verdict, "NOT VERIFIED");
  assert.equal(result.reason, "The early warning to Cyber Security Agency is not the one on record at version 3. It was changed afterwards.");
});

test("reports: a report nobody filed", async () => {
  const result = await (await incidentWorld()).verify((_, files) => (files["reports/final_report.json"] = utf8("{}")));
  assert.equal(result.verdict, "NOT VERIFIED");
  assert.equal(failing(result).length, 1);
});

test("every new event has a title", () => {
  for (const event of ["SILENCE", "SHARED", "REDACTED", "REPORTED"]) assert.ok(EVENT_LABELS[event]);
});