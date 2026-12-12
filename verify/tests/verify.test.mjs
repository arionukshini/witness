// Run from the repository root: node --test verify/tests/*.mjs
// Uses the shared test vector, and forged packages against a fake chain.

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { test } from "node:test";

import { ChainNode } from "../chain.js";
import { verifyPackage } from "../checks.js";
import { canonicalize, checksum, sha256Hex, utf8 } from "../jcs.js";
import { PackageError, readPackage } from "../package.js";

const JSZip = createRequire(import.meta.url)("../lib/jszip.min.js");
const CHAIN_ID = 31337;
const tar = (number) => `urn:tar:eip155.${CHAIN_ID}:0x${String(number).padStart(40, "0")}`;

// --- Canonical JSON -----------------------------------------------------------

test("reproduces the shared test vector from the Registry", async () => {
  const vector = JSON.parse(await readFile(new URL("../../docs/jcs-test-vector.json", import.meta.url), "utf8"));
  assert.equal(canonicalize(vector.input), vector.canonical);
  assert.equal(await sha256Hex(utf8(vector.canonical)), vector.sha256);
});

test("refuses numbers that could be hashed differently elsewhere", () => {
  for (const number of [1.5, 2 ** 53, NaN]) assert.throws(() => canonicalize({ number }));
});

// --- A small world with two organisations and one incident ----------------------

const base64 = (bytes) => Buffer.from(bytes).toString("base64");

class World {
  contracts = new Map(); // address -> checksums
  keys = new Map();
  organizations = [];
  versions = [];
  files = { "EV-0001": utf8("root logged in from 185.220.101.7\n"), "EV-0002": utf8("cron ran\n") };

  static async create() {
    const world = new World();
    for (const [index, [orgId, name]] of [["northpeak", "NorthPeak IT"], ["sentinel", "Sentinel Forensics"]].entries()) {
      const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
      world.keys.set(orgId, pair.privateKey);
      const publicKey = base64(await crypto.subtle.exportKey("raw", pair.publicKey));
      const data = { type: "WitnessOrganization", orgId, name, alg: "Ed25519", publicKey };
      world.organizations.push({ orgId, tarId: tar(index + 1), version: 1, checksum: await checksum(data), data });
      world.contracts.set(tar(index + 1), [await checksum(data)]);
    }
    world.contracts.set(tar(9), []);
    await world.add("SEALED", "northpeak");
    await world.add("HANDOVER_OFFERED", "northpeak", { from: "northpeak", to: "sentinel", packageSha256: "ab" });
    await world.add("HANDOVER_ACCEPTED", "sentinel", { from: "northpeak", to: "sentinel", offeredSeq: 2, packageSha256: "ab" });
    return world;
  }

  async evidence() {
    return Promise.all(
      Object.entries(this.files).map(async ([evidenceId, content], index) => ({
        evidenceId, name: ["auth.log", "syslog"][index] ?? "extra", source: "srv01", sha256: await sha256Hex(content), size: content.length,
      })),
    );
  }

  async add(event, orgId, handover = null, change = {}, signer = orgId) {
    const previous = this.versions.at(-1);
    const record = {
      type: "WitnessCustodyRecord", incidentId: "INC-2026-0001", seq: this.versions.length + 1, event, at: "2026-12-13T09:14:07Z",
      actor: { orgId, orgTar: this.organizations.find((org) => org.orgId === orgId).tarId, by: "console" },
      summary: event, evidence: await this.evidence(), prevChecksum: previous ? await checksum(previous.data) : null, handover, ...change,
    };
    const value = await crypto.subtle.sign({ name: "Ed25519" }, this.keys.get(signer), utf8(canonicalize(record)));
    const data = { ...record, signature: { alg: "Ed25519", orgId: signer, value: base64(value) } };
    this.versions.push({ version: record.seq, checksum: await checksum(data), data });
    this.contracts.get(tar(9)).push(await checksum(data));
  }

  /** Through a real zip, like in the browser. */
  async package(edit = () => {}) {
    const listed = Object.keys(this.files).map((evidenceId) => ({ evidenceId, path: `evidence/${evidenceId}__log` }));
    const manifest = structuredClone({
      format: "witness-package/1", createdBy: "northpeak", organizations: this.organizations, files: listed,
      incident: { incidentId: "INC-2026-0001", tarId: tar(9), versions: this.versions }, chain: { chainId: CHAIN_ID },
    });
    const files = Object.fromEntries(listed.map(({ evidenceId, path }) => [path, this.files[evidenceId]]));
    await edit(manifest, files);
    const zip = new JSZip();
    zip.file("witness-package.json", JSON.stringify(manifest, null, 2));
    for (const [path, content] of Object.entries(files)) zip.file(path, content);
    return readPackage("WITNESS.zip", await zip.generateAsync({ type: "uint8array" }), JSZip);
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

  async verify(edit, node = this.node()) {
    return verifyPackage(await this.package(edit), node);
  }
}

const failing = ({ groups }) => groups.flatMap((group) => group.checks).filter((check) => check.state === "fail");

// --- Verdicts --------------------------------------------------------------------

test("an untouched package is verified", async () => {
  const result = await (await World.create()).verify();
  assert.equal(result.verdict, "VERIFIED", result.reason);
  assert.deepEqual(result.timeline.map((event) => event.holder), ["NorthPeak IT", "NorthPeak IT", "Sentinel Forensics"]);
});

test("one changed byte in a file names the file, the version and who sealed it", async () => {
  const result = await (await World.create()).verify((_, files) => (files["evidence/EV-0001__log"] = utf8("root logged in from 10.0.0.32\n")));
  assert.equal(result.verdict, "NOT VERIFIED");
  assert.equal(result.reason, "auth.log (EV-0001) does not match what NorthPeak IT sealed at 09:14:07 UTC (version 1, anchored on chain 31337).");
});

test("an insider who also fixes the hashes in the latest record is caught", async () => {
  const result = await (await World.create()).verify(async (manifest, files) => {
    files["evidence/EV-0001__log"] = utf8("root logged in from 10.0.0.32\n");
    const latest = manifest.incident.versions.at(-1);
    latest.data.evidence[0].sha256 = await sha256Hex(files["evidence/EV-0001__log"]);
    latest.checksum = await checksum(latest.data);
  });
  assert.equal(result.verdict, "NOT VERIFIED");
  assert.match(result.reason, /^auth\.log \(EV-0001\) does not match what NorthPeak IT sealed .* \(version 1, anchored/);
  assert.equal(failing(result).length, 5); // anchoring, custody, hand-off, signature, files
});

test("the same works when the first record is the edited one", async () => {
  const world = await World.create();
  world.versions.length = 1;
  world.contracts.get(tar(9)).length = 1;
  const result = await world.verify(async (manifest, files) => {
    files["evidence/EV-0001__log"] = utf8("nothing happened\n");
    manifest.incident.versions[0].data.evidence[0].sha256 = await sha256Hex(files["evidence/EV-0001__log"]);
  });
  assert.match(result.reason, /matches version 1, but that version is not the anchored one/);
});

test("evidence cannot be swapped by a later event, even an anchored and signed one", async () => {
  const world = await World.create();
  world.files["EV-0001"] = utf8("rewritten\n");
  await world.add("NOTE", "sentinel");
  const result = await world.verify();
  assert.equal(result.verdict, "NOT VERIFIED");
  assert.ok(failing(result).some((check) => check.text.includes("Version 4 lists a different hash for auth.log")));
});

test("newer events on the chain are a warning", async () => {
  const result = await (await World.create()).verify((manifest) => manifest.incident.versions.splice(1));
  assert.equal(result.verdict, "VERIFIED WITH WARNINGS");
  assert.match(result.reason, /2 newer custody events you were not given/);
});

test("missing and unregistered files", async () => {
  const world = await World.create();
  const missing = await world.verify((_, files) => delete files["evidence/EV-0002__log"]);
  assert.match(missing.reason, /^syslog \(EV-0002\) is missing from the package/);
  const extra = await world.verify((_, files) => (files["evidence/planted.log"] = utf8("x")));
  assert.match(extra.reason, /^planted\.log is in the package, but nobody registered it/);
});

test("a dropped event in the middle", async () => {
  const result = await (await World.create()).verify((manifest) => manifest.incident.versions.splice(1, 1));
  assert.equal(result.verdict, "NOT VERIFIED");
  assert.ok(failing(result).some((check) => check.text.includes("not numbered")));
});

test("a hand-off needs the receiver's own signature", async () => {
  const world = await World.create();
  world.versions.pop();
  world.contracts.get(tar(9)).pop();
  const pending = await world.verify();
  assert.equal(pending.verdict, "VERIFIED WITH WARNINGS");
  assert.match(pending.reason, /Sentinel Forensics has not accepted yet/);
  await world.add("HANDOVER_ACCEPTED", "sentinel", { from: "northpeak", to: "sentinel", offeredSeq: 2, packageSha256: "ab" }, {}, "northpeak");
  const forged = failing(await world.verify()).map((check) => check.text);
  assert.ok(forged.includes("Version 3: the hand-off was not countersigned by Sentinel Forensics"), forged.join());
});

test("a swapped public key is not the anchored one", async () => {
  const result = await (await World.create()).verify((manifest) => {
    manifest.organizations[1].data.publicKey = manifest.organizations[0].data.publicKey;
  });
  assert.ok(failing(result).some((check) => check.text.includes("identity of Sentinel Forensics")));
});

test("an identity on another contract does not count", async () => {
  const world = await World.create();
  const fake = structuredClone(world.organizations[0]);
  world.contracts.set(tar(7), [await checksum(fake.data)]);
  const result = await world.verify((manifest) => (manifest.organizations[0] = { ...fake, tarId: tar(7) }));
  assert.ok(failing(result).some((check) => check.text.includes("names a different identity for NorthPeak IT")));
});

test("wrong or dead nodes are said plainly and prove nothing", async () => {
  const world = await World.create();
  const wrong = await world.verify(undefined, world.node(1));
  assert.equal(wrong.verdict, "NOT VERIFIED");
  assert.match(wrong.reason, /^Wrong blockchain: this package belongs to chain 31337, but http:\/\/node is chain 1/);
  const dead = await world.verify(undefined, new ChainNode("http://node", () => Promise.reject(new TypeError("no"))));
  assert.match(dead.reason, /^No blockchain node answers at http:\/\/node/);
});

test("a TAR that does not exist on the chain", async () => {
  const result = await (await World.create()).verify((manifest) => (manifest.incident.tarId = tar(5)));
  assert.equal(result.verdict, "NOT VERIFIED");
  assert.ok(failing(result).some((check) => check.text.startsWith("There is no TAR contract")));
});

test("files that are not a package", async () => {
  await assert.rejects(readPackage("a.zip", utf8("hello"), JSZip), PackageError);
  const empty = await new JSZip().file("a.txt", "a").generateAsync({ type: "uint8array" });
  await assert.rejects(readPackage("a.zip", empty, JSZip), PackageError);
});
