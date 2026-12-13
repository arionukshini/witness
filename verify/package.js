// Opens a WITNESS-*.zip: an evidence package or a redacted copy. Everything stays in the browser.

import { sha256Hex } from "./jcs.js";

export class PackageError extends Error {}

const MANIFEST = "witness-package.json";
const REDACTED = "witness-redacted.json";

async function readJson(zip, name, file) {
  try {
    return JSON.parse(await zip.file(file).async("string"));
  } catch {
    throw new PackageError(`${file} in ${name} is damaged.`);
  }
}

async function filesUnder(zip, folder) {
  const found = new Map();
  for (const entry of Object.values(zip.files)) {
    if (!entry.dir && entry.name.startsWith(folder)) found.set(entry.name, await entry.async("uint8array"));
  }
  return found;
}

export async function readPackage(name, bytes, JSZip = globalThis.JSZip) {
  let zip;
  try {
    zip = await JSZip.loadAsync(bytes);
  } catch {
    throw new PackageError(`${name} is not a zip file that can be opened.`);
  }
  if (zip.file(REDACTED) && !zip.file(MANIFEST)) return readRedacted(name, bytes, zip);
  if (!zip.file(MANIFEST)) throw new PackageError(`${name} is not a Witness evidence package: ${MANIFEST} is missing.`);
  const manifest = await readJson(zip, name, MANIFEST);
  if (manifest?.format !== "witness-package/1") throw new PackageError(`${name} has a format this page does not know.`);
  const { incident, organizations, files: listed } = manifest;
  if (!incident?.versions?.length || !Array.isArray(organizations) || !Array.isArray(listed)) {
    throw new PackageError(`${name} is incomplete: it holds no custody records.`);
  }
  return {
    kind: "package",
    name,
    sha256: await sha256Hex(bytes),
    manifest,
    files: await filesUnder(zip, "evidence/"),
    reports: await filesUnder(zip, "reports/"),
  };
}

async function readRedacted(name, bytes, zip) {
  const manifest = await readJson(zip, name, REDACTED);
  if (manifest?.format !== "witness-redacted/1") throw new PackageError(`${name} has a format this page does not know.`);
  if (!manifest.seal?.data || !Array.isArray(manifest.organizations) || !Array.isArray(manifest.files) || !manifest.files.length) {
    throw new PackageError(`${name} is incomplete: it holds no sealed lines.`);
  }
  // The readable files under evidence/ are for people. The page proves and shows only the lines in the JSON
  return { kind: "redacted", name, sha256: await sha256Hex(bytes), manifest };
}