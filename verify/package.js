// Opens a WITNESS-*.zip. Everything stays in the browser.

import { sha256Hex } from "./jcs.js";

export class PackageError extends Error {}

const MANIFEST = "witness-package.json";

export async function readPackage(name, bytes, JSZip = globalThis.JSZip) {
  let zip;
  try {
    zip = await JSZip.loadAsync(bytes);
  } catch {
    throw new PackageError(`${name} is not a zip file that can be opened.`);
  }
  if (!zip.file(MANIFEST)) throw new PackageError(`${name} is not a Witness evidence package: ${MANIFEST} is missing.`);
  let manifest;
  try {
    manifest = JSON.parse(await zip.file(MANIFEST).async("string"));
  } catch {
    throw new PackageError(`${MANIFEST} in ${name} is damaged.`);
  }
  if (manifest?.format !== "witness-package/1") throw new PackageError(`${name} has a format this page does not know.`);
  const { incident, organizations, files: listed } = manifest;
  if (!incident?.versions?.length || !Array.isArray(organizations) || !Array.isArray(listed)) {
    throw new PackageError(`${name} is incomplete: it holds no custody records.`);
  }

  const files = new Map();
  for (const entry of Object.values(zip.files)) {
    if (!entry.dir && entry.name.startsWith("evidence/")) files.set(entry.name, await entry.async("uint8array"));
  }
  return { name, sha256: await sha256Hex(bytes), manifest, files };
}
