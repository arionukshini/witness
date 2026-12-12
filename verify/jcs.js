// Canonical JSON (RFC 8785) for Witness records, and SHA-256.
// Our data has no fractions, so numbers are the easy part.

export function canonicalize(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error(`${value} is not a whole number that can be hashed safely`);
    return String(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  // sort() compares UTF-16 code units, which is the order RFC 8785 asks for
  const members = Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`);
  return `{${members.join(",")}}`;
}

export const utf8 = (text) => new TextEncoder().encode(text);

export async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** The checksum the Compellio Registry anchors for a record. */
export const checksum = async (record) => `0x${await sha256Hex(utf8(canonicalize(record)))}`;
