// Reads TAR contracts from a blockchain node with plain JSON-RPC. Nothing is ever written.

const TOTAL_VERSIONS = "0x0644f83a"; // totalVersions()
const GET_CHECKSUM = "0x4c9c2757"; //   getChecksum(uint256), counts from 0, returns bytes32
const TIMEOUT_MS = 10_000;

export class ChainError extends Error {}

export function splitTarId(tarId) {
  const found = /^urn:tar:eip155\.(\d+):(0x[0-9a-f]{40})$/i.exec(tarId ?? "");
  if (!found) throw new ChainError(`"${tarId}" is not a TAR id`);
  return { chainId: Number(found[1]), address: found[2] };
}

export class ChainNode {
  /** Number of requests sent, shown on the page. */
  calls = 0;

  constructor(url, send = (...args) => fetch(...args)) {
    this.url = url;
    this.send = send;
  }

  async #rpc(method, params) {
    this.calls += 1;
    let answer;
    try {
      const response = await this.send(this.url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: this.calls, method, params }),
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      answer = await response.json();
    } catch {
      throw new ChainError(`No blockchain node answers at ${this.url}`);
    }
    if (answer.error) throw new ChainError(`The node at ${this.url} says: ${answer.error.message}`);
    return answer.result;
  }

  async chainId() {
    return Number(await this.#rpc("eth_chainId", []));
  }

  async #call(tarId, data) {
    const result = await this.#rpc("eth_call", [{ to: splitTarId(tarId).address, data }, "latest"]);
    if (!/^0x[0-9a-f]{64}$/i.test(result)) throw new ChainError(`There is no TAR contract at ${tarId}`);
    return result.toLowerCase();
  }

  async totalVersions(tarId) {
    return Number(await this.#call(tarId, TOTAL_VERSIONS));
  }

  /** The anchored checksum of a version, counting from 1. */
  async checksum(tarId, version) {
    return this.#call(tarId, GET_CHECKSUM + (version - 1).toString(16).padStart(64, "0"));
  }
}
