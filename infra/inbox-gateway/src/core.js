// A thin wrapper over the inbox core compiled to WebAssembly
// (crates/nido-inbox/gateway-wasm). JavaScript only moves bytes in and out;
// parsing, sealing and token checks all happen in Rust.

import wasmModule from "./nido_inbox_gateway.wasm";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

let instancePromise;

function instance() {
  instancePromise ??= WebAssembly.instantiate(wasmModule, {});
  return instancePromise;
}

// Status codes from the wasm module.
export const NO_SUCH_ADDRESS = 1;
export const TOO_LARGE = 2;
export const NOT_MAIL = 3;
export const BAD_INPUT = 4;

class CoreCall {
  constructor(exports) {
    this.x = exports;
    this.allocations = [];
  }

  put(bytes) {
    const data = typeof bytes === "string" ? encoder.encode(bytes) : bytes;
    const len = data.length;
    const ptr = this.x.nib_alloc(len);
    new Uint8Array(this.x.memory.buffer, ptr, len).set(data);
    this.allocations.push([ptr, len]);
    return [ptr, len];
  }

  output() {
    const ptr = this.x.nib_out_ptr();
    const len = this.x.nib_out_len();
    return new Uint8Array(this.x.memory.buffer, ptr, len).slice();
  }

  free() {
    for (const [ptr, len] of this.allocations) this.x.nib_free(ptr, len);
    this.allocations = [];
  }
}

async function call(fn, inputs) {
  const { exports } = await instance();
  const c = new CoreCall(exports);
  try {
    const args = [];
    for (const input of inputs) {
      const [ptr, len] = c.put(input);
      args.push(ptr, len);
    }
    // nib_seal's seed is a pointer without a length.
    if (fn === "nib_seal") args.pop();
    const status = exports[fn](...args);
    return { status, out: c.output() };
  } finally {
    c.free();
  }
}

/** Normalise an envelope recipient. Returns {address} or {status, reason}. */
export async function parseRecipient(rcpt, domain) {
  const { status, out } = await call("nib_parse_recipient", [rcpt, domain]);
  const text = decoder.decode(out);
  return status === 0 ? { address: text } : { status, reason: text };
}

/** Seal a raw message to a route. Returns {envelope} or {status, reason}. */
export async function seal(address, domain, route, raw) {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const { status, out } = await call("nib_seal", [
    address,
    domain,
    JSON.stringify(route),
    raw,
    seed,
  ]);
  seed.fill(0);
  return status === 0 ? { envelope: out } : { status, reason: decoder.decode(out) };
}

async function hexResult(fn, inputs) {
  const { status, out } = await call(fn, inputs);
  if (status !== 0) throw new Error(`${fn}: ${decoder.decode(out)}`);
  return decoder.decode(out);
}

/** The gateway's write token for a mailbox (hex). */
export function writeToken(gatewayKeyHex, mailboxIdHex) {
  return hexResult("nib_write_token", [gatewayKeyHex, mailboxIdHex]);
}

/** SHA-256 of a hex token (hex). */
export function tokenHash(tokenHex) {
  return hexResult("nib_token_hash", [tokenHex]);
}

/** Constant-time: does the hex token hash to the stored hex hash? */
export async function tokenMatches(hashHex, tokenHex) {
  if (typeof hashHex !== "string" || typeof tokenHex !== "string") return false;
  const { status } = await call("nib_token_matches", [hashHex, tokenHex]);
  return status === 0;
}
