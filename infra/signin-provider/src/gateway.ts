// The alias gateway and the relay, as the provider uses them: create an
// alias from a pool entry and register its mailbox, or switch an alias off.
// Speaks the gateway admin API and relay API in spec/inbox-relay.md.

import type { Config } from "./config";
import type { PoolEntry } from "./store";

export class GatewayError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

async function call(url: string, init: RequestInit): Promise<unknown> {
  const resp = await fetch(url, init);
  const text = await resp.text();
  if (!resp.ok) throw new GatewayError(`${init.method} ${new URL(url).pathname}: HTTP ${resp.status} ${text}`, resp.status);
  return text ? JSON.parse(text) : {};
}

export interface AliasGateway {
  /** Route `local`@mail domain to the entry's mailbox and key; returns the address. */
  createAlias(local: string, entry: PoolEntry): Promise<string>;
  revokeAlias(local: string): Promise<void>;
}

export class HttpAliasGateway implements AliasGateway {
  constructor(private config: Config) {}

  private admin(): HeadersInit {
    return {
      authorization: `Bearer ${this.config.gatewayAdminToken}`,
      "content-type": "application/json",
    };
  }

  async createAlias(local: string, entry: PoolEntry): Promise<string> {
    const created = (await call(`${this.config.gatewayUrl}/v1/aliases`, {
      method: "POST",
      headers: this.admin(),
      body: JSON.stringify({ local, mailbox_id: entry.mailbox_id, public_key: entry.public_key }),
    })) as { address: string; write_token_hash: string };
    // The relay learns the mailbox with the device's read-token hash and the
    // gateway's write-token hash: the device reads, the gateway writes.
    await call(`${this.config.relayUrl}/v1/mailboxes/${entry.mailbox_id}`, {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        read_token_hash: entry.read_token_hash,
        write_token_hash: created.write_token_hash,
      }),
    });
    return created.address;
  }

  async revokeAlias(local: string): Promise<void> {
    await call(`${this.config.gatewayUrl}/v1/aliases/${encodeURIComponent(local)}`, {
      method: "DELETE",
      headers: this.admin(),
    });
  }
}

const POOL_ENTRY_KEYS = ["local", "mailbox_id", "public_key", "read_token_hash"] as const;

/** Check a pool the device uploaded: version, domain and entry shapes. */
export function parsePool(raw: unknown, mailDomain: string): PoolEntry[] {
  const pool = raw as { version?: number; mail_domain?: string; entries?: unknown[] };
  if (pool?.version !== 1) throw new Error("alias pool: unsupported version");
  if (pool.mail_domain?.toLowerCase() !== mailDomain) throw new Error("alias pool: wrong mail domain");
  if (!Array.isArray(pool.entries) || pool.entries.length < 2 || pool.entries.length > 100) {
    throw new Error("alias pool: needs 2 to 100 entries");
  }
  return pool.entries.map((e) => {
    const entry = e as Record<string, unknown>;
    for (const k of POOL_ENTRY_KEYS) {
      if (typeof entry[k] !== "string") throw new Error(`alias pool: entry missing ${k}`);
    }
    for (const k of ["mailbox_id", "public_key", "read_token_hash"] as const) {
      if (!/^[0-9a-f]{64}$/.test(entry[k] as string)) throw new Error(`alias pool: ${k} is not 32 bytes of hex`);
    }
    if (!isValidLocal(entry.local as string)) throw new Error("alias pool: bad alias");
    return Object.fromEntries(POOL_ENTRY_KEYS.map((k) => [k, entry[k]])) as unknown as PoolEntry;
  });
}

/** The gateway's rule for a routable local part (crates/nido-inbox/core alias.rs). */
export function isValidLocal(local: string): boolean {
  return /^[a-z0-9-]{1,64}$/.test(local) && !local.startsWith("-") && !local.endsWith("-");
}
