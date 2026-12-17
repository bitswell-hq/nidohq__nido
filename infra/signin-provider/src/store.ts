// Records the provider keeps: accounts, pending sign-ins, codes, tokens and
// grants. Tokens and codes are stored by their SHA-256, never in the clear.
//
// They live in one Durable Object, not in KV: a code must be taken exactly
// once, and a revoked grant must be revoked everywhere at once, and KV is
// eventually consistent across locations. One object is enough for the demo;
// sharding by account is the obvious next step.

import { DurableObject } from "cloudflare:workers";
import type { WebAuthnCredential } from "@simplewebauthn/server";
import { sha256Hex } from "./crypto";

interface Entry {
  v: unknown;
  /** Expiry, ms since the epoch. */
  exp?: number;
}

export class ProviderState extends DurableObject {
  async getValue(key: string): Promise<unknown> {
    const e = await this.ctx.storage.get<Entry>(key);
    if (!e) return null;
    if (e.exp !== undefined && e.exp <= Date.now()) {
      await this.ctx.storage.delete(key);
      return null;
    }
    return e.v;
  }

  async putValue(key: string, v: unknown, ttlSecs?: number): Promise<void> {
    await this.ctx.storage.put<Entry>(key, { v, exp: ttlSecs ? Date.now() + ttlSecs * 1000 : undefined });
  }

  async deleteValue(key: string): Promise<void> {
    await this.ctx.storage.delete(key);
  }

  /**
   * Read and delete in one step. The object runs one request at a time
   * between storage calls (input gates), so two takes of one key cannot both
   * see it.
   */
  async takeValue(key: string): Promise<unknown> {
    const v = await this.getValue(key);
    if (v !== null) await this.ctx.storage.delete(key);
    return v;
  }
}

type StateStub = DurableObjectStub<ProviderState>;

export interface PoolEntry {
  local: string;
  mailbox_id: string;
  public_key: string;
  read_token_hash: string;
}

export interface StoredCredential {
  id: string;
  /** base64url of the COSE public key. */
  public_key: string;
  counter: number;
  transports?: WebAuthnCredential["transports"];
}

export interface Account {
  id: string;
  /** The user's Nido name; their name address is name@mail domain. */
  name: string;
  credentials: StoredCredential[];
  /** Alias keys the user's device made for the provider to hand out. */
  pool: PoolEntry[];
  created_at: number;
}

/** A sign-in in progress, between /authorize and the code. */
export interface AuthRequest {
  client_id: string;
  redirect_uri: string;
  scope: string;
  state?: string;
  nonce?: string;
  code_challenge: string;
  /** Set once the passkey has been checked. */
  account_id?: string;
  auth_time?: number;
}

export interface CodeRecord {
  grant_id: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  nonce?: string;
  auth_time: number;
}

export interface TokenRecord {
  grant_id: string;
  client_id: string;
  auth_time: number;
}

export class Store {
  constructor(private state: StateStub) {}

  async get<T>(key: string): Promise<T | null> {
    return ((await this.state.getValue(key)) ?? null) as T | null;
  }

  async put(key: string, value: unknown, ttlSecs?: number): Promise<void> {
    await this.state.putValue(key, value, ttlSecs);
  }

  async delete(key: string): Promise<void> {
    await this.state.deleteValue(key);
  }

  /** Read a record and delete it atomically, for one-time values (codes, challenges). */
  async take<T>(key: string): Promise<T | null> {
    return ((await this.state.takeValue(key)) ?? null) as T | null;
  }

  account(id: string) {
    return this.get<Account>(`account:${id}`);
  }

  async saveAccount(a: Account) {
    await this.put(`account:${a.id}`, a);
  }

  accountIdByName(name: string) {
    return this.get<string>(`name:${name}`);
  }

  accountIdByCredential(credentialId: string) {
    return this.get<string>(`credential:${credentialId}`);
  }

  static async tokenKey(prefix: string, token: string) {
    return `${prefix}:${await sha256Hex(token)}`;
  }
}
