// The grant an app holds on a user's account. A grant is the app's session:
// every token exchange checks it, and revoking it switches off the app's
// alias and refuses its refresh tokens from then on.
//
// The real checker is a Perch grant on the user's smart account. Until that
// is wired, MockGrantChecker keeps grants in the provider's own store.

import type { Store } from "./store";

export interface Grant {
  id: string;
  account_id: string;
  client_id: string;
  scope: string;
  /** The email the app was given: a hidden alias or the name address. */
  email: string;
  /** The alias's local part when the email is a hidden alias. */
  alias_local: string | null;
  status: "active" | "revoked";
  created_at: number;
  revoked_at?: number;
}

export interface GrantChecker {
  create(grant: Grant): Promise<void>;
  get(id: string): Promise<Grant | null>;
  /** The active grant this account holds for this app, if any. */
  activeFor(accountId: string, clientId: string): Promise<Grant | null>;
  /** Is this grant still in force? Every token exchange asks. */
  isActive(id: string): Promise<boolean>;
  list(accountId: string): Promise<Grant[]>;
  revoke(id: string, now: number): Promise<Grant | null>;
}

/** Test stand-in: grants as records in the provider's own store. */
export class MockGrantChecker implements GrantChecker {
  constructor(private store: Store) {}

  async create(grant: Grant) {
    await this.store.put(`grant:${grant.id}`, grant);
    await this.store.put(`grant-for:${grant.account_id}:${grant.client_id}`, grant.id);
    const ids = (await this.store.get<string[]>(`grants-of:${grant.account_id}`)) ?? [];
    ids.push(grant.id);
    await this.store.put(`grants-of:${grant.account_id}`, ids);
  }

  get(id: string) {
    return this.store.get<Grant>(`grant:${id}`);
  }

  async activeFor(accountId: string, clientId: string) {
    const id = await this.store.get<string>(`grant-for:${accountId}:${clientId}`);
    const g = id ? await this.get(id) : null;
    return g?.status === "active" ? g : null;
  }

  async isActive(id: string) {
    return (await this.get(id))?.status === "active";
  }

  async list(accountId: string) {
    const ids = (await this.store.get<string[]>(`grants-of:${accountId}`)) ?? [];
    const grants = await Promise.all(ids.map((id) => this.get(id)));
    return grants.filter((g): g is Grant => g !== null);
  }

  async revoke(id: string, now: number) {
    const g = await this.get(id);
    if (!g) return null;
    if (g.status === "active") {
      g.status = "revoked";
      g.revoked_at = now;
      await this.store.put(`grant:${id}`, g);
      await this.store.delete(`grant-for:${g.account_id}:${g.client_id}`);
    }
    return g;
  }
}
