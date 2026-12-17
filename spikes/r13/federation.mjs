// A SEP-2 federation server for Nido names, plus the stellar.toml that points
// wallets at it. https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0002.md
//
// One name, one answer. Which answer depends on the payment route the name
// uses (see reports/r13.md):
//   g-signer: the user's own G account               { account_id: G }
//   muxed:    Nido's shared G with the user's 64-bit id { account_id: M }
//   memo:     Nido's shared G and a memo id           { account_id: G, memo_type: "id", memo }
//   contract: the user's C address                    { account_id: C }   (outside SEP-2)

import http from "node:http";
import { MuxedAccount, Account } from "@stellar/stellar-sdk";

const json = (res, status, body) => {
  res.writeHead(status, {
    "content-type": "application/json",
    "access-control-allow-origin": "*", // SEP-2 requires CORS
  });
  res.end(JSON.stringify(body));
};

// Builds the answer for one name record. `base` is Nido's shared G.
export function answer(name, domain, record, base) {
  const stellar_address = `${name}*${domain}`;
  switch (record.route) {
    case "g-signer":
      return { stellar_address, account_id: record.g };
    case "muxed":
      return { stellar_address, account_id: new MuxedAccount(new Account(base, "0"), record.id).accountId() };
    case "memo":
      return { stellar_address, account_id: base, memo_type: "id", memo: record.id };
    case "contract":
      return { stellar_address, account_id: record.c };
    default:
      return null;
  }
}

// records: { name: { route, id?, g?, c? } }. Domains: every name answers under
// each domain in `domains`, so the stock resolver can reach it at 127.0.0.1.
export function startFederation({ records, base, domains, port = 0 }) {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://local");
    if (url.pathname === "/.well-known/stellar.toml") {
      res.writeHead(200, { "content-type": "text/plain", "access-control-allow-origin": "*" });
      res.end(`FEDERATION_SERVER="http://${req.headers.host}/federation"\nNETWORK_PASSPHRASE="Test SDF Network ; September 2015"\n`);
      return;
    }
    if (url.pathname !== "/federation") return json(res, 404, { detail: "not found" });
    const q = url.searchParams.get("q") ?? "";
    const type = url.searchParams.get("type");
    if (type === "name") {
      const [name, domain] = q.toLowerCase().split("*");
      const record = records[name];
      if (!record || !domains.includes(domain)) return json(res, 404, { detail: "not found" });
      return json(res, 200, answer(name, domain, record, base));
    }
    if (type === "id") {
      // Reverse lookup. The shared G alone names nobody; an M address names one user.
      for (const [name, record] of Object.entries(records)) {
        const a = answer(name, domains[0], record, base);
        if (a.account_id === q && !(record.route === "memo")) return json(res, 200, a);
      }
      return json(res, 404, { detail: "not found" });
    }
    return json(res, 501, { detail: `type ${type} not supported` });
  });
  return new Promise((resolve) =>
    server.listen(port, "127.0.0.1", () => resolve({ server, port: server.address().port })),
  );
}
