// R13: can willem*nido.fyi receive payments from existing Stellar wallets?
//
// Testnet only. Throwaway keys are generated under $R13_DATA (default: a temp
// directory), funded by friendbot, and reused on later runs. STELLAR_CONFIG_HOME
// points there too, so nothing reads or writes a real Stellar config.
//
// For each route the "stock wallet" is @stellar/stellar-sdk used as a wallet
// uses it: resolve the name through SEP-2, build a classic payment to the
// answer (adding the memo if there is one), sign and submit. Nido's side
// (account creation, the forwarder) is the smallest code that shows the route.

import { createHash, generateKeyPairSync } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  Address, Asset, BASE_FEE, Contract, Federation, Horizon, Keypair, Memo, Networks, Operation,
  StrKey, TransactionBuilder, nativeToScVal, rpc, scValToNative,
} from "@stellar/stellar-sdk";
import { startFederation } from "./federation.mjs";

const DATA = process.env.R13_DATA ?? join(tmpdir(), "nido-r13");
const CONFIG = join(DATA, "stellar-config");
mkdirSync(CONFIG, { recursive: true });
process.env.STELLAR_CONFIG_HOME = CONFIG;

const NET = Networks.TESTNET;
const horizon = new Horizon.Server("https://horizon-testnet.stellar.org");
const soroban = new rpc.Server("https://soroban-testnet.stellar.org");
const SAC = Asset.native().contractId(NET);
// Nido's testnet factory (DEPLOYED.md, "Nido's factory").
const FACTORY = "CDDIW3F63PB6ZKMJN7CCGJSCYXTAVAVEEYNS36K2YFEJH7GQ3ADVZSVS";
const sha256 = (...parts) => createHash("sha256").update(Buffer.concat(parts)).digest();
const results = [];
const note = (route, step, outcome, detail = "") => {
  results.push({ route, step, outcome, detail });
  console.log(`${outcome.padEnd(8)} ${route.padEnd(10)} ${step}${detail ? `: ${detail}` : ""}`);
};

// --- throwaway keys ---------------------------------------------------------
const keyFile = join(DATA, "keys.json");
const state = existsSync(keyFile) ? JSON.parse(readFileSync(keyFile, "utf8")) : {};
for (const role of ["sender", "base", "userG", "setup"]) state[role] ??= Keypair.random().secret();
const save = () => writeFileSync(keyFile, JSON.stringify(state, null, 2), { mode: 0o600 });
save();
const kp = Object.fromEntries(["sender", "base", "userG", "setup"].map((r) => [r, Keypair.fromSecret(state[r])]));

async function exists(g) {
  try { await horizon.loadAccount(g); return true; } catch { return false; }
}
for (const role of ["sender", "base"]) {
  if (!(await exists(kp[role].publicKey()))) {
    const res = await fetch(`https://friendbot.stellar.org/?addr=${kp[role].publicKey()}`);
    if (!res.ok) throw new Error(`friendbot ${role}: ${res.status}`);
  }
}

// --- Soroban helpers ---------------------------------------------------------
async function invoke(source, contractId, fn, args) {
  const account = await soroban.getAccount(source.publicKey());
  let tx = new TransactionBuilder(account, { fee: "1000000", networkPassphrase: NET })
    .addOperation(new Contract(contractId).call(fn, ...args)).setTimeout(60).build();
  tx = await soroban.prepareTransaction(tx);
  tx.sign(source);
  const sent = await soroban.sendTransaction(tx);
  if (sent.status === "ERROR") throw new Error(`${fn}: ${JSON.stringify(sent.errorResult)}`);
  for (;;) {
    const got = await soroban.getTransaction(sent.hash);
    if (got.status === "SUCCESS") return { hash: sent.hash, value: got.returnValue && scValToNative(got.returnValue) };
    if (got.status === "FAILED") throw new Error(`${fn} failed: ${sent.hash}`);
    await new Promise((r) => setTimeout(r, 1000));
  }
}
async function read(contractId, fn, args) {
  const account = await soroban.getAccount(kp.base.publicKey());
  const tx = new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase: NET })
    .addOperation(new Contract(contractId).call(fn, ...args)).setTimeout(60).build();
  const sim = await soroban.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) throw new Error(sim.error);
  return scValToNative(sim.result.retval);
}
const addr = (a) => new Address(a).toScVal();
const i128 = (stroops) => nativeToScVal(BigInt(stroops), { type: "i128" });
const balanceOf = (a) => read(SAC, "balance", [addr(a)]);
const sacTransfer = (from, to, stroops) => invoke(from, SAC, "transfer", [addr(from.publicKey()), addr(to), i128(stroops)]);

// --- the user's C address: a real Nido account from the testnet factory ------
if (!state.userC) {
  const p256 = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const key = p256.publicKey.export({ type: "spki", format: "der" }).subarray(-65);
  const setupPk = kp.setup.rawPublicKey();
  const binding = sha256(Buffer.from("nido/bind/v1"), sha256(Buffer.from(NET)), StrKey.decodeContract(FACTORY), key);
  try {
    const made = await invoke(kp.base, FACTORY, "create_account", [
      nativeToScVal(setupPk, { type: "bytes" }), nativeToScVal(key, { type: "bytes" }),
      nativeToScVal(kp.setup.sign(binding), { type: "bytes" }),
    ]);
    state.userC = made.value;
    note("setup", "Nido account minted by the testnet factory", "ok", `${state.userC} (tx ${made.hash})`);
  } catch (e) {
    state.userC = await read(FACTORY, "get_c_address", [nativeToScVal(setupPk, { type: "bytes" })]);
    note("setup", "factory refused create_account; using its predicted address", "stand-in", e.message);
  }
  save();
}
const userC = state.userC;
const base = kp.base.publicKey();

// --- route 1's per-user G: created by Nido, reserve sponsored by Nido --------
if (!(await exists(kp.userG.publicKey()))) {
  const account = await horizon.loadAccount(base);
  const tx = new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase: NET })
    .addOperation(Operation.beginSponsoringFutureReserves({ sponsoredId: kp.userG.publicKey() }))
    .addOperation(Operation.createAccount({ destination: kp.userG.publicKey(), startingBalance: "0" }))
    .addOperation(Operation.endSponsoringFutureReserves({ source: kp.userG.publicKey() }))
    .setTimeout(60).build();
  tx.sign(kp.base, kp.userG);
  const res = await horizon.submitTransaction(tx);
  note("1 g-signer", "Nido creates the user's G with a sponsored reserve (1 XLM locked on Nido's account)", "ok", res.hash);
}

// --- federation server ------------------------------------------------------
const records = {
  willem: { route: "muxed", id: "1001" },
  "willem-memo": { route: "memo", id: "1002" },
  "willem-g": { route: "g-signer", g: kp.userG.publicKey() },
  "willem-c": { route: "contract", c: userC },
};
const forwardTo = { 1001: userC, 1002: userC }; // Nido's private table: id -> current C address
const domains = ["nido.fyi"];
const fed = await startFederation({ records, base, domains });
const local = `localhost:${fed.port}`;
domains.push(local); // the stock resolver reaches the server as <name>*localhost:<port>

// Stock resolution, two ways: the full SEP-1 + SEP-2 path (stellar.toml at the
// domain, then the federation server it names), and a server named directly.
async function resolve(name) {
  const viaToml = await Federation.Server.resolve(`${name}*${local}`, { allowHttp: true });
  const direct = await new Federation.Server(`http://${local}/federation`, "nido.fyi", { allowHttp: true })
    .resolveAddress(`${name}*nido.fyi`);
  if (viaToml.account_id !== direct.account_id) throw new Error("toml and direct answers differ");
  return direct;
}

// What a stock wallet does with the answer.
async function walletPays(record, xlm = "2") {
  const account = await horizon.loadAccount(kp.sender.publicKey());
  const b = new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase: NET })
    .addOperation(Operation.payment({ destination: record.account_id, asset: Asset.native(), amount: xlm }))
    .setTimeout(60);
  if (record.memo_type) b.addMemo(new Memo(record.memo_type, record.memo));
  const tx = b.build();
  tx.sign(kp.sender);
  return (await horizon.submitTransaction(tx)).hash;
}

// Nido's forwarder: find the incoming payment, read who it is for, pass it on.
async function forward(hash) {
  const page = await horizon.payments().forTransaction(hash).call();
  const pay = page.records.find((r) => r.type === "payment" && r.to === base);
  let id = pay.to_muxed_id;
  if (!id) id = (await horizon.transactions().transaction(hash).call()).memo;
  const to = forwardTo[id];
  if (!to) throw new Error(`no forwarding entry for id ${id}`);
  const stroops = Math.round(Number(pay.amount) * 1e7);
  return { id, to, ...(await sacTransfer(kp.base, to, stroops)) };
}

const cBefore = await balanceOf(userC);

// Route 2, muxed (the demo default).
{
  const r = await resolve("willem");
  note("2 muxed", "SEP-2 answer", "ok", JSON.stringify(r));
  const hash = await walletPays(r);
  note("2 muxed", "stock SDK classic payment to the M address", "ok", hash);
  const f = await forward(hash);
  note("2 muxed", `Nido forwards id ${f.id} to the user's C by SAC transfer`, "ok", f.hash);
  const back = await new Federation.Server(`http://${local}/federation`, "nido.fyi", { allowHttp: true }).resolveAccountId(r.account_id);
  note("2 muxed", "reverse lookup of the M address names the user", back.stellar_address === "willem*nido.fyi" ? "ok" : "fail", back.stellar_address);
  try {
    await Federation.Server.resolve(r.account_id);
    note("2 muxed", "Federation.Server.resolve(M) passes a pasted M address through", "ok");
  } catch (e) {
    note("2 muxed", "Federation.Server.resolve(M) on a pasted M address", "rejected", e.message);
  }
}

// Route 2, memo (the exchange pattern).
{
  const r = await resolve("willem-memo");
  note("2 memo", "SEP-2 answer", "ok", JSON.stringify(r));
  const hash = await walletPays(r);
  note("2 memo", "stock SDK classic payment to the shared G with memo id", "ok", hash);
  const f = await forward(hash);
  note("2 memo", `Nido forwards memo ${f.id} to the user's C`, "ok", f.hash);
}

// Route 1, per-user G.
{
  const r = await resolve("willem-g");
  note("1 g-signer", "SEP-2 answer", "ok", JSON.stringify(r));
  const hash = await walletPays(r);
  note("1 g-signer", "stock SDK classic payment to the user's own G", "ok", hash);
  const swept = await sacTransfer(kp.userG, userC, 10_000_000);
  note("1 g-signer", "the user's G key moves 1 XLM on to their C (no Nido custody)", "ok", swept.hash);
}

// Route 3, the C address directly.
{
  const r = await resolve("willem-c");
  note("3 contract", "SEP-2 answer (outside SEP-2, which says account_id is a G)", "ok", JSON.stringify(r));
  try {
    await walletPays(r);
    note("3 contract", "stock SDK classic payment to C", "ok");
  } catch (e) {
    note("3 contract", "stock SDK classic payment to C", "rejected", e.message);
  }
  for (const [what, dest] of [["C", userC], ["M", (await resolve("willem")).account_id]]) {
    try {
      execFileSync("stellar", ["tx", "new", "payment", "--source-account", kp.sender.publicKey(), "--destination", dest,
        "--amount", "10000000", "--network", "testnet", "--build-only"], { stdio: "pipe", env: process.env });
      note("3 contract", `stellar CLI builds a classic payment to ${what}`, "ok");
    } catch (e) {
      note("3 contract", `stellar CLI builds a classic payment to ${what}`, "rejected", String(e.stderr).trim().split("\n").pop());
    }
  }
  const direct = await sacTransfer(kp.sender, userC, 10_000_000);
  note("3 contract", "a C-aware wallet pays C by SAC transfer", "ok", direct.hash);
}

const cAfter = await balanceOf(userC);
note("all", "user's C balance grew (stroops)", cAfter > cBefore ? "ok" : "fail", `${cBefore} -> ${cAfter}`);
fed.server.close();
writeFileSync(join(DATA, "results.json"), JSON.stringify({ at: new Date().toISOString(), userC, base, results }, null, 2));
if (results.some((r) => r.outcome === "fail")) process.exit(1);
