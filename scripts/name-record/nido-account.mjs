// A Nido account on testnet for the name-record script, owned by a TEST-ONLY
// passkey: a fresh P-256 key whose assertions are built here
// (packages/passkey-sdk/src/syntheticAssertion.ts does the same for tests).
//
//   NIDO_PAYER_SECRET=S... node nido-account.mjs mint STATE
//   NIDO_PAYER_SECRET=S... node nido-account.mjs allow STATE CONTRACT...
//   NIDO_PAYER_SECRET=S... node nido-account.mjs call STATE CONTRACT FN ARG...
//
// STATE is a JSON file (scratch only) holding the account address and its
// passkey's private key. `mint` creates the account through Nido's testnet
// factory, whose account starts with one rule: `admin`, the passkey, for calls
// on the account itself. `allow` applies a Perch policy document that keeps
// that rule and adds one per CONTRACT, the same passkey for calls to it: a
// grant on the account, revocable by applying a document without it. `call`
// invokes CONTRACT.FN with the account's authorization, signed through the
// rule for that contract (or `admin`) exactly as the wallet signs. ARGs are typed:
// `owner` (the account itself), `str:TEXT`, `bytes:HEX`, `u32:N`.
// The payer (a throwaway G key) pays fees and is never the authorizer.

import { createHash, randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { p256 } from "@noble/curves/nist.js";
import { authPayloadXdr, canonicalJson, external, policy, signingDigest } from "@stellar-registry/perch";
import {
  Address, Contract, Keypair, Networks, Operation, StrKey, TransactionBuilder, hash, nativeToScVal, rpc,
  scValToNative, xdr,
} from "@stellar/stellar-sdk";

const NET = Networks.TESTNET;
const RPC = process.env.NIDO_RPC_URL ?? "https://soroban-testnet.stellar.org";
// DEPLOYED.md, "Nido's factory" and "WebAuthn verifier".
const FACTORY = "CDDIW3F63PB6ZKMJN7CCGJSCYXTAVAVEEYNS36K2YFEJH7GQ3ADVZSVS";
const VERIFIER = "CDEV5YPS5IITPLQPYTKJGWBNZ2YZ7FQZIJNSHUMJRBE4QWYK2IVK4EJT";
const server = new rpc.Server(RPC);
const sha256 = (b) => createHash("sha256").update(b).digest();
const b64u = (b) => Buffer.from(b).toString("base64url");

/** A WebAuthn assertion over `challenge` from the raw key (no authenticator). */
function assertion(privateKey, challenge) {
  const clientDataJSON = Buffer.from(
    `{"type":"webauthn.get","challenge":"${b64u(challenge)}","origin":"https://example.com","crossOrigin":false}`,
  );
  const authenticatorData = Buffer.alloc(37);
  authenticatorData[32] = 0x1d; // UP | UV | BE | BS
  const digest = sha256(Buffer.concat([authenticatorData, sha256(clientDataJSON)]));
  const signature = p256.sign(digest, privateKey, { prehash: false, lowS: true });
  return { authenticatorData, clientDataJSON, signature };
}

function sigDataXdr(a) {
  return xdr.ScVal.scvMap([
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("authenticator_data"), val: xdr.ScVal.scvBytes(a.authenticatorData) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("client_data"), val: xdr.ScVal.scvBytes(a.clientDataJSON) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("signature"), val: xdr.ScVal.scvBytes(Buffer.from(a.signature)) }),
  ]).toXDR();
}

async function send(payer, op) {
  const account = await server.getAccount(payer.publicKey());
  let tx = new TransactionBuilder(account, { fee: "10000000", networkPassphrase: NET })
    .addOperation(op).setTimeout(60).build();
  tx = await server.prepareTransaction(tx);
  tx.sign(payer);
  const sent = await server.sendTransaction(tx);
  if (sent.status === "ERROR") throw new Error(`send: ${JSON.stringify(sent.errorResult)}`);
  for (;;) {
    const got = await server.getTransaction(sent.hash);
    if (got.status === "SUCCESS") return { hash: sent.hash, value: got.returnValue && scValToNative(got.returnValue) };
    if (got.status === "FAILED") throw new Error(`transaction ${sent.hash} failed`);
    await new Promise((r) => setTimeout(r, 1000));
  }
}

async function read(payer, contract, fn, args = []) {
  const account = await server.getAccount(payer.publicKey());
  const tx = new TransactionBuilder(account, { fee: "100", networkPassphrase: NET })
    .addOperation(new Contract(contract).call(fn, ...args)).setTimeout(60).build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) throw new Error(`${fn}: ${sim.error}`);
  return scValToNative(sim.result.retval);
}

async function mint(statePath, payer) {
  const privateKey = randomBytes(32);
  const key = Buffer.from(p256.getPublicKey(privateKey, false)); // 65-byte SEC1
  const setup = Keypair.random();
  const binding = hash(Buffer.concat([Buffer.from("nido/bind/v1"), hash(Buffer.from(NET)), StrKey.decodeContract(FACTORY), key]));
  const made = await send(payer, new Contract(FACTORY).call("create_account",
    nativeToScVal(setup.rawPublicKey(), { type: "bytes" }), nativeToScVal(key, { type: "bytes" }),
    nativeToScVal(setup.sign(binding), { type: "bytes" })));
  writeFileSync(statePath, JSON.stringify({ address: made.value, privateKey: privateKey.toString("hex") }), { mode: 0o600 });
  console.log(made.value);
}

/** The contract a rule's `CallContract` context names (an enum decodes as
 *  `[tag, value]`). */
function calledContract(ctx) {
  if (Array.isArray(ctx) && ctx[0] === "CallContract") return String(ctx[1]);
  return ctx?.CallContract ? String(ctx.CallContract) : undefined;
}

function arg(spec, account) {
  if (spec === "owner") return new Address(account).toScVal();
  const [kind, value] = [spec.slice(0, spec.indexOf(":")), spec.slice(spec.indexOf(":") + 1)];
  if (kind === "str") return nativeToScVal(value, { type: "string" });
  if (kind === "bytes") return nativeToScVal(Buffer.from(value, "hex"), { type: "bytes" });
  if (kind === "u32") return nativeToScVal(Number(value), { type: "u32" });
  if (spec === "void") return xdr.ScVal.scvVoid();
  throw new Error(`unknown argument ${spec}`);
}

async function call(statePath, payer, contract, fn, specs) {
  const { address, privateKey } = JSON.parse(readFileSync(statePath, "utf8"));
  const args = specs.map((s) => arg(s, address));
  const bare = Operation.invokeContractFunction({ contract, function: fn, args });

  // Record the authorizations the call needs.
  const account = await server.getAccount(payer.publicKey());
  const recordTx = new TransactionBuilder(account, { fee: "100", networkPassphrase: NET })
    .addOperation(bare).setTimeout(60).build();
  const sim = await server.simulateTransaction(recordTx);
  if (rpc.Api.isSimulationError(sim)) throw new Error(`${fn}: ${sim.error}`);

  // Sign the account's entries through the rule for this contract.
  const config = await read(payer, address, "configuration");
  const target = contract === address ? "admin" : null;
  const rule = config.rules.find((r) => !r.recovery && (target
    ? r.name === target
    : calledContract(r.context_type) === contract));
  if (!rule) throw new Error(`${address} has no rule for calls to ${contract}: run allow first`);
  const ruleId = Number(rule.id);
  const last = sim.latestLedger;
  const accountId = StrKey.decodeContract(address);
  const auth = sim.result.auth.map((entry) => {
    const creds = entry.credentials();
    if (creds.switch().name !== "sorobanCredentialsAddress") return entry;
    const who = creds.address().address();
    if (who.switch().name !== "scAddressTypeContract" || !Buffer.from(who.contractId()).equals(accountId)) return entry;
    const expiration = last + 1000;
    creds.address().signatureExpirationLedger(expiration);
    const preimage = xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(new xdr.HashIdPreimageSorobanAuthorization({
      networkId: hash(Buffer.from(NET)), nonce: creds.address().nonce(), signatureExpirationLedger: expiration,
      invocation: entry.rootInvocation(),
    }));
    const digest = Buffer.from(signingDigest(address, hash(preimage.toXDR()), [ruleId]));
    const a = assertion(Buffer.from(privateKey, "hex"), digest);
    const key = Buffer.from(p256.getPublicKey(Buffer.from(privateKey, "hex"), false));
    const payload = authPayloadXdr({
      contextRuleIds: [ruleId],
      signers: [{ signer: { kind: "external", verifier: VERIFIER, key }, signature: sigDataXdr(a) }],
    });
    creds.address().signature(xdr.ScVal.fromXDR(Buffer.from(payload)));
    return entry;
  });
  const op = Operation.invokeHostFunction({ func: bare.body().invokeHostFunctionOp().hostFunction(), auth });
  const done = await send(payer, op);
  console.log(JSON.stringify({ tx: done.hash, value: done.value ?? null }, (_, v) => (typeof v === "bigint" ? v.toString() : v)));
}

async function allow(statePath, payer, contracts) {
  const { address, privateKey } = JSON.parse(readFileSync(statePath, "utf8"));
  const key = Buffer.from(p256.getPublicKey(Buffer.from(privateKey, "hex"), false)).toString("hex");
  let doc = policy().network(NET).signer("admin", external(VERIFIER, key))
    .rule("admin", (r) => r.selfAdmin().signedBy("admin"));
  contracts.forEach((c, i) => {
    doc = doc.rule(`contract${i}`, (r) => r.callContract(c).signedBy("admin"));
  });
  const config = await read(payer, address, "configuration");
  await call(statePath, payer, address, "apply_doc", [
    `bytes:${Buffer.from(canonicalJson(doc.build()), "utf8").toString("hex")}`,
    `u32:${Number(config.revision)}`,
    "void",
  ]);
}

const [cmd, statePath, ...rest] = process.argv.slice(2);
const payer = Keypair.fromSecret(process.env.NIDO_PAYER_SECRET ?? "");
if (cmd === "mint") await mint(statePath, payer);
else if (cmd === "allow") await allow(statePath, payer, rest);
else if (cmd === "call") await call(statePath, payer, rest[0], rest[1], rest.slice(2));
else throw new Error("usage: nido-account.mjs mint|call STATE ...");
