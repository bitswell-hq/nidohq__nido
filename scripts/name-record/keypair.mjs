// A fresh throwaway Stellar key pair, as "PUBLIC SECRET". Never stored by a
// name: the testnet script keeps it in its scratch directory and drops it.
import { Keypair } from "@stellar/stellar-sdk";

const kp = Keypair.random();
console.log(`${kp.publicKey()} ${kp.secret()}`);
