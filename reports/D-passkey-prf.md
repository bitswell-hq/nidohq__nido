# D: Passkey PRF root key

Verdict: the PRF gate passes on a CTAP2 virtual authenticator. The same
credential and salt return the same 32 bytes every time, a different salt
returns different bytes, and deleting the credential takes the secret with it.
Root-key custody (PRF wrap, recovery-phrase wrap, recover, re-wrap) works
behind one trait. The iOS simulator and Android emulator paths were not tried,
because neither runtime is installed on this machine. The labelled test key
that stands in for them is built and tested.

Code: `spikes/D-passkey-prf/`. One command runs everything:

```sh
CARGO_TARGET_DIR=$(mktemp -d) spikes/D-passkey-prf/run.sh
```

## Working

- **PRF from a virtual authenticator, same secret twice.** Headless Chromium
  148 (Playwright 1.60) with `WebAuthn.addVirtualAuthenticator`
  (`ctap2_1`, `hasPrf: true`, internal transport, resident key, UV). The
  driver runs 10 checks: PRF enabled at registration, 32-byte output, same
  salt twice gives the same output, a different salt gives a different
  output, `first`/`second` in one assertion match the separate reads, the
  assertion fails after `WebAuthn.removeCredential`, and a replacement
  passkey gives its own stable output.
  `node spikes/D-passkey-prf/driver.mjs --out /tmp/prf.json` (exit 0, `"ok": true`)
- **Root-key custody.** A random 256-bit root is wrapped with
  ChaCha20-Poly1305 under an HKDF-SHA256 key from the PRF output, and wrapped
  again under an HKDF key from a 24-word BIP-39 recovery phrase. Then the
  passkey is deleted, the root is recovered with the words, mail sealed
  under a root-derived alias key before the deletion is read, the root is
  re-wrapped for the replacement passkey, and the old passkey's copy is
  dropped. The test uses the PRF outputs from the driver run.
  `cargo test --manifest-path spikes/D-passkey-prf/custody/Cargo.toml delete_passkey_recover_with_words_read_old_mail_rewrap`
- **Wrong words fail cleanly.** Someone else's valid phrase gets
  `WrongKey` (the AEAD tag check). Non-list words, 23 words, a 12-word
  phrase and an empty string get `InvalidRecoveryPhrase`. A swapped word is
  caught by the BIP-39 checksum or the tag, and never panics.
  `cargo test --manifest-path spikes/D-passkey-prf/custody/Cargo.toml wrong_words_fail_cleanly`
- **Tampering and relabelling are rejected.** A flipped ciphertext bit, a
  passkey copy relabelled as the recovery path (the path is in the AEAD
  associated data), and a bad version, path or length are all refused.
  `cargo test --manifest-path spikes/D-passkey-prf/custody/Cargo.toml wrapped_copy_round_trips_and_rejects_tampering`
- **Labelled test key behind the same trait.** `TestKeyUnlocker` (fixed,
  public key, `BANNER = "TEST KEY"`) is compiled only under the
  `test-stand-ins` feature, which is off by default. A release build with
  the feature on fails with `compile_error!`.
  `cargo test --manifest-path spikes/D-passkey-prf/custody/Cargo.toml --features test-stand-ins`
  and `cargo build --release --manifest-path spikes/D-passkey-prf/custody/Cargo.toml --features test-stand-ins` (fails, as intended)

## Could work

- **Unify with the core crate.** No core crate with a root-key trait was on
  the fork when this spike ran, so `RootKeyUnlocker` (`path`,
  `wrapping_key`, default `wrap`/`unwrap`) and `KeyBundle` are defined
  locally. They must be unified with the core crate's trait. The crate
  depends only on RustCrypto and `bip39`, so it can move into `core/` as is.
- **Native iOS PRF.** This is untested here; each step below needs checking.
  It needs the `prf` assertion input on `ASAuthorizationPlatformPublicKeyCredentialProvider`
  requests (iOS 18 or later), an Associated Domains `webcredentials:`
  entitlement whose rp id serves an `apple-app-site-association` file over
  HTTPS, and a simulator signed in to an Apple Account with iCloud Keychain.
  `localhost` cannot be the rp id for a native app, so the alias domain (or
  a test domain on the tailnet) has to host the association file.
- **Native Android PRF.** This is also untested here.
  It needs Credential Manager (`androidx.credentials`) with
  `"extensions": {"prf": {"eval": {...}}}` in the request JSON, a Google
  Play emulator image signed in to a Google account (Google Password
  Manager as the provider), and Digital Asset Links (`assetlinks.json`) on
  the rp domain. PRF support varies by credential provider, so the app has
  to read `prf.enabled` at registration and fall back when it is false.
- **Same salt everywhere.** The PRF input is the UTF-8 string
  `nido/root-wrap/v1`. Every platform must send exactly these bytes, or it
  gets a different secret from the same passkey.

## Dead ends

- None hit in this spike. One limit: a virtual authenticator proves the
  protocol and the custody code, not a platform passkey. Whether a synced
  passkey returns the same PRF output on a second device, which multi-device
  unlock needs, still has to be checked on real iCloud Keychain and Google
  Password Manager passkeys.

## Security seams in this code

For `spec/SECURITY-SEAMS.md` once it exists:

- PRF output to wrapping key: HKDF-SHA256, salt `nido/root-wrap/v1`, info
  `passkey-prf`. The PRF output is used only here.
- Recovery phrase to wrapping key: 24 BIP-39 words (256 random bits) to
  entropy, then HKDF-SHA256, info `recovery-phrase`. There is no password
  hash, because the words are full-entropy. A user-chosen recovery password
  would need one (Argon2id).
- Wrap format: `version || path || nonce(12) || ChaCha20-Poly1305(root)`,
  with AAD `nido/root-wrap/v1 || path`. Nonces come from `getrandom`; each
  key wraps one root, so nonce reuse is not a practical concern.
- Derivation from the root: HKDF-SHA256 with info `nido/derive/v1/<label>`,
  one label per key.
- The PRF output reaches page JavaScript in a browser, so any script running
  on the rp origin can request it. The native apps keep it inside the app
  process.
