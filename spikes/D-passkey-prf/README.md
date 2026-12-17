# Spike D: passkey PRF root key

- `web/index.html`: registers a passkey with the WebAuthn `prf` extension and
  reads PRF outputs. It exposes `window.prfSpike` and does nothing on its own.
- `driver.mjs`: serves the page on `localhost`, adds a CTAP2 virtual
  authenticator with PRF over CDP in headless Chromium, and checks the outputs
  (same salt twice, a different salt, deletion, a replacement passkey).
- `custody/`: the Rust root-key custody crate (`RootKeyUnlocker`, `KeyBundle`).
  Its tests use the PRF outputs the driver produced:
  `fixtures/prf-virtual-authenticator.json` by default, or a fresh run via
  `PRF_FIXTURE`.
- `run.sh`: runs the driver, then the Rust tests against that run's output.

The verdict, with the command behind each result, is in
`reports/D-passkey-prf.md`.
