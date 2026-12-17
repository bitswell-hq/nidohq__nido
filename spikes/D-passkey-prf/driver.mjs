// Passkey PRF spike driver.
//
// Serves web/index.html on http://localhost:<port>, opens it in headless
// Chromium, installs a CTAP2 virtual authenticator with PRF (hmac-secret)
// support over CDP, and checks:
//   1. the passkey registers with PRF enabled;
//   2. the same salt read twice gives the same 32-byte output;
//   3. a different salt gives a different output (both as two separate
//      assertions and as `first`/`second` in one assertion);
//   4. once the credential is removed from the authenticator, an assertion
//      fails, so the PRF output is gone ("passkey deleted");
//   5. a replacement passkey registers and gives its own, different PRF
//      output for the same salt.
//
// Prints one JSON object. With --out <file>, also writes it there; the Rust
// custody demo reads `prfHex` (first passkey) and `newPrfHex` (replacement)
// from that file.
//
// Usage: node driver.mjs [--out <file>]

import { createServer } from 'node:http';
import { readFile, writeFile } from 'node:fs/promises';
import { chromium } from 'playwright-core';

const SALT = 'nido/root-wrap/v1';
const OTHER_SALT = 'nido/some-other-purpose/v1';

const outIdx = process.argv.indexOf('--out');
const outFile = outIdx > 0 ? process.argv[outIdx + 1] : null;

const page_html = await readFile(new URL('./web/index.html', import.meta.url));
const server = createServer((req, res) => {
  if (req.url === '/' || req.url === '/index.html') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(page_html);
  } else {
    res.writeHead(404).end();
  }
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const origin = `http://localhost:${server.address().port}`;

const checks = [];
const check = (name, ok, detail) => {
  checks.push({ name, ok, ...(detail === undefined ? {} : { detail }) });
};

const browser = await chromium.launch({ headless: true });
let result;
try {
  const page = await browser.newPage();
  await page.goto(origin);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      ctap2Version: 'ctap2_1',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      hasPrf: true,
      automaticPresenceSimulation: true,
    },
  });

  const reg = await page.evaluate(() => window.prfSpike.register());
  check('register: PRF enabled on the new passkey', reg.prfEnabled, reg);

  const a1 = await page.evaluate(([id, s]) => window.prfSpike.evaluate(id, s), [reg.credentialId, SALT]);
  const a2 = await page.evaluate(([id, s]) => window.prfSpike.evaluate(id, s), [reg.credentialId, SALT]);
  const b = await page.evaluate(([id, s]) => window.prfSpike.evaluate(id, s), [reg.credentialId, OTHER_SALT]);
  const both = await page.evaluate(
    ([id, s1, s2]) => window.prfSpike.evaluate(id, s1, s2),
    [reg.credentialId, SALT, OTHER_SALT],
  );

  check('prf: output is 32 bytes', a1.first?.length === 64, a1.first);
  check('prf: same salt twice gives the same output', a1.first !== null && a1.first === a2.first);
  check('prf: different salt gives a different output', b.first !== null && b.first !== a1.first);
  check(
    'prf: first/second in one assertion match the separate reads',
    both.first === a1.first && both.second === b.first,
  );

  // Delete the passkey from the authenticator; the PRF secret must be gone.
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  check('authenticator holds exactly one credential', credentials.length === 1);
  await cdp.send('WebAuthn.removeCredential', {
    authenticatorId,
    credentialId: credentials[0].credentialId,
  });
  // A get() with no matching credential never resolves on its own; bound it.
  const afterDelete = await page.evaluate(
    ([id, s]) =>
      Promise.race([
        window.prfSpike.evaluate(id, s).then((r) => ({ ok: true, r })),
        new Promise((resolve) => setTimeout(() => resolve({ ok: false, reason: 'timeout' }), 3000)),
      ]).catch((e) => ({ ok: false, reason: e.name })),
    [reg.credentialId, SALT],
  );
  check('deleted passkey: assertion no longer yields a PRF output', afterDelete.ok === false, afterDelete);

  // Register a replacement passkey, as a user would after recovery.
  const reg2 = await page.evaluate(() => window.prfSpike.register());
  const n1 = await page.evaluate(([id, s]) => window.prfSpike.evaluate(id, s), [reg2.credentialId, SALT]);
  const n2 = await page.evaluate(([id, s]) => window.prfSpike.evaluate(id, s), [reg2.credentialId, SALT]);
  check('replacement passkey: PRF enabled', reg2.prfEnabled);
  check('replacement passkey: same salt twice gives the same output', n1.first !== null && n1.first === n2.first);
  check('replacement passkey: output differs from the deleted one', n1.first !== a1.first);

  const browserVersion = browser.version();
  result = {
    ok: checks.every((c) => c.ok),
    browser: `chromium ${browserVersion}`,
    origin,
    salt: SALT,
    prfHex: a1.first,
    newPrfHex: n1.first,
    checks,
  };
} finally {
  await browser.close();
  server.close();
}

const json = JSON.stringify(result, null, 2);
console.log(json);
if (outFile) await writeFile(outFile, json + '\n');
process.exit(result.ok ? 0 : 1);
