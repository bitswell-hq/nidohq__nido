// Nido's own pages: sign in and consent, the account's app list, and
// creating an account. Server-rendered HTML with a few lines of script that
// call WebAuthn through the browser's JSON helpers.

export function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

const STYLE = `
:root{--ink:#1f1a17;--muted:#6b625c;--line:#e7dfd8;--bg:#faf6f2;--card:#fff;--accent:#b4532a;--accent-ink:#fff}
*{box-sizing:border-box}body{margin:0;font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--ink);background:var(--bg)}
.banner{background:#7a1d1d;color:#fff;text-align:center;font:600 13px/1.4 ui-monospace,monospace;padding:6px 12px;letter-spacing:.02em}
main{max-width:440px;margin:48px auto;padding:0 16px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:20px;margin-bottom:20px}
.brand .mark{width:30px;height:30px;border-radius:9px;background:var(--accent);display:grid;place-items:center;color:#fff;font-size:17px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:24px;box-shadow:0 1px 2px rgba(0,0,0,.04)}
h1{font-size:21px;margin:0 0 6px}p{margin:0 0 14px;color:var(--muted)}
button{font:inherit;font-weight:600;border:0;border-radius:11px;padding:12px 16px;width:100%;cursor:pointer;background:var(--accent);color:var(--accent-ink)}
button.secondary{background:#efe7e0;color:var(--ink)}button.small{width:auto;padding:7px 12px;font-size:14px}
ul.gets{list-style:none;padding:0;margin:0 0 16px}ul.gets li{padding:10px 0;border-top:1px solid var(--line)}ul.gets li:first-child{border-top:0}
.choice{display:flex;gap:10px;align-items:flex-start;border:1px solid var(--line);border-radius:12px;padding:12px;margin:0 0 10px;cursor:pointer}
.choice:has(input:checked){border-color:var(--accent);background:#fdf3ee}.choice input{margin-top:4px}
.addr{font:14px ui-monospace,monospace;color:var(--ink);word-break:break-all}.hint{font-size:13px;color:var(--muted)}
.err{color:#9b1c1c;margin-top:12px;min-height:1em}.hidden{display:none}
table{width:100%;border-collapse:collapse}td{padding:10px 4px;border-top:1px solid var(--line);vertical-align:top}
.status-active{color:#166534;font-weight:600}.status-revoked{color:#9b1c1c;font-weight:600}
label.field{display:block;font-weight:600;margin:0 0 6px}input[type=text],textarea{width:100%;font:inherit;padding:10px;border:1px solid var(--line);border-radius:10px;margin-bottom:14px}
textarea{font:12px ui-monospace,monospace;height:90px}
`;

const SCRIPT = `
async function post(path, body) {
  const r = await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body ?? {}) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error_description || j.error || ('HTTP ' + r.status));
  return j;
}
async function passkeyAssertion() {
  const { challenge_id, options } = await post('/passkey/options');
  const cred = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
  return { challenge_id, response: cred.toJSON() };
}
function showError(e) { document.getElementById('error').textContent = e.message || String(e); }
`;

export function layout(title: string, body: string, testStandIns: boolean, script = ""): string {
  const banner = testStandIns
    ? `<div class="banner" id="test-banner">TEST KEYS: ID tokens signed with a labelled test key, grants checked by a mock. Not for real accounts.</div>`
    : "";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title><style>${STYLE}</style></head><body>${banner}<main>
<div class="brand"><span class="mark">N</span>Nido</div>${body}</main>
<script>${SCRIPT}${script}</script></body></html>`;
}

export function signInPage(opts: { requestId: string; clientName: string; testStandIns: boolean }): string {
  const app = esc(opts.clientName);
  const body = `
<div class="card" id="signin">
  <h1>Sign in to ${app}</h1>
  <p>Use your Nido passkey. ${app} will not see your passkey or your Nido name unless you choose to share it.</p>
  <button id="signin-passkey">Continue with passkey</button>
  <div class="err" id="error"></div>
</div>
<div class="card hidden" id="consent">
  <h1>${app} will get</h1>
  <ul class="gets">
    <li><strong>A private user id</strong><div class="hint">Made for ${app} only. Other apps get a different one, so they can't match you up.</div></li>
    <li><strong>An email address</strong><div class="hint">Mail to it arrives sealed in your Nido inbox.</div></li>
  </ul>
  <label class="choice"><input type="radio" name="share" value="hidden" id="share-hidden" checked>
    <span><strong>Hide my email</strong><br><span class="addr" id="alias-preview"></span><br><span class="hint">A new alias for ${app} only. Turn it off any time.</span></span></label>
  <label class="choice"><input type="radio" name="share" value="name" id="share-name">
    <span><strong>Share my name address</strong><br><span class="addr" id="name-address"></span></span></label>
  <button id="consent-continue">Continue</button>
  <div class="hint" style="margin-top:10px">You can stop ${app} at any time from your Nido account.</div>
  <div class="err" id="error2"></div>
</div>`;
  const script = `
const rid = ${JSON.stringify(opts.requestId)};
document.getElementById('signin-passkey').onclick = async () => {
  try {
    const a = await passkeyAssertion();
    const r = await post('/authorize/passkey', { request_id: rid, ...a });
    document.getElementById('alias-preview').textContent = r.alias_preview;
    document.getElementById('name-address').textContent = r.name_address;
    if (r.existing_email) {
      document.getElementById('alias-preview').textContent = r.existing_email + ' (already shared)';
    }
    document.getElementById('signin').classList.add('hidden');
    document.getElementById('consent').classList.remove('hidden');
  } catch (e) { showError(e); }
};
document.getElementById('consent-continue').onclick = async () => {
  try {
    const share = document.querySelector('input[name=share]:checked').value;
    const r = await post('/authorize/consent', { request_id: rid, share });
    location.href = r.redirect_to;
  } catch (e) { document.getElementById('error2').textContent = e.message; }
};`;
  return layout(`Sign in to ${opts.clientName} with Nido`, body, opts.testStandIns, script);
}

export function accountPage(testStandIns: boolean): string {
  const body = `
<div class="card" id="account-signin">
  <h1>Your Nido account</h1>
  <p>See which apps you signed into with Nido, and stop any of them.</p>
  <button id="account-passkey">Sign in with passkey</button>
  <div class="err" id="error"></div>
</div>
<div class="card hidden" id="apps">
  <h1>Apps using Sign in with Nido</h1>
  <p id="account-name"></p>
  <table id="app-list"></table>
</div>`;
  const script = `
async function load() {
  const r = await fetch('/account/apps');
  if (!r.ok) return false;
  const { name, apps } = await r.json();
  document.getElementById('account-name').textContent = 'Signed in as ' + name;
  const t = document.getElementById('app-list');
  t.innerHTML = '';
  for (const a of apps) {
    const tr = document.createElement('tr');
    tr.dataset.grant = a.grant_id;
    tr.innerHTML = '<td><strong></strong><div class="addr"></div></td><td class="status-' + a.status + '">' + a.status + '</td><td></td>';
    tr.querySelector('strong').textContent = a.client_name;
    tr.querySelector('.addr').textContent = a.email;
    if (a.status === 'active') {
      const b = document.createElement('button');
      b.className = 'small secondary revoke';
      b.textContent = 'Stop using Nido';
      b.onclick = async () => { await post('/account/apps/' + a.grant_id + '/revoke'); load(); };
      tr.lastChild.appendChild(b);
    }
    t.appendChild(tr);
  }
  document.getElementById('account-signin').classList.add('hidden');
  document.getElementById('apps').classList.remove('hidden');
  return true;
}
document.getElementById('account-passkey').onclick = async () => {
  try { await post('/account/login', await passkeyAssertion()); await load(); } catch (e) { showError(e); }
};
load();`;
  return layout("Your Nido account", body, testStandIns, script);
}

export function registerPage(testStandIns: boolean, mailDomain: string): string {
  const body = `
<div class="card">
  <h1>Create a Nido account</h1>
  <p>Pick a name and make a passkey. Your name address will be name@${esc(mailDomain)}.</p>
  <label class="field" for="name">Name</label><input type="text" id="name" autocomplete="username">
  <label class="field" for="pool">Alias keys from your Nido inbox</label>
  <textarea id="pool" placeholder='{"version":1,...}'></textarea>
  <button id="register">Create passkey</button>
  <div class="err" id="error"></div>
  <div class="hint hidden" id="registered"></div>
</div>`;
  const script = `
document.getElementById('register').onclick = async () => {
  try {
    const name = document.getElementById('name').value.trim().toLowerCase();
    const pool = JSON.parse(document.getElementById('pool').value);
    const { challenge_id, options } = await post('/register/options', { name });
    const cred = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) });
    const r = await post('/register/verify', { challenge_id, response: cred.toJSON(), pool });
    const done = document.getElementById('registered');
    done.textContent = 'Account ready: ' + r.name_address;
    done.classList.remove('hidden');
  } catch (e) { showError(e); }
};`;
  return layout("Create a Nido account", body, testStandIns, script);
}

export function errorPage(message: string, testStandIns: boolean): string {
  return layout("Nido", `<div class="card"><h1>Something is wrong with this sign-in</h1><p>${esc(message)}</p></div>`, testStandIns);
}
