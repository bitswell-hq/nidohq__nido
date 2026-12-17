# Sign in with Nido: app data key extension (draft)

Status: draft from spike R4. Reference code: `spikes/r4/src/lib.rs`.

An app that signs users in with Nido may ask for an **app data key**: a
256-bit key that is stable for this user at this app, different at every
other app, and recoverable whenever the user's Nido account is. The app
encrypts user data in its browser client and stores only ciphertext.

## Guarantee, and its limit

- The app's server, database and backups hold ciphertext only. A breach of
  them reveals no note contents.
- Two apps cannot read each other's data: their keys are independent HKDF
  outputs.
- The key is not a function of the passkey. It comes from the root key, so
  losing a passkey and recovering keeps every app's data.
- **Limit:** the app's own front-end code holds the key while the user is
  signed in. A malicious or compromised app front end can exfiltrate it. The
  extension protects user data from the app's storage, not from the app's
  code. The stronger variant (Nido-origin vault, below) closes this.

## Derivation (on the user's device, Nido origin)

The Nido sign-in page has the root key after the passkey unlocks it (Key
custody). It derives:

```
app_key = HKDF-SHA256-Expand(PRK = root_key,
            info = "nido/app-data-key/v1"
                   ‖ u16(len(issuer)) ‖ issuer
                   ‖ u16(len(client_id)) ‖ client_id
                   ‖ u32(generation),
            L = 32)
```

`generation` starts at 0. The user bumps it per app to cut that app off from
data encrypted under earlier generations. The current generation per app is
user state, stored next to the wrapped root key.

Nido's server never sees the root key or any app key.

## Discovery

The provider metadata adds:

```json
"nido_app_data_key_supported": true,
"nido_app_data_key_kems_supported": ["X-Wing"]
```

## Authorization request

The app's browser client makes a fresh X-Wing keypair per sign-in and adds:

| Parameter | Value |
|---|---|
| `scope` | includes `nido:app_data_key` |
| `nido_app_key_epk` | base64url X-Wing public key (1,216 bytes, 1,622 chars) |
| `response_mode` | `fragment` (required when `nido:app_data_key` is asked for) |
| `nonce` | required |

The consent screen names the app and says that it will be able to store data
only the user can read.

## Authorization response

In the fragment, next to `code` and `state`:

| Parameter | Value |
|---|---|
| `nido_app_key` | base64url of `enc (1,120 B) ‖ ciphertext (48 B)` |
| `nido_app_key_gen` | the generation, decimal |

`nido_app_key` is HPKE base mode, single shot, suite X-Wing / HKDF-SHA256 /
ChaCha20-Poly1305:

- `info` = `"nido/oidc-app-data-key/v1"`
- `aad` = `u16-len ‖ issuer ‖ u16-len ‖ client_id ‖ u16-len ‖ sub ‖ u16-len ‖ nonce ‖ u32(generation)`
- plaintext = the 32-byte app key

Because it travels in the fragment, it reaches the browser client and never
the app's redirect endpoint on the server, the token endpoint or server logs.
Because it is sealed to the client's ephemeral key, browser history and
extensions that read URLs see only ciphertext. Binding `nonce` and `sub`
means a sealed key cannot be replayed into another sign-in or another user's
session.

The ID token carries `nido_app_key_gen` so the app's server knows which
generation its stored ciphertext needs, without seeing the key.

## Client obligations

- Check `nonce` in the ID token as usual; open `nido_app_key` with the same
  `nonce` and the ID token's `sub`.
- Keep the app key in memory (or a non-extractable WebCrypto key) only; drop
  the ephemeral private key after opening.
- Put the user id and record id in each record's AAD (Demo Notes:
  `"demo-notes/note/v1" ‖ len ‖ sub ‖ len ‖ note_id`), so the server cannot
  swap rows.

## Stronger variant: Nido-origin vault

Instead of handing the key out, Nido serves a small vault page in an iframe
on its own origin. The app posts plaintext in and gets ciphertext back (and
the reverse). The key never enters the app's JavaScript, so a compromised
app front end can read what the user opens in that session but cannot take
the key away. Costs: an iframe on every page that decrypts, third-party
storage partitioning in browsers, and a Nido origin in the app's critical
path.

## Open questions

- Pairwise `sub` per app (recommended, so apps cannot correlate users).
- Whether apps may ask for more than one key (`nido:app_data_key:<purpose>`),
  or derive their own subkeys from the one key (simpler; the spike assumes
  this).
- Native apps: the fragment rule maps to the app's custom-scheme or
  universal-link redirect, which the OS delivers to the app only.
