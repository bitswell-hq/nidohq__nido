//! The gateway's Rust functions as a plain WebAssembly module, with no
//! bindings generator: the Worker copies inputs into memory from
//! [`nib_alloc`], calls a function, and reads the result from
//! [`nib_out_ptr`] / [`nib_out_len`].
//!
//! Every function returns a status: 0 for success (the output is the
//! result), or a nonzero code (the output is a reason string):
//!
//! | Code | Meaning |
//! |------|---------|
//! | 1 | no such address (unknown, revoked or foreign: one answer) |
//! | 2 | message too large |
//! | 3 | not an RFC 5322 message |
//! | 4 | bad input from the Worker (a bug, not the sender's fault) |
//!
//! All cryptography stays in `nido-inbox-core`; JavaScript only moves bytes.

use std::cell::RefCell;

use nido_inbox_core::alias::{AliasAddress, Route};
use nido_inbox_core::gateway::{self, Rejection};
use nido_inbox_core::mailbox::{MailboxId, Token, TokenHash};
use nido_inbox_core::rng::rng_from_seed;
use nido_inbox_core::Error;

thread_local! {
    static OUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

const OK: u32 = 0;
const BAD_INPUT: u32 = 4;

fn set_out(bytes: Vec<u8>) {
    OUT.with(|o| *o.borrow_mut() = bytes);
}

fn rejection_code(r: Rejection) -> u32 {
    match r {
        Rejection::NoSuchAddress => 1,
        Rejection::TooLarge => 2,
        Rejection::NotMail => 3,
    }
}

fn reject(e: &Error) -> u32 {
    let r = Rejection::from_error(e);
    set_out(r.smtp_reason().as_bytes().to_vec());
    rejection_code(r)
}

fn bad_input(what: &str) -> u32 {
    set_out(format!("bad input: {what}").into_bytes());
    BAD_INPUT
}

/// # Safety
/// `ptr..ptr+len` must be memory this module handed out and the Worker filled.
unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(ptr, len)
    }
}

unsafe fn text<'a>(ptr: *const u8, len: usize) -> Option<&'a str> {
    std::str::from_utf8(bytes(ptr, len)).ok()
}

/// Reserve `len` bytes for the Worker to write an input into.
#[no_mangle]
pub extern "C" fn nib_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// Release memory from [`nib_alloc`].
///
/// # Safety
/// `ptr` and `len` must come from one [`nib_alloc`] call.
#[no_mangle]
pub unsafe extern "C" fn nib_free(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, 0, len.max(1)));
}

#[no_mangle]
pub extern "C" fn nib_out_ptr() -> *const u8 {
    OUT.with(|o| o.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn nib_out_len() -> usize {
    OUT.with(|o| o.borrow().len())
}

/// Normalise an envelope recipient on `domain`. Output: `local@domain`.
///
/// # Safety
/// Pointer arguments as for [`bytes`].
#[no_mangle]
pub unsafe extern "C" fn nib_parse_recipient(
    rcpt: *const u8,
    rcpt_len: usize,
    domain: *const u8,
    domain_len: usize,
) -> u32 {
    let (Some(rcpt), Some(domain)) = (text(rcpt, rcpt_len), text(domain, domain_len)) else {
        return bad_input("utf-8");
    };
    match AliasAddress::parse(rcpt, domain) {
        Ok(a) => {
            set_out(a.to_string().into_bytes());
            OK
        }
        Err(e) => reject(&e),
    }
}

/// Seal a raw message for `address` (already normalised) under `route` (the
/// routing table's JSON). `seed` is 32 fresh bytes from
/// `crypto.getRandomValues`. Output: the sealed envelope.
///
/// # Safety
/// Pointer arguments as for [`bytes`]; `seed` points at 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn nib_seal(
    address: *const u8,
    address_len: usize,
    domain: *const u8,
    domain_len: usize,
    route: *const u8,
    route_len: usize,
    raw: *const u8,
    raw_len: usize,
    seed: *const u8,
) -> u32 {
    let (Some(address), Some(domain)) = (text(address, address_len), text(domain, domain_len))
    else {
        return bad_input("utf-8");
    };
    let Ok(address) = AliasAddress::parse(address, domain) else {
        return reject(&Error::UnknownAlias);
    };
    let Ok(route) = serde_json::from_slice::<Route>(bytes(route, route_len)) else {
        return bad_input("route JSON");
    };
    let seed: [u8; 32] = bytes(seed, 32).try_into().expect("32 bytes");
    let mut rng = rng_from_seed(seed);
    match gateway::seal_for_route(&address, &route, bytes(raw, raw_len), &mut rng) {
        Ok(envelope) => {
            set_out(envelope);
            OK
        }
        Err(e) => reject(&e),
    }
}

/// The gateway's write token for a mailbox (hex id), from the gateway secret
/// (hex). Output: the token, hex.
///
/// # Safety
/// Pointer arguments as for [`bytes`].
#[no_mangle]
pub unsafe extern "C" fn nib_write_token(
    key_hex: *const u8,
    key_len: usize,
    mailbox_hex: *const u8,
    mailbox_len: usize,
) -> u32 {
    let (Some(key), Some(mailbox)) = (text(key_hex, key_len), text(mailbox_hex, mailbox_len))
    else {
        return bad_input("utf-8");
    };
    let (Ok(key), Ok(mailbox)) = (hex::decode(key.trim()), MailboxId::from_hex(mailbox)) else {
        return bad_input("hex");
    };
    if key.len() < 32 {
        return bad_input("gateway key shorter than 32 bytes");
    }
    set_out(
        gateway::mailbox_write_token(&key, &mailbox)
            .to_hex()
            .into_bytes(),
    );
    OK
}

/// SHA-256 of a hex token. Output: the hash, hex.
///
/// # Safety
/// Pointer arguments as for [`bytes`].
#[no_mangle]
pub unsafe extern "C" fn nib_token_hash(token_hex: *const u8, token_len: usize) -> u32 {
    let Some(token) = text(token_hex, token_len).and_then(|t| Token::from_hex(t).ok()) else {
        return bad_input("token");
    };
    set_out(token.hash().to_hex().into_bytes());
    OK
}

/// Constant-time check that a hex token hashes to a stored hex hash.
/// Returns 0 when it matches, 1 when it does not or either is malformed.
///
/// # Safety
/// Pointer arguments as for [`bytes`].
#[no_mangle]
pub unsafe extern "C" fn nib_token_matches(
    hash_hex: *const u8,
    hash_len: usize,
    token_hex: *const u8,
    token_len: usize,
) -> u32 {
    let hash = text(hash_hex, hash_len).and_then(|h| TokenHash::from_hex(h).ok());
    let token = text(token_hex, token_len).and_then(|t| Token::from_hex(t).ok());
    match (hash, token) {
        (Some(h), Some(t)) if h.matches(&t) => OK,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nido_inbox_core::alias::AliasStatus;
    use nido_inbox_core::seal::{HpkeSealer, MailSealer};

    fn out() -> Vec<u8> {
        OUT.with(|o| o.borrow().clone())
    }

    fn call_seal(address: &str, route: &str, raw: &[u8], seed: [u8; 32]) -> u32 {
        let d = "mail.nido.fyi";
        unsafe {
            nib_seal(
                address.as_ptr(),
                address.len(),
                d.as_ptr(),
                d.len(),
                route.as_ptr(),
                route.len(),
                raw.as_ptr(),
                raw.len(),
                seed.as_ptr(),
            )
        }
    }

    #[test]
    fn abi_round_trip() {
        let rcpt = "<Quiet-Otter-42@Mail.Nido.Fyi>";
        let d = "mail.nido.fyi";
        let code = unsafe { nib_parse_recipient(rcpt.as_ptr(), rcpt.len(), d.as_ptr(), d.len()) };
        assert_eq!(code, OK);
        assert_eq!(out(), b"quiet-otter-42@mail.nido.fyi");

        let pair = HpkeSealer::derive_keypair(&[4; 32]);
        let route = serde_json::to_string(&Route {
            mailbox_id: MailboxId::from_bytes([1; 32]),
            public_key: pair.public,
            status: AliasStatus::Active,
        })
        .unwrap();
        let raw = b"From: a@b.c\r\nSubject: s\r\n\r\nhello\r\n";
        assert_eq!(
            call_seal("quiet-otter-42@mail.nido.fyi", &route, raw, [9; 32]),
            OK
        );
        let env = out();
        let opened = HpkeSealer
            .open(&pair.secret, b"quiet-otter-42@mail.nido.fyi", &env)
            .unwrap();
        assert_eq!(opened, raw);

        let revoked = route.replace("active", "revoked");
        assert_eq!(
            call_seal("quiet-otter-42@mail.nido.fyi", &revoked, raw, [9; 32]),
            1
        );
        assert_eq!(out(), b"5.1.1 Address does not exist");
        assert_eq!(
            call_seal("quiet-otter-42@mail.nido.fyi", &route, b"nope", [9; 32]),
            3
        );
    }

    #[test]
    fn token_helpers() {
        let key = "11".repeat(32);
        let mb = MailboxId::from_bytes([2; 32]).to_hex();
        assert_eq!(
            unsafe { nib_write_token(key.as_ptr(), key.len(), mb.as_ptr(), mb.len()) },
            OK
        );
        let token = String::from_utf8(out()).unwrap();
        assert_eq!(unsafe { nib_token_hash(token.as_ptr(), token.len()) }, OK);
        let hash = String::from_utf8(out()).unwrap();
        assert_eq!(
            unsafe { nib_token_matches(hash.as_ptr(), hash.len(), token.as_ptr(), token.len()) },
            OK
        );
        let other = "22".repeat(32);
        assert_eq!(
            unsafe { nib_token_matches(hash.as_ptr(), hash.len(), other.as_ptr(), other.len()) },
            1
        );
        let short = "11".repeat(8);
        assert_eq!(
            unsafe { nib_write_token(short.as_ptr(), short.len(), mb.as_ptr(), mb.len()) },
            BAD_INPUT
        );
    }
}
