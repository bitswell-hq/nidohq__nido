use r15_harness::{call_wasm, prove_fib, verify_native, wasm, HashKind};
use r15_stark_verifier::stark::Level;

const LVL: Level = Level::B100Blowup8;
const LEVEL: u32 = 3; // the same preset, as the contract takes it

fn each_kind(f: impl Fn(HashKind)) {
    for kind in [HashKind::Poseidon2, HashKind::Sha256] {
        f(kind)
    }
}

#[test]
fn honest_proof_verifies_natively_and_in_the_contract() {
    each_kind(|kind| {
        let p = prove_fib(kind, LVL, 0, 1, 10);
        assert!(verify_native(kind, LVL, &p.bytes, 0, 1, p.x));
        let m = call_wasm(&wasm(), kind, &p.bytes, LEVEL, 0, 1, p.x);
        assert_eq!(m.accepted, Ok(true), "{kind:?}: {}", m.budget);
    })
}

#[test]
fn wrong_public_value_is_rejected() {
    each_kind(|kind| {
        let p = prove_fib(kind, LVL, 0, 1, 10);
        let x = p.x.wrapping_add(1);
        assert!(!verify_native(kind, LVL, &p.bytes, 0, 1, x));
        assert_ne!(
            call_wasm(&wasm(), kind, &p.bytes, LEVEL, 0, 1, x).accepted,
            Ok(true)
        );
    })
}

#[test]
fn proof_for_another_level_is_rejected() {
    each_kind(|kind| {
        let p = prove_fib(kind, LVL, 0, 1, 10);
        assert_ne!(
            call_wasm(&wasm(), kind, &p.bytes, 1, 0, 1, p.x).accepted,
            Ok(true)
        );
    })
}

#[test]
fn proof_for_the_other_hash_is_rejected() {
    let p = prove_fib(HashKind::Poseidon2, LVL, 0, 1, 10);
    let m = call_wasm(&wasm(), HashKind::Sha256, &p.bytes, LEVEL, 0, 1, p.x);
    assert_ne!(m.accepted, Ok(true));
}

#[test]
fn tampered_proof_is_rejected() {
    let w = wasm();
    each_kind(|kind| {
        let p = prove_fib(kind, LVL, 0, 1, 10);
        for pos in [p.bytes.len() / 3, p.bytes.len() / 2, p.bytes.len() - 20] {
            let mut b = p.bytes.clone();
            b[pos] ^= 1;
            assert!(!verify_native(kind, LVL, &b, 0, 1, p.x));
            let m = call_wasm(&w, kind, &b, LEVEL, 0, 1, p.x);
            assert_ne!(m.accepted, Ok(true), "{kind:?} byte {pos}");
        }
    })
}
