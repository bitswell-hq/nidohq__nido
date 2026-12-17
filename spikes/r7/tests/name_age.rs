use spike_r7_stark_name_age::{
    output_ints, prove, tag, verify, word, Holding, Registry, Statement,
};

const DAY: u32 = 86_400;
const NOW: u32 = 1_797_480_000; // 2026-12-17
const CUTOFF: u32 = NOW - 365 * DAY;
const DEPTH: u8 = 10;

fn holding(registered_at: u32) -> Holding {
    Holding {
        secret: word([0xdead, 0xbeef, 42, 7]),
        name: word([0x77696c6c, 0x656d, 0, 0]), // "willem"
        registered_at,
        index: 613,
    }
}

fn statement(reg: &Registry, scope: u64) -> Statement {
    Statement {
        scope: word([scope, 0, 0, 0]),
        root: reg.root(),
        cutoff: CUTOFF,
        depth: DEPTH,
    }
}

#[test]
fn old_name_proves_and_verifies() {
    let h = holding(CUTOFF - 30 * DAY);
    let reg = Registry::build(DEPTH, std::slice::from_ref(&h));
    let st = statement(&reg, 1);
    let (out, proof) = prove(&st, &reg, &h).unwrap();
    let t = tag(h.secret, st.scope);
    assert_eq!(&output_ints(&out)[..4], &word_ints(t));
    assert!(verify(&st, t, &proof));
}

fn word_ints(w: miden_vm::Word) -> [u64; 4] {
    w.into_elements().map(|f| f.as_canonical_u64())
}

#[test]
fn young_name_cannot_prove() {
    let h = holding(CUTOFF + DAY);
    let reg = Registry::build(DEPTH, std::slice::from_ref(&h));
    assert!(prove(&statement(&reg, 1), &reg, &h).is_err());
}

#[test]
fn someone_without_the_secret_cannot_prove() {
    let h = holding(CUTOFF - 30 * DAY);
    let reg = Registry::build(DEPTH, std::slice::from_ref(&h));
    let thief = Holding {
        secret: word([1, 2, 3, 4]),
        ..h
    };
    assert!(prove(&statement(&reg, 1), &reg, &thief).is_err());
}

#[test]
fn lying_about_the_date_cannot_prove() {
    // The record says recent; the holder claims an old date. The leaf no
    // longer matches the tree.
    let real = holding(CUTOFF + DAY);
    let reg = Registry::build(DEPTH, std::slice::from_ref(&real));
    let lie = Holding {
        registered_at: CUTOFF - 30 * DAY,
        ..real
    };
    assert!(prove(&statement(&reg, 1), &reg, &lie).is_err());
}

#[test]
fn proof_does_not_transfer_to_another_scope_or_tag() {
    let h = holding(CUTOFF - 30 * DAY);
    let reg = Registry::build(DEPTH, std::slice::from_ref(&h));
    let st1 = statement(&reg, 1);
    let st2 = statement(&reg, 2);
    let (_, proof) = prove(&st1, &reg, &h).unwrap();
    let t1 = tag(h.secret, st1.scope);
    let t2 = tag(h.secret, st2.scope);
    assert_ne!(t1, t2, "tags differ per verifier");
    assert!(!verify(&st2, t1, &proof));
    assert!(!verify(&st1, t2, &proof));
    // Against another registry root.
    let other = Registry::build(DEPTH, &[]);
    assert!(!verify(&statement(&other, 1), t1, &proof));
}

#[test]
fn tampered_proof_bytes_fail() {
    use miden_vm::ExecutionProof;
    let h = holding(CUTOFF - 30 * DAY);
    let reg = Registry::build(DEPTH, std::slice::from_ref(&h));
    let st = statement(&reg, 1);
    let (_, proof) = prove(&st, &reg, &h).unwrap();
    let t = tag(h.secret, st.scope);
    let bytes = proof.to_bytes();
    let mut rejected = 0;
    for pos in [bytes.len() / 4, bytes.len() / 2, bytes.len() - 40] {
        let mut b = bytes.clone();
        b[pos] ^= 1;
        match ExecutionProof::read_from_bytes(&b) {
            Ok(p) if verify(&st, t, &p) => {}
            _ => rejected += 1,
        }
    }
    assert_eq!(rejected, 3);
}
