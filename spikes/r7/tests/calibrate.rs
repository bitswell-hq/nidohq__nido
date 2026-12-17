//! Pin the two VM conventions the Rust side mirrors: which word order
//! `adv_loadw` produces, and which argument order `hmerge` hashes in.

use miden_vm::{
    advice::{AdviceInputs, AdviceStack},
    crypto::hash::Poseidon2,
    Assembler, DefaultHost, ExecutionOptions, FastProcessor, StackInputs,
};
use spike_r7_stark_name_age::{advice_word, felt, hmerge, output_ints, word};

fn run(src: &str, inputs: &[u64], advice: &[u64]) -> Vec<u64> {
    let program = Assembler::default()
        .assemble_program("t", src)
        .unwrap()
        .unwrap_program();
    let inputs: Vec<_> = inputs.iter().map(|v| felt(*v)).collect();
    let adv = AdviceInputs::default()
        .with_stack(AdviceStack::try_from_values(advice.iter().copied()).unwrap());
    let w = FastProcessor::new_with_options(
        StackInputs::new(&inputs).unwrap(),
        adv,
        ExecutionOptions::default(),
    )
    .unwrap()
    .execute_for_proving_sync(&program, &mut DefaultHost::default())
    .unwrap();
    output_ints(w.claim().stack_outputs())
}

#[test]
fn adv_loadw_matches_vm() {
    let w = word([11, 22, 33, 44]);
    let adv: Vec<u64> = advice_word(w)
        .iter()
        .map(|f| f.as_canonical_u64())
        .collect();
    let out = run("begin padw adv_loadw swapw dropw end", &[], &adv);
    println!("adv {adv:?} -> stack top-first {:?}", &out[..4]);
    assert_eq!(&out[..4], &[11, 22, 33, 44]);
}

#[test]
fn hmerge_matches_vm() {
    // Stack inputs top-first: A then B, so A is the top word.
    let a = word([1, 2, 3, 4]);
    let b = word([5, 6, 7, 8]);
    let out = run("begin hmerge end", &[1, 2, 3, 4, 5, 6, 7, 8], &[]);
    let got = word([out[0], out[1], out[2], out[3]]);
    println!(
        "vm {got:?}\n merge[a,b] {:?}\n merge[b,a] {:?}",
        Poseidon2::merge(&[a, b]),
        Poseidon2::merge(&[b, a])
    );
    assert_eq!(got, hmerge(a, b));
}
