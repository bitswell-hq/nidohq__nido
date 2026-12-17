//! Spike R7: prove "I hold a Nido name registered more than a year ago"
//! without saying which, with a hash-only STARK (Miden VM, Poseidon2, FRI;
//! no elliptic curves anywhere, no SNARK wrapper).
//!
//! Mock registry: every name is a leaf of a Poseidon2 Merkle tree whose root
//! is public (a contract would publish it). A leaf commits to
//!
//! ```text
//! leaf  = H(NAME, H(DATE, OWNER))      DATE  = [registered_at; 4]
//! OWNER = H(SECRET, 0)                 (the holder's secret, never revealed)
//! ```
//!
//! The program takes public inputs `SCOPE` (who is asking: a verifier's
//! domain and nonce), the registry `ROOT` and a `CUTOFF` date, and private
//! advice `SECRET`, `NAME`, `registered_at` and the leaf index. It checks
//!
//! - `registered_at <= CUTOFF` (u32 comparison),
//! - the recomputed leaf is in the tree at that index (`mtree_get`),
//!
//! and outputs `TAG = H(SECRET, SCOPE)`: a per-verifier pseudonym, so the
//! same verifier sees the same holder twice as the same tag (no proof
//! sharing, no double claims) while two verifiers cannot link their tags.
//!
//! **Not zero-knowledge.** Miden VM 0.36 proofs do not randomise the trace
//! or salt the commitments, so a proof can leak information about the
//! private inputs. See `reports/r7.md`.

use miden_core::Felt;
use miden_vm::{
    advice::{AdviceInputs, AdviceStack},
    crypto::{
        hash::Poseidon2,
        merkle::{MerkleStore, MerkleTree, NodeIndex},
    },
    Assembler, DefaultHost, ExecutionClaim, ExecutionOptions, ExecutionProof, FastProcessor,
    Program, ProgramInfo, Prover, StackInputs, StackOutputs, Verifier, Word,
};

/// The statement, in Miden assembly. Stack comments are top first; each
/// capital name is one word (4 field elements).
pub const PROGRAM: &str = "
begin
    # [SCOPE, ROOT, CUTW]                       public inputs
    padw adv_loadw                              # [SECRET, SCOPE, ROOT, CUTW]
    dupw movupw.2                               # [SCOPE, SECRET, SECRET, ROOT, CUTW]
    hmerge                                      # [TAG, SECRET, ROOT, CUTW]
    movdnw.3                                    # [SECRET, ROOT, CUTW, TAG]
    padw hmerge                                 # [OWNER, ROOT, CUTW, TAG]
    adv_push                                    # [reg, OWNER, ROOT, CUTW, TAG]
    dup dup.10                                  # [cutoff, reg, reg, OWNER, ROOT, CUTW, TAG]
    u32assert2 u32lte assert                    # [reg, OWNER, ROOT, CUTW, TAG]
    dup dup dup                                 # [DATE, OWNER, ROOT, CUTW, TAG]
    hmerge                                      # [DO, ROOT, CUTW, TAG]
    padw adv_loadw                              # [NAME, DO, ROOT, CUTW, TAG]
    hmerge                                      # [LEAF, ROOT, CUTW, TAG]
    swapw                                       # [ROOT, LEAF, CUTW, TAG]
    adv_push push.DEPTH                         # [d, i, ROOT, LEAF, CUTW, TAG]
    mtree_get                                   # [V, ROOT, LEAF, CUTW, TAG]
    movupw.2 assert_eqw                         # [ROOT, CUTW, TAG]
    dropw dropw                                 # [TAG]
end
";

pub fn felt(v: u64) -> Felt {
    Felt::new(v).expect("canonical field element")
}

pub fn word(v: [u64; 4]) -> Word {
    Word::new(v.map(felt))
}

/// `hmerge` with `top` the word on top of the stack and `below` the word
/// under it. Calibrated against the VM by `tests::hmerge_matches_vm`.
pub fn hmerge(top: Word, below: Word) -> Word {
    Poseidon2::merge(&[top, below])
}

/// Advice-stack order (top first) that makes `padw adv_loadw` leave `w` on
/// the stack as the word `w`. Calibrated by `tests::adv_loadw_matches_vm`.
pub fn advice_word(w: Word) -> [Felt; 4] {
    w.into_elements()
}

pub fn owner(secret: Word) -> Word {
    hmerge(Word::default(), secret)
}

pub fn leaf(name: Word, registered_at: u32, owner: Word) -> Word {
    let date = word([registered_at as u64; 4]);
    let d_o = hmerge(date, owner);
    hmerge(name, d_o)
}

pub fn tag(secret: Word, scope: Word) -> Word {
    hmerge(scope, secret)
}

/// The holder's private data.
#[derive(Clone)]
pub struct Holding {
    pub secret: Word,
    pub name: Word,
    pub registered_at: u32,
    pub index: u64,
}

/// A mock registry of `2^depth` names. Leaves other than the ones set are
/// filler records with random-looking content.
pub struct Registry {
    pub depth: u8,
    pub tree: MerkleTree,
}

impl Registry {
    /// Build a registry of `2^depth` leaves; `holdings` are placed at their
    /// indices, every other leaf is a filler derived from its index.
    pub fn build(depth: u8, holdings: &[Holding]) -> Self {
        let n = 1u64 << depth;
        let mut leaves: Vec<Word> = (0..n)
            .map(|i| {
                let filler_secret = word([i, 1, 2, 3]);
                leaf(word([i, 7, 7, 7]), 1_700_000_000, owner(filler_secret))
            })
            .collect();
        for h in holdings {
            leaves[h.index as usize] = leaf(h.name, h.registered_at, owner(h.secret));
        }
        Registry {
            depth,
            tree: MerkleTree::new(leaves).expect("power of two"),
        }
    }

    pub fn root(&self) -> Word {
        self.tree.root()
    }

    /// The Merkle store the prover needs: just the holder's path, so the
    /// prover does not need the whole tree.
    pub fn store_for(&self, index: u64) -> MerkleStore {
        let path = self
            .tree
            .get_path(NodeIndex::new(self.depth, index).expect("index in range"))
            .expect("path");
        let mut store = MerkleStore::default();
        store
            .add_merkle_path(
                index,
                self.tree
                    .get_node(NodeIndex::new(self.depth, index).unwrap())
                    .unwrap(),
                path,
            )
            .expect("path fits");
        store
    }
}

/// Public statement.
#[derive(Clone)]
pub struct Statement {
    pub scope: Word,
    pub root: Word,
    pub cutoff: u32,
    pub depth: u8,
}

impl Statement {
    pub fn program(&self) -> Program {
        let src = PROGRAM.replace("DEPTH", &self.depth.to_string());
        Assembler::default()
            .assemble_program("name_age", &src)
            .expect("assembles")
            .unwrap_program()
    }

    pub fn stack_inputs(&self) -> StackInputs {
        let mut v = Vec::with_capacity(12);
        v.extend_from_slice(&self.scope.into_elements());
        v.extend_from_slice(&self.root.into_elements());
        v.extend_from_slice(&[felt(self.cutoff as u64); 4]);
        StackInputs::new(&v).expect("12 inputs")
    }
}

#[derive(Debug)]
pub enum Error {
    Execution(String),
    Proving(String),
}

/// Run and prove. Returns the tag (stack outputs) and the proof.
pub fn prove(
    st: &Statement,
    registry: &Registry,
    h: &Holding,
) -> Result<(StackOutputs, ExecutionProof), Error> {
    let program = st.program();
    let mut adv = Vec::new();
    adv.extend_from_slice(&advice_word(h.secret));
    adv.push(felt(h.registered_at as u64));
    adv.extend_from_slice(&advice_word(h.name));
    adv.push(felt(h.index));
    let advice = AdviceInputs::default()
        .with_stack(
            AdviceStack::try_from_values(adv.iter().map(|f| f.as_canonical_u64())).expect("advice"),
        )
        .with_merkle_store(registry.store_for(h.index));
    let mut host = DefaultHost::default();
    let witness =
        FastProcessor::new_with_options(st.stack_inputs(), advice, ExecutionOptions::default())
            .map_err(|e| Error::Execution(format!("{e:?}")))?
            .execute_for_proving_sync(&program, &mut host)
            .map_err(|e| Error::Execution(format!("{e}")))?;
    let outputs = *witness.claim().stack_outputs();
    let proof = Prover::new()
        .prove(witness)
        .map_err(|e| Error::Proving(format!("{e}")))?;
    Ok((outputs, proof))
}

/// Stack outputs as integers, top first.
pub fn output_ints(o: &StackOutputs) -> Vec<u64> {
    o.get_num_elements(16)
        .iter()
        .map(|f| f.as_canonical_u64())
        .collect()
}

/// Verify a proof for a statement and an expected tag. Returns the
/// conjectured security level in bits on success.
pub fn verify_with_security(st: &Statement, tag: Word, proof: &ExecutionProof) -> Option<u32> {
    let mut out = tag.into_elements().to_vec();
    out.resize(16, Felt::default());
    let claim = ExecutionClaim::from_program_info(
        ProgramInfo::from(st.program()),
        st.stack_inputs(),
        StackOutputs::new(&out).expect("16 outputs"),
    );
    match Verifier::new().verify(&claim, proof) {
        Ok(o) if o.is_complete() => Some(o.vm_security_parameters().conjectured_security_level()),
        _ => None,
    }
}

pub fn verify(st: &Statement, tag: Word, proof: &ExecutionProof) -> bool {
    verify_with_security(st, tag, proof).is_some()
}
