//! Hand-built programs for the Shamir driver's unit tests: only the gadget batches and rounds the
//! budget counts, with no results and no inputs, so each test states exactly what it draws.

use ark_bn254::Fr;
use circom_mpc_program::{
    Bank, BatchIdx, BatchKind, GadgetBatch, GadgetKind, Instruction, Program, ProgramParts,
    RoundEntry, RoundIdx, SiteInput, Slot, SlotCounts, WitnessSource,
};

/// How many inputs one site of `kind` takes, as `Program::new` validates.
fn inputs_per_site(kind: BatchKind) -> usize {
    match kind {
        BatchKind::Gadget(GadgetKind::Poseidon2 { t }) | BatchKind::PrecomputedPoseidon2 { t } => {
            t.get()
        }
        BatchKind::Gadget(GadgetKind::Num2Bits { .. } | GadgetKind::IsZero)
        | BatchKind::IsZeroReveal => 1,
        BatchKind::Gadget(GadgetKind::AliasCheck) => 254,
        BatchKind::Gadget(GadgetKind::Reveal { n }) => n,
    }
}

/// A batch of `sites` sites of `kind` whose inputs all live in `bank`, requesting no results.
pub(super) fn batch(kind: BatchKind, sites: usize, bank: Bank) -> GadgetBatch {
    GadgetBatch {
        kind,
        sites,
        input_slots: vec![
            SiteInput {
                bank,
                slot: Slot::new(0),
            };
            sites * inputs_per_site(kind)
        ],
        result_requests: Vec::new(),
        result_offsets: vec![0; sites + 1],
        result_targets: Vec::new(),
    }
}

/// What the program executes: each entry of `gadgets` and `rounds` is one instruction, in order.
pub(super) enum Step {
    /// A run of `gadget_batches[index]`.
    Gadget(usize),
    /// A run of `rounds[index]`.
    Round(usize),
}

/// A program running `steps` over `gadget_batches` and rounds of the given operand counts.
pub(super) fn program(
    gadget_batches: Vec<GadgetBatch>,
    round_lengths: &[u32],
    steps: &[Step],
) -> Program<Fr> {
    let mut offset = 0;
    let rounds: Vec<_> = round_lengths
        .iter()
        .map(|&len| {
            let entry = RoundEntry {
                operand_start: offset,
                len,
                result_start: offset,
            };
            offset += len;
            entry
        })
        .collect();
    let slots_per_round = usize::try_from(offset).expect("a small round count fits in usize");
    let instructions = steps
        .iter()
        .map(|step| match *step {
            Step::Gadget(index) => Instruction::Gadget(BatchIdx::new(index_u32(index))),
            Step::Round(index) => Instruction::Reshare(RoundIdx::new(index_u32(index))),
        })
        .collect();
    Program::new(ProgramParts {
        instructions,
        constants: Vec::new(),
        input_domains: Vec::new(),
        inputs: Vec::new(),
        input_signals: Vec::new(),
        rounds,
        round_operands: vec![Slot::new(0); slots_per_round],
        round_results: vec![Slot::new(0); slots_per_round],
        gadget_batches,
        witness_sources: vec![WitnessSource::One],
        num_inputs: 0,
        slots: SlotCounts {
            public: 1,
            shared: 1,
            local: 1,
        },
        num_public_witness: 1,
    })
    .expect("the fixture program is well formed")
}

fn index_u32(index: usize) -> u32 {
    u32::try_from(index).expect("a small table index fits in u32")
}
