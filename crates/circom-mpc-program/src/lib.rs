//! The compiled circuit representation: `Program` (a slot-machine bytecode program plus its side
//! tables), `GadgetKind` (which gadget a gadget site runs), and the on-disk format
//! (`Program::write`/`Program::read`). No dependency on the compiler or the VM - a downstream
//! crate that only needs to load and inspect a compiled program can depend on this crate alone.

mod field;
mod gadget;
mod index;
mod inputs;
mod poseidon2;
mod program;
mod serialize;

pub use field::CircomField;
pub use gadget::{GadgetKind, Poseidon2Width};
pub use index::{BatchIdx, InputIdx, ResultSlot, RoundIdx, Slot};
pub use inputs::{InputValue, InputValues};
pub use poseidon2::{Poseidon2RoundConstants, poseidon2_partial_rounds};
pub use program::{
    Bank, BatchKind, GadgetBatch, InputBinding, InputSignal, Instruction, Opcode,
    POSEIDON2_SUPPORTED_WIDTHS, PrecomputedBatch, Program, ProgramParts, ProgramStatistics,
    ResultTarget, RoundEntry, SiteInput, SlotCounts, WitnessSource,
};
pub use serialize::ProgramReadLimits;

/// The field used by [`Program`] and the compiler's convenience API when none is specified.
/// TODO: Decide, do we want bn254 or bls12-381 as the default field?
pub type DefaultField = ark_bn254::Fr;
