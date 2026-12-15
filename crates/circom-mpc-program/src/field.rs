//! [`CircomField`]: the prime fields a circuit can be compiled and run over.

use ark_ff::PrimeField;

use crate::{Poseidon2RoundConstants, Poseidon2Width};

/// A prime field circom can compile a circuit over, and the compiler and VM can run it in.
///
/// Implemented for each supported curve's scalar field. Everything the toolchain needs to know
/// about a field beyond its arithmetic lives here, so supporting a new curve is a new impl
/// rather than a change to the compiler or VM.
pub trait CircomField: PrimeField {
    /// circom's name for this field's prime, as its `--prime` flag spells it (e.g. `bn128`).
    const CIRCOM_PRIME: &'static str;

    /// The round constants of `Poseidon2(t)` over this field, which the VM's gadget computes with.
    /// The compiler substitutes a circuit's `Poseidon2` by name only and never checks its
    /// constants against these (README, "Gadget substitution").
    fn poseidon2_round_constants(t: Poseidon2Width) -> &'static Poseidon2RoundConstants<Self>;
}

// The fused masked `IsZero` reveal misclassifies a non-zero input with probability `1/|F|`; that
// tradeoff was reviewed for fields of at least 254 bits. Re-review it before adding a smaller one.
const _: () = assert!(
    <ark_bn254::Fr as PrimeField>::MODULUS_BIT_SIZE >= 254,
    "masked IsZero needs >= 254 bits"
);
const _: () = assert!(
    <ark_bls12_381::Fr as PrimeField>::MODULUS_BIT_SIZE >= 254,
    "masked IsZero needs >= 254 bits"
);

impl CircomField for ark_bn254::Fr {
    const CIRCOM_PRIME: &'static str = "bn128";

    fn poseidon2_round_constants(t: Poseidon2Width) -> &'static Poseidon2RoundConstants<Self> {
        crate::poseidon2::bn254(t)
    }
}

/// BLS12-381's scalar field. Its Poseidon2 is `@taceo/circom-lib`'s `Poseidon2Bls12381(t)`.
impl CircomField for ark_bls12_381::Fr {
    const CIRCOM_PRIME: &'static str = "bls12381";

    fn poseidon2_round_constants(t: Poseidon2Width) -> &'static Poseidon2RoundConstants<Self> {
        crate::poseidon2::bls12_381(t)
    }
}
