//! Shared test fixture loading: circuit/library paths and the `kats/<name>/input<i>.json` loader
//! used by `circom_ir.rs` and `tests/proving.rs`.
//!
//! Lives under `tests/common/mod.rs` (not `tests/common.rs`) so cargo does not also compile it as
//! its own (empty) integration test binary — only files directly under `tests/` get that
//! treatment.

// Each integration test binary compiles this module separately, so any binary using only part of
// it (e.g. `frontend.rs`, which needs the path helpers but not the input loader) would otherwise
// warn on the rest.
#![allow(dead_code)]

use std::fs::File;

use ark_ec::{
    pairing::Pairing,
    short_weierstrass::{Affine, Projective, SWCurveConfig},
};
use circom_mpc_vm::VmField;
use circom_types::traits::CircomArkworksPairingBridge;

/// What a test needs to know about a field beyond its arithmetic: its fixtures and its pairing.
/// Implemented for each supported scalar field, so choosing a field-specific fixture is a type
/// lookup rather than a string match.
pub trait TestField: VmField {
    /// The field's name, as test module names spell it.
    const NAME: &'static str;
    /// A circuit with `@taceo/circom-lib`'s Poseidon2 sites for this field. Each field has its own
    /// template, which asserts its field.
    const POSEIDON2_CIRCUIT: &'static str;
    /// The name of that Poseidon2 template.
    const POSEIDON2_TEMPLATE: &'static str;
    /// Where `scripts/gen-proving-artifacts.sh` writes this field's zkeys, relative to
    /// [`manifest_dir`].
    const PROVING_DIR: &'static str;

    /// The pairing's G1 curve.
    type G1: SWCurveConfig<ScalarField = Self>;
    /// The pairing's G2 curve.
    type G2: SWCurveConfig<ScalarField = Self>;
    /// The pairing-friendly curve this is the scalar field of, in the shape co-groth16's provers
    /// and circom-types' zkey reader require.
    type Pairing: Pairing<
            ScalarField = Self,
            G1 = Projective<Self::G1>,
            G1Affine = Affine<Self::G1>,
            G2 = Projective<Self::G2>,
            G2Affine = Affine<Self::G2>,
        > + CircomArkworksPairingBridge;
}

impl TestField for ark_bn254::Fr {
    const NAME: &'static str = "bn254";
    const POSEIDON2_CIRCUIT: &'static str = "gadget_poseidon2_test";
    const POSEIDON2_TEMPLATE: &'static str = "Poseidon2";
    const PROVING_DIR: &'static str = "kats/proving";

    type G1 = ark_bn254::g1::Config;
    type G2 = ark_bn254::g2::Config;
    type Pairing = ark_bn254::Bn254;
}

impl TestField for ark_bls12_381::Fr {
    const NAME: &'static str = "bls12_381";
    const POSEIDON2_CIRCUIT: &'static str = "gadget_poseidon2_bls12_381_test";
    const POSEIDON2_TEMPLATE: &'static str = "Poseidon2Bls12381";
    const PROVING_DIR: &'static str = "kats/proving/bls12_381";

    type G1 = ark_bls12_381::g1::Config;
    type G2 = ark_bls12_381::g2::Config;
    type Pairing = ark_bls12_381::Bls12_381;
}

/// Instantiates field-agnostic tests once per supported field: `$body` is expanded into a module
/// `bn254` and a module `bls12_381`, so each test runs as `bn254::<name>` and `bls12_381::<name>`.
/// Inside, `Fr` is that field's scalar field (a [`TestField`], whose items are in scope), and the
/// enclosing module's items are in scope.
///
/// Tests whose circuits only exist over one field (BN254's `Poseidon2`, circomlib's
/// `AliasCheck`, BabyJubJub) stay outside, with an explicit field.
#[allow(unused_macros)] // `bls12_381.rs` is field-specific and never uses it.
macro_rules! both_fields {
    ($($body:tt)*) => {
        mod bn254 {
            #[allow(unused_imports)]
            use super::*;
            #[allow(unused_imports)]
            use crate::common::TestField as _;
            #[allow(unused_imports)]
            use ark_bn254::Fr;

            $($body)*
        }

        mod bls12_381 {
            #[allow(unused_imports)]
            use super::*;
            #[allow(unused_imports)]
            use crate::common::TestField as _;
            #[allow(unused_imports)]
            use ark_bls12_381::Fr;

            $($body)*
        }
    };
}
#[allow(unused_imports)]
pub(crate) use both_fields;

/// The workspace root: `circuits/`, `inputs/`, and `kats/` live there, not under this crate.
pub fn manifest_dir() -> &'static str {
    concat!(env!("CARGO_MANIFEST_DIR"), "/../..")
}

pub fn circuit_path(name: &str) -> String {
    format!("{}/circuits/{name}.circom", manifest_dir())
}

pub fn libs_path() -> std::path::PathBuf {
    format!("{}/circuits/node_modules/", manifest_dir()).into()
}

pub fn read_field_element<F: ark_ff::PrimeField>(s: &str) -> F {
    if let Some(striped) = s.strip_prefix('-') {
        -F::from_str(striped).unwrap_or_else(|_| panic!("not a field element: {s}"))
    } else {
        F::from_str(s).unwrap_or_else(|_| panic!("not a field element: {s}"))
    }
}

/// Every `kats/<fn_name>/input<i>.json`, in order.
pub fn inputs_from_test_name<F: ark_ff::PrimeField>(fn_name: &str) -> Vec<Vec<F>> {
    let root = manifest_dir();
    let mut inputs: Vec<Vec<F>> = Vec::new();
    let mut i = 0;
    loop {
        let Ok(input_file) = File::open(format!("{root}/kats/{fn_name}/input{i}.json")) else {
            break;
        };
        let json_str: serde_json::Value = serde_json::from_reader(input_file).unwrap();
        let input = json_str
            .get("in")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|s| read_field_element(s.as_str().unwrap()))
            .collect::<Vec<_>>();
        inputs.push(input);
        i += 1
    }
    if i == 0 {
        panic!("no input fixtures for {fn_name}");
    }
    inputs
}
