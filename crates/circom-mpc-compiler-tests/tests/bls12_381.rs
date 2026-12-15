//! Compiling and running circuits over BLS12-381's scalar field: every gadget is substituted, and
//! every driver agrees with the plain one.

use ark_bls12_381::Fr;
use ark_ff::{One, Zero};
use circom_mpc_compiler::CompilerConfig;
use circom_mpc_compiler_tests::fixtures::{rep3, shamir};
use circom_mpc_program::{BatchKind, GadgetKind, Poseidon2Width, Program};
use circom_mpc_vm::Vm;

mod common;

use common::{circuit_path, libs_path};

fn compile(circuit: &str) -> Program<Fr> {
    let mut config = CompilerConfig::default();
    config.link_library.push(libs_path());
    circom_mpc_compiler::compile::<Fr>(circuit_path(circuit), &config)
        .unwrap_or_else(|e| panic!("{circuit}: {e}"))
}

fn witness(program: &Program<Fr>, values: &[Fr]) -> Vec<Fr> {
    let inputs = program.classify_inputs(values, |v| v).unwrap();
    Vm::plain(program).run(&inputs).unwrap().into_full()
}

/// Checks the field-generic driver plumbing once; gadget semantics are covered by the plain VM
/// tests below and by the drivers' field-generic unit tests.
fn witness_all_drivers(program: &Program<Fr>, values: &[Fr]) -> Vec<Fr> {
    let plain = witness(program, values);
    assert_eq!(rep3::run_witness(program, values), plain, "rep3");
    for sharing in shamir::SHARINGS {
        assert_eq!(
            shamir::run_witness(program, values, sharing),
            plain,
            "shamir {sharing:?}"
        );
    }
    plain
}

#[test]
fn multiplier_reduces_modulo_the_bls12_381_scalar_field() {
    let program = compile("multiplier2");
    let minus_one = -Fr::one();
    let w = witness_all_drivers(&program, &[minus_one, Fr::from(3u64)]);
    // `(r - 1) * 3 = -3 (mod r)`: a wrap that differs from BN254's.
    assert_eq!(w[1], -Fr::from(3u64));
}

#[test]
fn num2bits_is_substituted_and_decomposes() {
    let program = compile("gadget_num2bits_test");
    assert_eq!(program.statistics().gadget_sites, 1);
    let w = witness(&program, &[Fr::from(0b1010_1101u64)]);
    let bits: Vec<Fr> = [1u64, 0, 1, 1, 0, 1, 0, 1].map(Fr::from).to_vec();
    assert_eq!(w[1..9], bits[..]);
}

#[test]
fn iszero_is_substituted() {
    let program = compile("gadget_iszero_test");
    assert_eq!(program.statistics().gadget_sites, 1);
    assert_eq!(witness(&program, &[Fr::zero()])[1], Fr::one());
    assert_eq!(witness(&program, &[-Fr::one()])[1], Fr::zero());
}

/// BLS12-381's scalar field has 255 bits, enough for the masked one-round `IsZero` + reveal.
#[test]
fn iszero_reveal_is_fused() {
    let program = compile("gadget_iszero_reveal_test");
    assert_eq!(program.gadget_batches().len(), 1);
    assert_eq!(program.gadget_batches()[0].kind, BatchKind::IsZeroReveal);
    let w = witness(&program, &[Fr::zero(), Fr::from(7u64)]);
    assert_eq!(w[1..3], [Fr::one(), Fr::zero()]);
}

#[test]
fn aliascheck_is_substituted() {
    let program = compile("gadget_aliascheck_test");
    assert_eq!(program.statistics().gadget_sites, 1);
    witness(&program, &[Fr::zero(); 254]);
}

/// Checks `program` against circom itself: `kats/<name>/witness<i>.wtns` is its full witness for
/// `input<i>.json` (`circom --prime bls12381 --O2 --wasm`, matching this compiler's witness
/// layout), so this checks every intermediate signal of a gadget's trace, not only the outputs.
/// Runs every driver.
fn assert_matches_circoms_witness(name: &str, program: &Program<Fr>) {
    for (i, values) in common::inputs_from_test_name::<Fr>(name).iter().enumerate() {
        let path = format!("{}/kats/{name}/witness{i}.wtns", common::manifest_dir());
        let expected =
            circom_types::Witness::<Fr>::from_reader(std::fs::File::open(&path).unwrap())
                .unwrap()
                .values;
        let w = witness_all_drivers(program, values);
        let first = w.iter().zip(&expected).position(|(a, b)| a != b);
        assert_eq!(
            w,
            expected,
            "{name} input{i}: lengths {} vs {}, first difference at {first:?}",
            w.len(),
            expected.len()
        );
    }
}

/// One `Poseidon2Bls12381(t)` site per supported width, from `@taceo/circom-lib`.
#[test]
fn poseidon2_matches_circoms_witness() {
    const NAME: &str = "gadget_poseidon2_bls12_381_test";
    let mut config = CompilerConfig::default();
    config.link_library.push(libs_path());
    let (program, substitutions) =
        circom_mpc_compiler::compile_with_report::<Fr>(circuit_path(NAME), &config).unwrap();
    assert!(
        substitutions.iter().all(|s| s.from_expected_file),
        "{substitutions:?}"
    );
    assert_eq!(
        program.statistics().gadget_sites,
        circom_mpc_program::POSEIDON2_SUPPORTED_WIDTHS.len()
    );
    assert_matches_circoms_witness(NAME, &program);
}

/// `@taceo/circom-lib`'s field-generic `FieldNum2Bits_strict` and `FieldSign`, the replacements
/// for circomlib's `Num2Bits_strict` and `Sign` over BLS12-381. They compile to `Num2Bits` gadgets
/// and linear forms only. The inputs are p - 1, (p - 1) / 2 and 2^254 + 5, which circomlib's
/// `AliasCheck` would reject.
#[test]
fn field_bitify_matches_circoms_witness() {
    const NAME: &str = "field_bitify_test";
    let program = compile(NAME);
    let stats = program.statistics();
    assert_eq!(stats.gadget_sites, 3, "{stats:?}");
    assert_matches_circoms_witness(NAME, &program);
}

/// `@taceo/circom-lib`'s Poseidon2 templates assert their field, so one compiled for the other
/// field is refused instead of being substituted by the gadget, which takes its constants from the
/// field: `Poseidon2` over BLS12-381 and `Poseidon2Bls12381` over BN254.
#[test]
fn poseidon2_for_another_field_is_refused() {
    let mut config = CompilerConfig::default();
    config.link_library.push(libs_path());

    // circom prints the failed assert itself ("False assert reached").
    let err = circom_mpc_compiler::compile::<Fr>(circuit_path("gadget_poseidon2_test"), &config)
        .expect_err("Poseidon2 is BN254's");
    assert!(
        err.to_string()
            .contains("could not instantiate the circuit over `bls12381`"),
        "{err:#}"
    );
    let err = circom_mpc_compiler::compile::<ark_bn254::Fr>(
        circuit_path("gadget_poseidon2_bls12_381_test"),
        &config,
    )
    .expect_err("Poseidon2Bls12381 is BLS12-381's");
    assert!(
        err.to_string()
            .contains("could not instantiate the circuit over `bn128`"),
        "{err:#}"
    );
}

/// `TACEO_PRECOMPUTATION_Poseidon2Bls12381` marks a host-precomputed site, like its BN254 twin.
#[test]
fn precomputed_poseidon2_bls12_381_site_is_recognized() {
    let program = compile("precomputation_poseidon2_bls12_381_test");
    let batches = program.precomputed_batches();
    assert_eq!(batches.len(), 1);
    assert_eq!(
        batches[0].kind,
        GadgetKind::Poseidon2 {
            t: Poseidon2Width::new(3).expect("3 is a supported width")
        }
    );
}

#[test]
fn a_bls12_381_program_round_trips_and_is_refused_as_bn254() {
    let program = compile("multiplier2");
    let mut bytes = Vec::new();
    program.write(&mut bytes).unwrap();
    let read_back = Program::<Fr>::read(&mut bytes.as_slice()).unwrap();
    assert_eq!(read_back.digest(), program.digest());
    let err = Program::<ark_bn254::Fr>::read(&mut bytes.as_slice()).unwrap_err();
    assert!(err.to_string().contains("`bls12381`"), "{err}");
}
