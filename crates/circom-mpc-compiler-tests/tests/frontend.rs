//! Frontend behaviours a prove+verify test cannot express: the *typed* errors this compiler
//! produces for circom constructs it deliberately doesn't support, and the input metadata it derives
//! alongside the graph. The positive value cases live in `tests/proving.rs`.
//!

use circom_mpc_compiler::CompilerConfig;
use circom_mpc_vm::program::Bank;

mod common;

use common::{circuit_path, libs_path};

common::both_fields! {
    fn config() -> CompilerConfig {
        let mut config = CompilerConfig::default();
        config.link_library.push(libs_path());
        config
    }

    fn expect_unsupported(circuit: &str) -> String {
        match circom_mpc_compiler::compile::<Fr>(circuit_path(circuit), &config()) {
            Ok(_) => panic!(
                "{circuit} compiled unexpectedly - if this is a genuine new capability, move it to \
                 a witness-comparison test in tests/circom_ir.rs instead of deleting this assertion"
            ),
            Err(e) => e.to_string(),
        }
    }

    /// `IsZero`'s `inv <-- in!=0 ? 1/in : 0` branches on a genuine circuit value.
    /// Constant-condition folding (`frontend/build.rs::handle_branch_bucket`, covered by
    /// `control_flow` in `tests/circom_ir.rs`) deliberately does *not* reach this: there is no
    /// select/mux `ir::Op` to arithmetize a secret-dependent branch into, so this must stay a clean
    /// error rather than become a silently-wrong witness.
    #[test]
    fn non_constant_branch_condition_is_a_typed_error() {
        let msg = expect_unsupported("iszero");
        assert!(
            msg.contains("branch (if/else on a non-constant condition)"),
            "expected the non-constant-branch error, got: {msg}"
        );
    }

    /// Unconstrained function calls (`Instruction::Call`) remain unimplemented.
    #[test]
    fn function_call_is_a_typed_error() {
        let msg = expect_unsupported("functions");
        assert!(
            msg.contains("call to function"),
            "expected the function-call error, got: {msg}"
        );
    }

    /// The removed operator surface: `Num2Bits`' `(in >> i) & 1` on a genuine circuit input.
    #[test]
    fn non_constant_bitwise_operator_is_a_typed_error() {
        let msg = expect_unsupported("sum_test");
        assert!(
            msg.contains("only supported on compile-time constants"),
            "expected the non-constant-operator error, got: {msg}"
        );
    }

    /// `Program::input_signals` offsets must be 0-based over the circuit's inputs, not in circom's
    /// witness numbering (where the first input sits at `1 + num_outputs`, after the reserved
    /// constant and main's outputs). Comparing the two numberings directly would misclassify a
    /// declared-public input as `Shared` with one main output, or a secret input as public with
    /// more than one - which `Vm::run` rejects.
    #[test]
    fn input_list_offsets_are_zero_based_and_public_inputs_are_classified_public() {
        let program =
            circom_mpc_compiler::compile::<Fr>(circuit_path("multiplier2_public"), &config())
                .expect("multiplier2_public compiles");

        let mut signals: Vec<(String, usize, usize)> = program
            .input_signals()
            .iter()
            .map(|sig| (sig.name.clone(), sig.offset, sig.size))
            .collect();
        signals.sort_by_key(|(_, offset, _)| *offset);
        assert_eq!(
            signals,
            vec![("a".to_owned(), 0, 1), ("b".to_owned(), 1, 1)],
            "input offsets must be 0-based over inputs"
        );

        assert_eq!(
            program.input_domains(),
            vec![Bank::Public, Bank::Shared],
            "`a` is declared public, `b` is not"
        );
        let public_names: Vec<String> = signals
            .iter()
            .filter(|(_, offset, _)| program.input_domains()[*offset] == Bank::Public)
            .map(|(name, ..)| name.clone())
            .collect();
        assert_eq!(public_names, vec!["a".to_owned()]);
    }

    /// An `--mpc-public-input` name that matches no input used to be ignored silently,
    /// leaving the input secret without telling the user. It must be a compile error.
    #[test]
    fn unknown_mpc_public_input_is_rejected() {
        let mut config = config();
        config.mpc_public_inputs = vec!["nonexistent".to_owned()];
        let msg = circom_mpc_compiler::compile::<Fr>(circuit_path("multiplier2"), &config)
            .expect_err("an unknown --mpc-public-input name must not compile")
            .to_string();
        assert!(
            msg.contains("--mpc-public-input `nonexistent` is not an input of the main component"),
            "expected the unknown-input error, got: {msg}"
        );
    }

    #[test]
    fn known_mpc_public_input_is_accepted() {
        let mut config = config();
        config.mpc_public_inputs = vec!["a".to_owned()];
        let program = circom_mpc_compiler::compile::<Fr>(circuit_path("multiplier2"), &config)
            .expect("`a` is an input of multiplier2");
        assert_eq!(
            program.statistics().multiplication_rounds,
            0,
            "a public factor needs no reshare"
        );
    }

    /// Gadget substitution is reported, not hidden: every replaced template is listed
    /// with the file it came from. The genuine circomlib / `@taceo/circom-lib` templates all come
    /// from their expected file, so none of them triggers the warning.
    #[test]
    fn library_gadgets_are_reported_from_their_expected_files() {
        let mut seen = std::collections::BTreeSet::new();
        for circuit in [
            "gadget_staged_test",
            "gadget_num2bits_test",
            "gadget_aliascheck_test",
            Fr::POSEIDON2_CIRCUIT,
            "gadget_isequal_reveal_test",
        ] {
            let (_, substitutions) =
                circom_mpc_compiler::compile_with_report::<Fr>(circuit_path(circuit), &config())
                    .unwrap_or_else(|e| panic!("{circuit} compiles: {e}"));
            assert!(!substitutions.is_empty(), "{circuit} uses gadgets");
            for substitution in substitutions {
                assert!(
                    substitution.from_expected_file,
                    "{circuit}: a library template must come from its usual file: {substitution:?}"
                );
                let file = substitution
                    .file
                    .as_ref()
                    .expect("the defining file is known");
                assert_eq!(
                    file.file_name().and_then(|name| name.to_str()),
                    Some(substitution.expected_file),
                    "{circuit}: {substitution:?}"
                );
                seen.insert(substitution.template);
            }
        }
        assert_eq!(
            seen.into_iter().collect::<Vec<_>>(),
            [
                "AliasCheck",
                "IsZero",
                "Num2Bits",
                Fr::POSEIDON2_TEMPLATE,
                "TACEO_REVEAL"
            ],
            "every gadget template is covered"
        );
    }

    /// A user template called `Num2Bits` with an MSB-first body. It is still substituted (the
    /// compiler matches gadgets by name, see the README), but flagged because it is not defined in
    /// circomlib's `bitify.circom`.
    #[test]
    fn own_template_with_a_gadget_name_is_flagged() {
        let (_, substitutions) = circom_mpc_compiler::compile_with_report::<Fr>(
            circuit_path("gadget_name_collision_test"),
            &config(),
        )
        .expect("the substituted template compiles");
        assert_eq!(substitutions.len(), 1, "{substitutions:?}");
        let substitution = &substitutions[0];
        assert_eq!(substitution.template, "Num2Bits");
        assert_eq!(substitution.gadget, "Num2Bits { n: 4 }");
        assert_eq!(substitution.expected_file, "bitify.circom");
        assert!(!substitution.from_expected_file, "{substitution:?}");
        let file = substitution
            .file
            .as_ref()
            .expect("the defining file is known");
        assert_eq!(
            file.file_name().and_then(|name| name.to_str()),
            Some("gadget_name_collision_test.circom")
        );
    }

    /// A `Poseidon2` template whose layout is not `@taceo/circom-lib` 0.10.0's (as with an older
    /// library) is a compile error naming the template and the library requirement, not a panic.
    #[test]
    fn poseidon2_with_another_layout_is_a_compile_error() {
        let msg = circom_mpc_compiler::compile::<Fr>(
            circuit_path("gadget_poseidon2_layout_mismatch_test"),
            &config(),
        )
        .expect_err("a Poseidon2 template with another layout must not compile")
        .to_string();
        assert!(msg.contains("template `Poseidon2` has 3 result signals"), "{msg}");
        assert!(msg.contains("`@taceo/circom-lib` 0.10.0 or later"), "{msg}");
    }

    #[test]
    fn circuit_without_gadgets_reports_no_substitution() {
        let (_, substitutions) =
            circom_mpc_compiler::compile_with_report::<Fr>(circuit_path("multiplier2"), &config())
                .expect("multiplier2 compiles");
        assert!(substitutions.is_empty(), "{substitutions:?}");
    }
}
