//! `Vm::run_checked`: before executing, the three parties compare a digest of the program and the
//! public inputs, and every party aborts if any of them disagrees (audit S-01). `Vm::run` stays
//! unchecked.
use circom_mpc_compiler::CompilerConfig;
use circom_mpc_compiler_tests::fixtures::rep3::{
    run_checked_per_party, run_witness, run_witness_counted, run_witness_counted_checked,
};
use circom_mpc_vm::{Program, Vm};

mod common;

use common::{circuit_path, libs_path};

common::both_fields! {
    fn compile(circuit: &str) -> Program<Fr> {
        let mut config = CompilerConfig::default();
        config.link_library.push(libs_path());
        circom_mpc_compiler::compile::<Fr>(circuit_path(circuit), &config).unwrap()
    }

    fn fr(values: [u64; 2]) -> [Fr; 2] {
        values.map(Fr::from)
    }

    /// Asserts that every party aborted with the consistency error, i.e. no party went on to
    /// execute.
    fn assert_all_abort(results: [eyre::Result<impl std::fmt::Debug>; 3]) {
        for (party, result) in results.into_iter().enumerate() {
            let err = result.expect_err("every party must abort when any party disagrees");
            assert!(
                err.to_string().contains("consistency check failed"),
                "party {party}: {err}"
            );
        }
    }

    #[test]
    fn agreeing_parties_get_the_same_witness_as_an_unchecked_run() {
        let program = compile("multiplier2_public");
        let values = fr([4, 10]);
        let results = run_checked_per_party([&program; 3], [&values; 3]);
        for result in &results {
            assert!(result.is_ok(), "{result:?}");
        }
        let [w0, w1, w2] = results.map(Result::unwrap);
        let mut checked = w0.public_inputs.clone();
        checked.extend(mpc_core::protocols::rep3::combine_field_elements(
            &w0.witness,
            &w1.witness,
            &w2.witness,
        ));
        assert_eq!(checked, run_witness(&program, &values));
        assert_eq!(checked[1], Fr::from(40u64));
    }

    #[test]
    fn a_party_with_a_different_public_input_aborts_every_party() {
        let program = compile("multiplier2_public");
        let honest = fr([4, 10]);
        // Party 2 was configured with a = 5. The secret `b` is shared identically.
        let deviating = fr([5, 10]);
        assert_all_abort(run_checked_per_party(
            [&program; 3],
            [&honest, &honest, &deviating],
        ));
    }

    #[test]
    fn a_party_with_a_different_program_aborts_every_party() {
        let program = compile("multiplier2_public");
        let other = compile("multiplier2_public_offset");
        assert_ne!(program.digest(), other.digest());
        let values = fr([4, 10]);
        assert_all_abort(run_checked_per_party(
            [&program, &other, &program],
            [&values; 3],
        ));
    }

    /// A party that fails locally before the exchange must still take part in it, so its peers
    /// abort with the consistency error instead of blocking.
    #[test]
    fn a_party_with_a_local_input_error_aborts_every_party() {
        use circom_mpc_compiler_tests::fixtures::rep3::share_inputs;
        use mpc_core::protocols::rep3::{Rep3State, conversion::A2BType};
        use mpc_net::local::LocalNetwork;

        let program = compile("multiplier2_public");
        let values = fr([4, 10]);
        let shares = share_inputs(&program, &values);
        let results: Vec<_> = std::thread::scope(|scope| {
            LocalNetwork::new(3)
                .into_iter()
                .enumerate()
                .map(|(party, net)| {
                    let (program, shares, values) = (&program, &shares, &values);
                    scope.spawn(move || {
                        let mut state = Rep3State::new(&net, A2BType::default()).unwrap();
                        let mut vm = Vm::rep3(program, &net, &mut state).unwrap();
                        let inputs = program
                            .classify_inputs(values, |_| shares[0][party])
                            .unwrap();
                        // Party 2 supplies too few inputs.
                        let len = if party == 2 { 1 } else { inputs.len() };
                        vm.check_consistency(&inputs[..len])
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        let errors: Vec<String> = results
            .into_iter()
            .map(|r| r.expect_err("every party must abort").to_string())
            .collect();
        assert!(errors[2].contains("expected 2 inputs"), "{}", errors[2]);
        for error in &errors[..2] {
            assert!(error.contains("consistency check failed"), "{error}");
        }
    }

    /// The unchecked path really does not catch it: the mismatch runs to completion. This is why
    /// `run_checked` exists.
    #[test]
    fn unchecked_run_does_not_detect_a_different_public_input() {
        use circom_mpc_compiler_tests::fixtures::rep3::share_inputs;
        use mpc_core::protocols::rep3::{Rep3State, conversion::A2BType};
        use mpc_net::local::LocalNetwork;

        let program = compile("multiplier2_public");
        let honest = fr([4, 10]);
        let deviating = fr([5, 10]);
        let shares = share_inputs(&program, &honest);
        let values = [&honest, &honest, &deviating];
        std::thread::scope(|scope| {
            let handles: Vec<_> = LocalNetwork::new(3)
                .into_iter()
                .enumerate()
                .map(|(party, net)| {
                    let (program, shares) = (&program, &shares);
                    scope.spawn(move || {
                        let mut state = Rep3State::new(&net, A2BType::default()).unwrap();
                        let vm = Vm::rep3(program, &net, &mut state).unwrap();
                        let inputs = program
                            .classify_inputs(values[party], |_| shares[0][party])
                            .unwrap();
                        vm.run(&inputs)
                    })
                })
                .collect();
            for handle in handles {
                assert!(handle.join().unwrap().is_ok(), "the unchecked run succeeds");
            }
        });
    }

    #[test]
    fn the_check_costs_exactly_one_round() {
        let program = compile("multiplier2_public");
        let values = fr([4, 10]);
        let (unchecked, _, unchecked_rounds) = run_witness_counted(&program, &values);
        let (checked, _, checked_rounds) = run_witness_counted_checked(&program, &values);
        assert_eq!(checked, unchecked);
        assert_eq!(checked_rounds, unchecked_rounds.map(|rounds| rounds + 1));
    }

    #[test]
    fn plain_run_checked_matches_run() {
        let program = compile("multiplier2_public");
        let inputs = program.classify_inputs(&fr([4, 10]), |v| v).unwrap();
        let checked = Vm::plain(&program)
            .run_checked(&inputs)
            .unwrap()
            .into_full();
        let unchecked = Vm::plain(&program).run(&inputs).unwrap().into_full();
        assert_eq!(checked, unchecked);
    }

    #[test]
    fn program_digest_survives_a_serialization_round_trip() {
        let program = compile("multiplier2_public");
        let mut bytes = Vec::new();
        program.write(&mut bytes).unwrap();
        let read = Program::<Fr>::read(&mut bytes.as_slice()).unwrap();
        assert_eq!(read.digest(), program.digest());
    }

    /// The same checks for `n` parties under Shamir: every party compares its digest with every
    /// other party's, so one deviating party out of five stops all five.
    mod shamir {
        use circom_mpc_compiler_tests::fixtures::shamir as fixtures;

        use super::*;

        const PARTIES: usize = 5;
        const THRESHOLD: usize = 2;

        fn assert_all_abort(results: Vec<eyre::Result<impl std::fmt::Debug>>) {
            assert_eq!(results.len(), PARTIES);
            for (party, result) in results.into_iter().enumerate() {
                let err = result.expect_err("every party must abort when any party disagrees");
                assert!(
                    err.to_string().contains("consistency check failed"),
                    "party {party}: {err}"
                );
            }
        }

        #[test]
        fn agreeing_parties_get_the_same_witness_as_an_unchecked_run() {
            let program = compile("multiplier2_public");
            let values = fr([4, 10]);
            let values: &[Fr] = &values;
            let results = fixtures::run_checked_per_party(
                &[&program; PARTIES],
                &[values; PARTIES],
                THRESHOLD,
            );
            let witnesses: Vec<_> = results.into_iter().map(Result::unwrap).collect();
            let checked = fixtures::combine_witness(witnesses, THRESHOLD);
            assert_eq!(
                checked,
                fixtures::run_witness(&program, values, (PARTIES, THRESHOLD))
            );
            assert_eq!(checked[1], Fr::from(40u64));
        }

        #[test]
        fn a_party_with_a_different_public_input_aborts_every_party() {
            let program = compile("multiplier2_public");
            let honest = fr([4, 10]);
            let deviating = fr([5, 10]);
            assert_all_abort(fixtures::run_checked_per_party(
                &[&program; PARTIES],
                &[&honest[..], &honest, &honest, &honest, &deviating],
                THRESHOLD,
            ));
        }

        #[test]
        fn a_party_with_a_different_program_aborts_every_party() {
            let program = compile("multiplier2_public");
            let other = compile("multiplier2_public_offset");
            let values = fr([4, 10]);
            let values: &[Fr] = &values;
            assert_all_abort(fixtures::run_checked_per_party(
                &[&program, &program, &other, &program, &program],
                &[values; PARTIES],
                THRESHOLD,
            ));
        }

        /// The two programs draw different amounts of preprocessing, so parties that prepared
        /// before agreeing would exchange messages of different shapes and never reach the check.
        #[test]
        fn a_party_whose_program_draws_a_different_budget_aborts_every_party() {
            let program = compile("gadget_iszero_reveal_test");
            let other = compile("gadget_staged_test");
            assert_eq!(program.input_domains(), other.input_domains());
            let values = fr([4, 10]);
            let values: &[Fr] = &values;
            assert_all_abort(fixtures::run_checked_per_party(
                &[&program, &program, &other, &program, &program],
                &[values; PARTIES],
                THRESHOLD,
            ));
        }

        /// A party that fails locally before the exchange must still take part in it, so its peers
        /// abort with the consistency error instead of blocking.
        #[test]
        fn a_party_with_a_local_input_error_aborts_every_party() {
            use mpc_net::local::LocalNetwork;

            let program = compile("multiplier2_public");
            let values = fr([4, 10]);
            let sharing = (PARTIES, THRESHOLD);
            let shares = fixtures::share_inputs(&program, &values, sharing);
            let results: Vec<_> = std::thread::scope(|scope| {
                LocalNetwork::new(PARTIES)
                    .into_iter()
                    .zip(&shares)
                    .enumerate()
                    .map(|(party, (net, own))| {
                        let (program, values) = (&program, &values);
                        scope.spawn(move || {
                            let mut state = fixtures::fresh_state(&net, sharing).unwrap();
                            let mut vm = Vm::shamir(program, &net, &mut state).unwrap();
                            let inputs = program.classify_inputs(values, |_| own[0]).unwrap();
                            // The last party supplies too few inputs.
                            let len = if party == PARTIES - 1 {
                                1
                            } else {
                                inputs.len()
                            };
                            vm.check_consistency(&inputs[..len])
                        })
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .map(|handle| handle.join().unwrap())
                    .collect()
            });
            let errors: Vec<String> = results
                .into_iter()
                .map(|r| r.expect_err("every party must abort").to_string())
                .collect();
            assert!(
                errors[PARTIES - 1].contains("expected 2 inputs"),
                "{}",
                errors[PARTIES - 1]
            );
            for error in &errors[..PARTIES - 1] {
                assert!(error.contains("consistency check failed"), "{error}");
            }
        }
    }
}

/// Rep3 prepares its Poseidon2 masks after the check, not when the `Vm` is built: parties whose
/// programs draw different mask budgets would otherwise exchange preprocessing of different shapes
/// and fail with a network error, or block, instead of aborting here. BN254 only, since
/// `Poseidon2` asserts its field.
#[test]
fn rep3_party_whose_program_draws_a_different_poseidon2_budget_aborts_every_party() {
    use ark_bn254::Fr;

    let compile = |circuit: &str| {
        let mut config = CompilerConfig::default();
        config.link_library.push(libs_path());
        circom_mpc_compiler::compile::<Fr>(circuit_path(circuit), &config).unwrap()
    };
    let program = compile("gadget_poseidon2_test");
    let other = compile("gadget_poseidon2_twice_test");
    assert_eq!(program.input_domains(), other.input_domains());
    let values = [1u64, 2, 3].map(Fr::from);
    let values: &[Fr] = &values;
    for (party, result) in run_checked_per_party([&program, &other, &program], [values; 3])
        .into_iter()
        .enumerate()
    {
        let err = result.expect_err("every party must abort when any party disagrees");
        assert!(
            err.to_string().contains("consistency check failed"),
            "party {party}: {err}"
        );
    }
}

/// The case the program digest's field binding exists for: one party compiled the circuit over
/// BN254, the others over BLS12-381, and both programs draw the same Poseidon2 mask budget, so
/// nothing but the digest tells them apart. Every party must abort with the consistency error
/// before any preprocessing is exchanged, instead of one party rejecting the other field's
/// elements while its peers block.
#[test]
fn rep3_parties_on_different_fields_abort_every_party() {
    use circom_mpc_compiler_tests::fixtures::rep3::share_inputs;
    use circom_mpc_vm::VmField;
    use mpc_core::protocols::rep3::{Rep3State, conversion::A2BType};
    use mpc_net::local::LocalNetwork;

    fn compile<F: VmField>(circuit: &str) -> Program<F> {
        let mut config = CompilerConfig::default();
        config.link_library.push(libs_path());
        circom_mpc_compiler::compile::<F>(circuit_path(circuit), &config).unwrap()
    }

    /// One party's checked run over `F`. The shares are this party's own sharing, which is never
    /// used: the run must abort at the check.
    fn run<F: VmField>(program: &Program<F>, party: usize, net: &LocalNetwork) -> eyre::Result<()> {
        let values = [1u64, 2, 3].map(F::from);
        let shares = share_inputs(program, &values);
        let mut state = Rep3State::new(net, A2BType::default())?;
        let vm = Vm::rep3(program, net, &mut state)?;
        let mut next = 0;
        let inputs = program.classify_inputs(&values, |_| {
            next += 1;
            shares[next - 1][party]
        })?;
        vm.run_checked(&inputs).map(drop)
    }

    let bn254 = compile::<ark_bn254::Fr>("gadget_poseidon2_test");
    let bls12_381 = compile::<ark_bls12_381::Fr>("gadget_poseidon2_bls12_381_t3_test");
    let results: Vec<_> = std::thread::scope(|scope| {
        LocalNetwork::new(3)
            .into_iter()
            .enumerate()
            .map(|(party, net)| {
                let (bn254, bls12_381) = (&bn254, &bls12_381);
                scope.spawn(move || {
                    if party == 0 {
                        run(bn254, party, &net)
                    } else {
                        run(bls12_381, party, &net)
                    }
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    for (party, result) in results.into_iter().enumerate() {
        let err = result.expect_err("every party must abort when any party disagrees");
        assert!(
            err.to_string().contains("consistency check failed"),
            "party {party}: {err}"
        );
    }
}
