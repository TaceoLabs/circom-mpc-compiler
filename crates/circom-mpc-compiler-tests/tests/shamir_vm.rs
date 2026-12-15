//! Proves `ShamirDriver` against real `n`-party Shamir execution: secret-share the inputs, run the
//! same `Program` on one thread per party over `mpc_net::local::LocalNetwork`, reconstruct the
//! witness and compare it against the plain driver's. Every run goes through `Vm::run`, which ends
//! in `ShamirDriver::finish`, so each test here also proves that the preprocessing budget derived
//! from the program was exact: no randomness generated online, none left over.
use ark_bn254::Fr;
use circom_mpc_compiler::CompilerConfig;
use circom_mpc_compiler_tests::fixtures::shamir::{self as shamir_fixtures, SHARINGS, run_witness};
use circom_mpc_vm::{
    GadgetPrecomputation, InputValue, Program, Vm, VmField, counting_net::CountingNet,
    gadgets::poseidon2::ShamirPoseidon2Service,
};
use mpc_core::protocols::shamir::{ShamirPrimeFieldShare, ShamirState};
use mpc_net::local::LocalNetwork;

mod common;

use common::{circuit_path, inputs_from_test_name, libs_path};

fn config() -> CompilerConfig {
    let mut config = CompilerConfig::default();
    config.link_library.push(libs_path());
    config
}

fn compiled<F: VmField>(name: &str) -> Program<F> {
    circom_mpc_compiler::compile::<F>(circuit_path(name), &config())
        .unwrap_or_else(|e| panic!("{name} must compile: {e}"))
}

fn plain_witness<F: VmField>(program: &Program<F>, values: &[F]) -> Vec<F> {
    let inputs = program.classify_inputs(values, |v| v).unwrap();
    Vm::plain(program).run(&inputs).unwrap().into_full()
}

/// Checks `values` under every sharing against the plain driver.
fn assert_matches_plain<F: VmField>(name: &str, program: &Program<F>, values: &[F]) {
    let plain = plain_witness(program, values);
    for sharing in SHARINGS {
        assert_eq!(
            run_witness(program, values, sharing),
            plain,
            "{name}: inputs {values:?}: sharing {sharing:?} disagrees with plain"
        );
    }
}

/// Every input fixture of a circuit that has them.
fn kat_matches_plain<F: VmField>(name: &str) {
    let program = compiled::<F>(name);
    for values in inputs_from_test_name(name) {
        assert_matches_plain(name, &program, &values);
    }
}

macro_rules! kat_test {
    ($name: ident) => {
        #[test]
        fn $name() {
            kat_matches_plain::<Fr>(stringify!($name));
        }
    };
}

// BN254 only: BabyJubJub is a curve over BN254's scalar field, `Poseidon2` asserts BN254, and
// circomlib's `AliasCheck` is BN254's.
kat_test!(babycheck_test);
kat_test!(gadget_poseidon2_test);
kat_test!(gadget_aliascheck_test);

// BN254 only: they run BN254's `TACEO_PRECOMPUTATION_Poseidon2` against its `Poseidon2`.

/// What one party measured in [`run_precomputed`].
struct PrecomputedParty {
    precompute_rounds: usize,
    online_rounds: usize,
}

/// Runs `program` on `values` over real Shamir in two phases: `precompute` gets each party's input
/// shares and builds its [`circom_mpc_vm::GadgetPrecomputation`] over its own network rounds,
/// exactly what a host does before the values it hashes exist as circuit inputs, then `Vm::run`
/// consumes it. Returns the reconstructed witness and every party's measured rounds.
fn run_precomputed(
    program: &Program<Fr>,
    values: &[Fr],
    sharing: (usize, usize),
    precompute: impl Fn(
        &[ShamirPrimeFieldShare<Fr>],
        &CountingNet<LocalNetwork>,
        &mut ShamirState<Fr>,
    ) -> GadgetPrecomputation<ShamirPrimeFieldShare<Fr>>
    + Sync,
) -> (Vec<Fr>, Vec<PrecomputedParty>) {
    let shares = shamir_fixtures::share_inputs(program, values, sharing);
    let runs: Vec<_> = std::thread::scope(|scope| {
        LocalNetwork::new(sharing.0)
            .into_iter()
            .map(CountingNet::new)
            .zip(&shares)
            .map(|(net, my_shares)| {
                let precompute = &precompute;
                scope.spawn(move || {
                    let mut state = shamir_fixtures::fresh_state(&net, sharing).unwrap();
                    net.reset();
                    let precomputation = precompute(my_shares, &net, &mut state);
                    let precompute_rounds = net.rounds();

                    net.reset();
                    let vm = Vm::shamir(program, &net, &mut state)
                        .unwrap()
                        .with_precomputation(precomputation);
                    let mut next = my_shares.iter();
                    let inputs = program
                        .classify_inputs(values, |_v| *next.next().unwrap())
                        .unwrap();
                    let witness = vm.run(&inputs).unwrap();
                    let party = PrecomputedParty {
                        precompute_rounds,
                        online_rounds: net.rounds(),
                    };
                    (witness, party)
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    let (witnesses, parties): (Vec<_>, Vec<_>) = runs.into_iter().unzip();
    (
        shamir_fixtures::combine_witness(witnesses, sharing.1),
        parties,
    )
}

/// Precomputing a Poseidon2 permutation with `ShamirPoseidon2Service` and handing the trace to the
/// host removes that permutation's rounds from the proof run entirely. The precompute phase pays
/// for the permutation once; the proof run's online rounds drop to `Vm::run`'s own closing open of
/// the public-witness prefix.
#[test]
fn precomputing_poseidon2_removes_its_rounds_from_the_proof_run() {
    let program = compiled::<Fr>("precomputation_poseidon2_test");
    let values = [Fr::from(1u64), Fr::from(2u64), Fr::from(3u64)];
    let expected = plain_witness(&compiled::<Fr>("gadget_poseidon2_test"), &values);

    for sharing in SHARINGS {
        let (witness, parties) =
            run_precomputed(&program, &values, sharing, |shares, net, state| {
                let mut service = ShamirPoseidon2Service::new(3, 1, net, state).unwrap();
                let states: Vec<_> = shares.iter().copied().map(InputValue::Secret).collect();
                let mut precomputation = GadgetPrecomputation::new();
                precomputation.push_batch(service.trace(3, &states, net, state).unwrap());
                service.finish().unwrap();
                precomputation
            });
        // Degree reduction is asymmetric (the king receives first), so per-party counts differ by
        // a few rounds: the critical path is the maximum.
        let critical_path = parties.iter().map(|p| p.precompute_rounds).max().unwrap();
        assert!(
            critical_path >= 3 + 8 + 56,
            "sharing {sharing:?}: the 3 power rounds and the 8 + 56 s-box layers of Poseidon2(t=3) \
             are paid in the precompute phase, got {critical_path}"
        );
        for party in &parties {
            assert_eq!(
                party.online_rounds, 1,
                "sharing {sharing:?}: only Vm::run's closing witness-split open may remain"
            );
        }
        assert_eq!(witness, expected, "sharing {sharing:?}");
    }
}

/// The precomputed site's own input mixes public and shared values: the service promotes the
/// public one to a trivial share, at no network cost.
#[test]
fn precomputed_poseidon2_promotes_a_public_input_to_a_trivial_share() {
    let program = compiled::<Fr>("precomputation_mixed_domain_test");
    let values = [Fr::from(1u64), Fr::from(2u64), Fr::from(3u64)];
    let expected = plain_witness(
        &compiled::<Fr>("gadget_poseidon2_mixed_domain_test"),
        &values,
    );

    for sharing in SHARINGS {
        let (witness, _) = run_precomputed(&program, &values, sharing, |shares, net, state| {
            assert_eq!(shares.len(), 2, "only b and c are Shared");
            let mut service = ShamirPoseidon2Service::new(3, 1, net, state).unwrap();
            let states = [
                InputValue::Public(values[0]),
                InputValue::Secret(shares[0]),
                InputValue::Secret(shares[1]),
            ];
            let mut precomputation = GadgetPrecomputation::new();
            precomputation.push_batch(service.trace(3, &states, net, state).unwrap());
            service.finish().unwrap();
            precomputation
        });
        assert_eq!(witness, expected, "sharing {sharing:?}");
    }
}

common::both_fields! {
    kat_test!(multiplier3);
    kat_test!(multiplier16);
    kat_test!(loop_unrolling);
    kat_test!(dead_code);
    kat_test!(multiplier2_public);
    kat_test!(constants_test);
    kat_test!(control_flow);
    kat_test!(gadget_num2bits_test);
    kat_test!(gadget_iszero_test);

    /// `(p - 1) * 3 = -3 (mod p)`: a product that wraps around the field's modulus, so a driver
    /// reducing modulo the wrong prime, or not at all, gets a different value. Every sharing must
    /// agree with plain, and plain with the expected residue.
    #[test]
    fn products_reduce_modulo_the_field() {
        let program = compiled::<Fr>("multiplier2");
        let values = [-Fr::from(1u64), Fr::from(3u64)];
        assert_eq!(plain_witness(&program, &values)[1], -Fr::from(3u64));
        assert_matches_plain("multiplier2", &program, &values);
    }

    /// Staged batching under a real network: a mis-ordered batch deadlocks or diverges against real
    /// parties, which the plain driver cannot detect.
    #[test]
    fn staged_gadget_matches_the_plain_driver() {
        let program = compiled::<Fr>("gadget_staged_test");
        assert_eq!(
            program.statistics().gadget_batches,
            2,
            "the fixture must actually be staged for this test to mean anything"
        );
        for values in [
            [Fr::from(0u64), Fr::from(7u64)],
            [Fr::from(3u64), Fr::from(5u64)],
            [Fr::from(11u64), Fr::from(0u64)],
        ] {
            assert_matches_plain("gadget_staged_test", &program, &values);
        }
    }

    #[test]
    fn fused_iszero_reveal_matches_plain_for_zero_and_nonzero() {
        let program = compiled::<Fr>("gadget_iszero_reveal_test");
        assert_eq!(program.statistics().fused_is_zero_reveal_batches, 1);
        assert_matches_plain(
            "gadget_iszero_reveal_test",
            &program,
            &[Fr::from(0u64), Fr::from(7u64)],
        );
    }

    #[test]
    fn fused_isequal_reveal_matches_plain_for_shared_and_mixed_operands() {
        let program = compiled::<Fr>("gadget_isequal_reveal_test");
        assert_eq!(program.statistics().fused_is_zero_reveal_batches, 1);
        for values in [
            [Fr::from(5u64), Fr::from(5u64), Fr::from(5u64)],
            [Fr::from(4u64), Fr::from(10u64), Fr::from(4u64)],
            [Fr::from(4u64), Fr::from(4u64), Fr::from(10u64)],
        ] {
            assert_matches_plain("gadget_isequal_reveal_test", &program, &values);
        }
    }

    #[test]
    fn wide_round_vector_products_match_the_plain_driver() {
        let program = compiled::<Fr>("wide_sum");
        let values: Vec<Fr> = (1..=8).map(Fr::from).collect();
        assert_matches_plain("wide_sum", &program, &values);
    }

    #[test]
    fn all_public_gadget_uses_the_plain_path_under_shamir() {
        use circom_mpc_compiler::OptLevel;

        let mut cfg = config();
        cfg.opt_level = OptLevel::O2;
        let program =
            circom_mpc_compiler::compile::<Fr>(circuit_path("gadget_public_test"), &cfg).unwrap();
        assert_matches_plain(
            "gadget_public_test",
            &program,
            &[Fr::from(0u64), Fr::from(9u64)],
        );
    }

    /// Preparation is not free under Shamir, unlike rep3: the driver reserves correlated randomness
    /// before the run. Measured against `mpc-core`, that costs no round at (3, 1) and one at (5,
    /// 2), the same for every party and for programs with or without gadgets.
    fn preparation_rounds(sharing: (usize, usize)) -> usize {
        match sharing {
            (3, 1) => 0,
            (5, 2) => 1,
            other => panic!("no measured preparation cost for sharing {other:?}"),
        }
    }

    /// One shared multiplication round plus `Vm::run`'s closing witness-split open. Degree
    /// reduction is asymmetric (the king receives first), so a party can finish a round earlier
    /// than the king: the critical path is the maximum, and no party exceeds it.
    #[test]
    fn run_costs_the_expected_rounds_on_the_critical_path() {
        let program = compiled::<Fr>("wide_sum");
        assert_eq!(program.statistics().gadget_batches, 0);
        let values: Vec<Fr> = (1..=8).map(Fr::from).collect();
        let expected = plain_witness(&program, &values);

        for sharing in SHARINGS {
            let (witness, rounds) =
                shamir_fixtures::run_witness_counted(&program, &values, sharing);
            assert_eq!(witness, expected, "sharing {sharing:?}");
            for party in &rounds {
                assert_eq!(
                    party.preparation,
                    preparation_rounds(sharing),
                    "sharing {sharing:?}"
                );
                assert!(
                    (1..=2).contains(&party.online),
                    "sharing {sharing:?}: {party:?}"
                );
            }
            let critical_path = rounds.iter().map(|party| party.online).max().unwrap();
            assert_eq!(critical_path, 2, "sharing {sharing:?}");
        }
    }

    /// The fused reveal itself costs one round; `Vm::run`'s own closing open of the public-witness
    /// prefix (here, the constant plus main's two revealed outputs) costs a second.
    #[test]
    fn fused_iszero_reveal_costs_two_online_rounds() {
        let program = compiled::<Fr>("gadget_iszero_reveal_test");
        let values = [Fr::from(0u64), Fr::from(7u64)];
        for sharing in SHARINGS {
            let (_, rounds) = shamir_fixtures::run_witness_counted(&program, &values, sharing);
            for party in &rounds {
                assert_eq!(party.online, 2, "sharing {sharing:?}");
                assert_eq!(
                    party.preparation,
                    preparation_rounds(sharing),
                    "sharing {sharing:?}"
                );
            }
        }
    }

    /// As above: one round for the three fused sites, one for `Vm::run`'s closing open.
    #[test]
    fn three_fused_isequal_reveal_sites_cost_two_online_rounds() {
        let program = compiled::<Fr>("gadget_isequal_reveal_test");
        let values = [Fr::from(4u64), Fr::from(10u64), Fr::from(4u64)];
        for sharing in SHARINGS {
            let (_, rounds) = shamir_fixtures::run_witness_counted(&program, &values, sharing);
            for party in &rounds {
                assert_eq!(party.online, 2, "sharing {sharing:?}");
            }
        }
    }

    /// The state outlives a run: a second run on it, and pairs the caller reserved on it for what
    /// follows (the proof, say), must not make the driver's own accounting fail.
    #[test]
    fn a_reused_state_with_pairs_reserved_for_later_runs_twice() {
        let program = compiled::<Fr>("gadget_staged_test");
        let values = [Fr::from(3u64), Fr::from(5u64)];
        let expected = plain_witness(&program, &values);
        for sharing in SHARINGS {
            let shares = shamir_fixtures::share_inputs(&program, &values, sharing);
            let witnesses: Vec<_> = std::thread::scope(|scope| {
                LocalNetwork::new(sharing.0)
                    .into_iter()
                    .zip(&shares)
                    .map(|(net, own)| {
                        let (program, values) = (&program, &values);
                        scope.spawn(move || {
                            let mut state = shamir_fixtures::fresh_state(&net, sharing).unwrap();
                            state.reserve(&net, 7).unwrap();
                            let mut run = || {
                                let vm = Vm::shamir(program, &net, &mut state).unwrap();
                                let mut next = own.iter();
                                let inputs = program
                                    .classify_inputs(values, |_v| *next.next().unwrap())
                                    .unwrap();
                                vm.run(&inputs).unwrap()
                            };
                            run();
                            run()
                        })
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .map(|handle| handle.join().unwrap())
                    .collect()
            });
            assert_eq!(
                shamir_fixtures::combine_witness(witnesses, sharing.1),
                expected,
                "sharing {sharing:?}"
            );
        }
    }

    /// An execution error (here, a wrong input count) must not touch the network during the run.
    #[test]
    fn execution_error_costs_no_communication() {
        let program = compiled::<Fr>("wide_sum");
        for sharing in SHARINGS {
            let errors: Vec<(String, usize)> = std::thread::scope(|scope| {
                LocalNetwork::new(sharing.0)
                    .into_iter()
                    .map(CountingNet::new)
                    .map(|net| {
                        let program = &program;
                        scope.spawn(move || {
                            let mut state = shamir_fixtures::fresh_state(&net, sharing).unwrap();
                            let vm = Vm::shamir(program, &net, &mut state).unwrap();
                            net.reset();
                            let no_inputs: Vec<InputValue<Fr, ShamirPrimeFieldShare<Fr>>> =
                                Vec::new();
                            let error = vm.run(&no_inputs).unwrap_err().to_string();
                            (error, net.rounds())
                        })
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .map(|handle| handle.join().unwrap())
                    .collect()
            });
            for (error, rounds) in &errors {
                assert_eq!(*rounds, 0, "sharing {sharing:?}: {error}");
                assert!(!error.is_empty(), "sharing {sharing:?}");
            }
        }
    }

    /// A public gadget result feeding one of two same-round secret products used to make
    /// `wide_schedule` reorder the round's `MulLocal`s without its operand table, so the VM
    /// rejected the program on every run. It must run, and Shamir must agree with plain and with
    /// circom.
    #[test]
    fn reordered_round_operands_run_under_plain_and_shamir() {
        use circom_mpc_compiler::OptLevel;

        for opt_level in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut cfg = config();
            cfg.opt_level = opt_level;
            let program =
                circom_mpc_compiler::compile::<Fr>(circuit_path("wide_schedule_round_order"), &cfg)
                    .unwrap();
            assert_eq!(program.statistics().multiplication_rounds, 1);
            assert_eq!(program.statistics().multiplication_elements, 2);

            // [p, a, b, c, d]; o = [(a + (p == 0)) * b, c * d]
            for (values, expected) in [
                ([0u64, 3, 5, 7, 11], [20u64, 77]),
                ([9, 3, 5, 7, 11], [15, 77]),
                ([0, 0, 2, 0, 4], [2, 0]),
            ] {
                let values = values.map(Fr::from);
                let plain = plain_witness(&program, &values);
                assert_eq!(
                    &plain[1..3],
                    &expected.map(Fr::from),
                    "{opt_level:?} {values:?}"
                );
                for sharing in SHARINGS {
                    assert_eq!(
                        shamir_fixtures::run_witness(&program, &values, sharing),
                        plain,
                        "{opt_level:?} {values:?} sharing {sharing:?}"
                    );
                }
            }
        }
    }
}
