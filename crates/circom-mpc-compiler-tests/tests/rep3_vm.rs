//! Proves `Rep3Driver` against real 3-party rep3 execution: secret-share an input, run the same
//! `Program` on three threads over `mpc_net::local::LocalNetwork`, reconstruct the witness, and
//! compare against the plain driver's - this is what proves the rep3 driver agrees with the plain
//! one on genuinely secret-shared data, not just in the clear. `tests/proving.rs`'s prove+verify
//! tests are the value oracle for both drivers.
use ark_bn254::Fr;
use circom_mpc_compiler::CompilerConfig;
use circom_mpc_compiler_tests::fixtures::rep3::{run_witness, share_inputs};
use circom_mpc_vm::Vm;
use mpc_core::protocols::rep3::{
    Rep3PrimeFieldShare, Rep3State, combine_field_elements, conversion::A2BType,
};
use mpc_net::local::LocalNetwork;

mod common;

use common::{circuit_path, libs_path};

fn config() -> CompilerConfig {
    let mut config = CompilerConfig::default();
    config.link_library.push(libs_path());
    config
}

/// Stitches one party's opened `public_inputs` prefix (identical across parties) back together
/// with the three parties' secret-shared remainders - the full flat witness, in original witness
/// order, for comparison against a plain-driver oracle.
fn combine_witness<F: circom_mpc_vm::VmField>(
    w0: circom_mpc_vm::Witness<F, Rep3PrimeFieldShare<F>>,
    w1: circom_mpc_vm::Witness<F, Rep3PrimeFieldShare<F>>,
    w2: circom_mpc_vm::Witness<F, Rep3PrimeFieldShare<F>>,
) -> Vec<F> {
    let mut full = w0.public_inputs;
    full.extend(combine_field_elements(
        &w0.witness,
        &w1.witness,
        &w2.witness,
    ));
    full
}

common::both_fields! {
    /// `(p - 1) * 3 = -3 (mod p)`: a product that wraps around the field's modulus, so a driver
    /// reducing modulo the wrong prime, or not at all, gets a different value.
    #[test]
    fn products_reduce_modulo_the_field() {
        let program =
            circom_mpc_compiler::compile::<Fr>(circuit_path("multiplier2"), &config()).unwrap();
        let values = [-Fr::from(1u64), Fr::from(3u64)];
        let plain = {
            let inputs = program.classify_inputs(&values, |v| v);
            Vm::plain(&program).run(&inputs).unwrap().into_full()
        };
        assert_eq!(plain[1], -Fr::from(3u64));
        assert_eq!(run_witness(&program, &values), plain);
    }

    /// Staged batching under a real network - the test that proves batch interleaving works.
    /// `PlainDriver` cannot detect a mis-ordered batch (its `reshare` is the identity and slots
    /// start zeroed); against three real parties the same bug deadlocks or diverges.
    #[test]
    fn staged_gadget_matches_the_plain_driver_under_rep3() {
        let program =
            circom_mpc_compiler::compile::<Fr>(circuit_path("gadget_staged_test"), &config())
                .unwrap();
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
            let plain = {
                let inputs = program.classify_inputs(&values, |v| v);
                Vm::plain(&program).run(&inputs).unwrap().into_full()
            };
            assert_eq!(run_witness(&program, &values), plain, "inputs {values:?}");
        }
    }

    #[test]
    fn fused_iszero_reveal_matches_plain_for_zero_and_nonzero() {
        let program = circom_mpc_compiler::compile::<Fr>(
            circuit_path("gadget_iszero_reveal_test"),
            &config(),
        )
        .unwrap();
        assert_eq!(program.statistics().gadget_batches, 1);
        assert_eq!(program.statistics().fused_is_zero_reveal_batches, 1);
        assert_eq!(program.statistics().gadget_sites, 2);

        let values = [Fr::from(0u64), Fr::from(7u64)];
        let plain = {
            let inputs = program.classify_inputs(&values, |v| v);
            Vm::plain(&program).run(&inputs).unwrap().into_full()
        };
        assert_eq!(run_witness(&program, &values), plain, "inputs {values:?}");
    }

    #[test]
    fn fused_isequal_reveal_matches_plain_for_shared_and_mixed_operands() {
        let program = circom_mpc_compiler::compile::<Fr>(
            circuit_path("gadget_isequal_reveal_test"),
            &config(),
        )
        .unwrap();
        assert_eq!(program.statistics().gadget_batches, 1);
        assert_eq!(program.statistics().fused_is_zero_reveal_batches, 1);
        assert_eq!(program.statistics().gadget_sites, 3);

        for (values, expected) in [
            (
                [Fr::from(5u64), Fr::from(5u64), Fr::from(5u64)],
                [1u64, 1, 1],
            ),
            // Circom orders public inputs first: [clear, secret[0], secret[1]].
            (
                [Fr::from(4u64), Fr::from(10u64), Fr::from(4u64)],
                [0u64, 0, 1],
            ),
            (
                [Fr::from(4u64), Fr::from(4u64), Fr::from(10u64)],
                [0u64, 1, 0],
            ),
        ] {
            let plain = {
                let inputs = program.classify_inputs(&values, |v| v);
                Vm::plain(&program).run(&inputs).unwrap().into_full()
            };
            assert_eq!(
                &plain[1..4],
                &expected.map(Fr::from),
                "main equality outputs for {values:?}"
            );
            assert_eq!(run_witness(&program, &values), plain, "inputs {values:?}");
        }
    }

    /// The fused reveal itself costs one round; `Vm::run`'s own closing open of the public-witness
    /// prefix (here, the constant plus main's two revealed outputs) costs a second.
    #[test]
    fn fused_iszero_reveal_costs_two_online_rounds() {
        use circom_mpc_compiler_tests::fixtures::rep3::run_witness_counted;

        let program = circom_mpc_compiler::compile::<Fr>(
            circuit_path("gadget_iszero_reveal_test"),
            &config(),
        )
        .unwrap();
        let (_, _, online) = run_witness_counted(&program, &[Fr::from(0u64), Fr::from(7u64)]);
        assert_eq!(online, [2, 2, 2]);
    }

    /// As above: one round for the three fused sites, one for `Vm::run`'s closing open.
    #[test]
    fn three_fused_isequal_reveal_sites_cost_two_online_rounds() {
        use circom_mpc_compiler_tests::fixtures::rep3::run_witness_counted;

        let program = circom_mpc_compiler::compile::<Fr>(
            circuit_path("gadget_isequal_reveal_test"),
            &config(),
        )
        .unwrap();
        let values = [Fr::from(4u64), Fr::from(10u64), Fr::from(4u64)];
        let (_, _, online) = run_witness_counted(&program, &values);
        assert_eq!(online, [2, 2, 2]);
    }

    #[test]
    fn wide_round_vector_products_match_the_plain_driver() {
        let program =
            circom_mpc_compiler::compile::<Fr>(circuit_path("wide_sum"), &config()).unwrap();
        assert_eq!(program.statistics().multiplication_rounds, 1);
        assert_eq!(program.statistics().multiplication_elements, 4);
        let values: Vec<Fr> = (1..=8).map(Fr::from).collect();
        let plain = {
            let inputs = program.classify_inputs(&values, |v| v);
            Vm::plain(&program).run(&inputs).unwrap().into_full()
        };
        assert_eq!(run_witness(&program, &values), plain);
    }

    #[test]
    fn all_public_gadget_uses_the_plain_path_under_rep3() {
        use circom_mpc_compiler::OptLevel;

        let mut cfg = config();
        cfg.opt_level = OptLevel::O2;
        let program =
            circom_mpc_compiler::compile::<Fr>(circuit_path("gadget_public_test"), &cfg).unwrap();
        let values = [Fr::from(0u64), Fr::from(9u64)];
        let plain = {
            let inputs = program.classify_inputs(&values, |v| v);
            Vm::plain(&program).run(&inputs).unwrap().into_full()
        };
        assert_eq!(run_witness(&program, &values), plain);
    }

    /// `Vm::rep3` preparation must be communication-free, and a successful run costs exactly the
    /// expected two rounds (one shared multiplication, one closing witness-split open). Reusing a
    /// `Vm` is no longer something to test here at all: `run(self)` consumes it, so a second call
    /// is a compile error, not a runtime "spent" rejection.
    #[test]
    fn preparation_is_free_and_run_costs_the_expected_rounds() {
        use circom_mpc_vm::counting_net::CountingNet;

        let program =
            circom_mpc_compiler::compile::<Fr>(circuit_path("wide_sum"), &config()).unwrap();
        assert_eq!(program.statistics().gadget_batches, 0);
        let values: Vec<Fr> = (1..=8).map(Fr::from).collect();
        let shares = share_inputs(&program, &values);
        let networks: Vec<_> = LocalNetwork::new(3)
            .into_iter()
            .map(CountingNet::new)
            .collect();

        struct PartyRun {
            witness: circom_mpc_vm::Witness<Fr, Rep3PrimeFieldShare<Fr>>,
            preparation_rounds: usize,
            online_rounds: usize,
        }

        let runs: Vec<PartyRun> = std::thread::scope(|scope| {
            networks
                .into_iter()
                .enumerate()
                .map(|(party, net)| {
                    let program = &program;
                    let shares = &shares;
                    let values = &values;
                    scope.spawn(move || {
                        let mut state = Rep3State::new(&net, A2BType::default()).unwrap();
                        net.reset();
                        let mut next = 0;
                        let inputs = program.classify_inputs(values, |_| {
                            let share = shares[next][party];
                            next += 1;
                            share
                        });

                        let vm = Vm::rep3(program, &net, &mut state).unwrap();
                        let preparation_rounds = net.rounds();
                        let before_run = net.rounds();
                        let witness = vm.run(&inputs).unwrap();
                        let online_rounds = net.rounds() - before_run;

                        PartyRun {
                            witness,
                            preparation_rounds,
                            online_rounds,
                        }
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });

        for run in &runs {
            assert_eq!(run.preparation_rounds, 0);
            assert_eq!(run.online_rounds, 2);
        }

        let [w0, w1, w2] = runs
            .into_iter()
            .map(|run| run.witness)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap_or_else(|_| unreachable!("exactly three parties"));
        let got = combine_witness(w0, w1, w2);
        let expected_inputs = program.classify_inputs(&values, |value| value);
        let expected = Vm::plain(&program)
            .run(&expected_inputs)
            .unwrap()
            .into_full();
        assert_eq!(got, expected);
    }

    /// An execution error (here, a wrong input count) must not touch the network at all.
    #[test]
    fn execution_error_costs_no_communication() {
        use circom_mpc_vm::counting_net::CountingNet;

        let program =
            circom_mpc_compiler::compile::<Fr>(circuit_path("wide_sum"), &config()).unwrap();
        assert_eq!(program.statistics().gadget_batches, 0);
        let networks: Vec<_> = LocalNetwork::new(3)
            .into_iter()
            .map(CountingNet::new)
            .collect();

        struct PartyRun {
            error_rounds: usize,
            execution_error: String,
        }

        let runs: Vec<PartyRun> = std::thread::scope(|scope| {
            networks
                .into_iter()
                .map(|net| {
                    let program = &program;
                    scope.spawn(move || {
                        let mut state = Rep3State::new(&net, A2BType::default()).unwrap();
                        net.reset();
                        let vm = Vm::rep3(program, &net, &mut state).unwrap();

                        let before_error = net.rounds();
                        let no_inputs: Vec<circom_mpc_vm::InputValue<Fr, Rep3PrimeFieldShare<Fr>>> =
                            Vec::new();
                        let execution_error = vm.run(&no_inputs).unwrap_err().to_string();
                        let error_rounds = net.rounds() - before_error;

                        PartyRun {
                            error_rounds,
                            execution_error,
                        }
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });

        for run in &runs {
            assert_eq!(run.error_rounds, 0);
            assert!(
                run.execution_error.contains("expected 8 inputs, got 0"),
                "{}",
                run.execution_error
            );
        }
    }

    /// A public gadget result feeding one of two same-round secret products used to make
    /// `wide_schedule` reorder the round's `MulLocal`s without its operand table, so the VM
    /// rejected the program on every run. It must run, and rep3 must agree with plain and with
    /// circom.
    #[test]
    fn reordered_round_operands_run_under_plain_and_rep3() {
        for opt_level in [
            circom_mpc_compiler::OptLevel::O0,
            circom_mpc_compiler::OptLevel::O1,
            circom_mpc_compiler::OptLevel::O2,
        ] {
            let mut config = config();
            config.opt_level = opt_level;
            let program = circom_mpc_compiler::compile::<Fr>(
                circuit_path("wide_schedule_round_order"),
                &config,
            )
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
                let plain = {
                    let inputs = program.classify_inputs(&values, |v| v);
                    Vm::plain(&program)
                        .run(&inputs)
                        .unwrap_or_else(|e| panic!("{opt_level:?}: plain run failed: {e:?}"))
                        .into_full()
                };
                assert_eq!(
                    &plain[1..3],
                    &expected.map(Fr::from),
                    "{opt_level:?} {values:?}"
                );
                assert_eq!(
                    run_witness(&program, &values),
                    plain,
                    "{opt_level:?} {values:?}"
                );
            }
        }
    }
}

// The tests below run BN254's `TACEO_PRECOMPUTATION_Poseidon2` and compare against BN254's
// `Poseidon2`, so they run over BN254 only.

/// The network rounds each phase of one party's [`run_precomputed`] run cost.
struct PrecomputedParty {
    precompute_rounds: usize,
    online_rounds: usize,
}

/// Runs `program` on `values` over real 3-party rep3 in two phases: `precompute` gets each party's
/// input shares (in `share_inputs` order) and builds its [`circom_mpc_vm::GadgetPrecomputation`]
/// over its own network rounds - exactly what a host would do before the values it hashes even
/// exist as circuit inputs - then `Vm::run` consumes it. Returns the reconstructed witness and
/// every party's [`PrecomputedParty`].
fn run_precomputed(
    program: &circom_mpc_program::Program<Fr>,
    values: &[Fr],
    precompute: impl Fn(
        &[Rep3PrimeFieldShare<Fr>],
        &circom_mpc_vm::counting_net::CountingNet<LocalNetwork>,
        &mut Rep3State,
    ) -> circom_mpc_vm::GadgetPrecomputation<Rep3PrimeFieldShare<Fr>>
    + Sync,
) -> (Vec<Fr>, Vec<PrecomputedParty>) {
    let shares = share_inputs(program, values);
    let runs: Vec<_> = std::thread::scope(|scope| {
        LocalNetwork::new(3)
            .into_iter()
            .map(circom_mpc_vm::counting_net::CountingNet::new)
            .enumerate()
            .map(|(party, net)| {
                let shares = &shares;
                let precompute = &precompute;
                scope.spawn(move || {
                    let mut state = Rep3State::new(&net, A2BType::default()).unwrap();
                    let my_shares: Vec<_> = shares.iter().map(|s| s[party]).collect();

                    net.reset();
                    let precomputation = precompute(&my_shares, &net, &mut state);
                    let precompute_rounds = net.rounds();

                    net.reset();
                    let vm = Vm::rep3(program, &net, &mut state)
                        .unwrap()
                        .with_precomputation(precomputation);
                    let mut my_shares = my_shares.into_iter();
                    let inputs = program
                        .classify_inputs(values, |_v| my_shares.next().unwrap())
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
    let [w0, w1, w2] = witnesses
        .try_into()
        .unwrap_or_else(|_| unreachable!("exactly three parties"));
    (combine_witness(w0, w1, w2), parties)
}

/// `circuit`'s full witness for `values` under `PlainDriver` - the reference a precomputed rep3
/// run must reconstruct.
fn plain_witness(circuit: &str, values: &[Fr]) -> Vec<Fr> {
    let program = circom_mpc_compiler::compile::<Fr>(circuit_path(circuit), &config()).unwrap();
    let inputs = program.classify_inputs(values, |v| v);
    Vm::plain(&program).run(&inputs).unwrap().into_full()
}

/// Precomputing a Poseidon2 permutation with [`circom_mpc_vm::gadgets::poseidon2::Poseidon2Service`]
/// and handing the trace to the host removes that permutation's rounds from the proof run
/// entirely, which is the whole point of `TACEO_PRECOMPUTATION_Poseidon2`. The precompute phase
/// still pays for the permutation once (3 preprocessing + `8 + partial_rounds(t)` online); the
/// proof run's own online round count for the permutation itself drops to zero, leaving only
/// `Vm::run`'s own closing open of the public-witness prefix (the constant plus the 3 revealed
/// outputs). The reconstructed witness still matches the ordinary driver-serviced `Poseidon2`
/// circuit run under `PlainDriver`.
#[test]
fn precomputing_poseidon2_removes_its_rounds_from_the_proof_run() {
    use circom_mpc_vm::{GadgetPrecomputation, InputValue, gadgets::poseidon2::Poseidon2Service};

    let program = circom_mpc_compiler::compile::<Fr>(
        circuit_path("precomputation_poseidon2_test"),
        &config(),
    )
    .unwrap();
    let values = [Fr::from(1u64), Fr::from(2u64), Fr::from(3u64)];

    // The proof run: preparing `Rep3Driver` derives a zero Poseidon2 mask budget (its only
    // Poseidon2 batch is host-precomputed, not driver-serviced), and running it makes no further
    // network calls for that site at all.
    let (witness, parties) = run_precomputed(&program, &values, |shares, net, state| {
        let mut service = Poseidon2Service::new(3, 1, net, state).unwrap();
        let states: Vec<_> = shares.iter().copied().map(InputValue::Secret).collect();
        let mut precomputation = GadgetPrecomputation::new();
        precomputation.push_batch(service.trace(3, &states, net, state).unwrap());
        service.finish().unwrap();
        precomputation
    });

    for party in &parties {
        assert_eq!(
            party.precompute_rounds,
            3 + 8 + 56,
            "Poseidon2(t=3) has 56 partial rounds"
        );
        assert_eq!(
            party.online_rounds, 1,
            "no driver-serviced Poseidon2 batch should remain in the proof run - the one round \
             left is Vm::run's own closing witness-split open"
        );
    }
    assert_eq!(witness, plain_witness("gadget_poseidon2_test", &values));
}

/// The same setup as [`precomputing_poseidon2_removes_its_rounds_from_the_proof_run`], but the
/// precomputed site's own input mixes Public and Shared - `a` is a genuinely public value, so
/// [`Poseidon2Service::trace`] promotes it to a trivial share (no network cost) instead of the
/// host secret-sharing it.
#[test]
fn precomputed_poseidon2_promotes_a_public_input_to_a_trivial_share() {
    use circom_mpc_vm::{GadgetPrecomputation, InputValue, gadgets::poseidon2::Poseidon2Service};

    let program = circom_mpc_compiler::compile::<Fr>(
        circuit_path("precomputation_mixed_domain_test"),
        &config(),
    )
    .unwrap();
    let values = [Fr::from(1u64), Fr::from(2u64), Fr::from(3u64)];

    // `share_inputs` only secret-shares `Bank::Shared` inputs - `a` is `Bank::Public`, so each
    // party's shares cover just `b` and `c`, in that order.
    let (witness, _) = run_precomputed(&program, &values, |shares, net, state| {
        assert_eq!(shares.len(), 2, "only b and c are Shared");
        let mut service = Poseidon2Service::new(3, 1, net, state).unwrap();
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
    assert_eq!(
        witness,
        plain_witness("gadget_poseidon2_mixed_domain_test", &values)
    );
}
