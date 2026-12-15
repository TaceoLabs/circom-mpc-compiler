//! Shared test harness for running a compiled `Program` under real 3-party rep3.

/// The 3-party in-process rep3 harness shared by the integration tests: secret-share the inputs, run
/// the same `Program` on three threads over `mpc_net::local::LocalNetwork`, and reconstruct the
/// witness.
#[cfg(feature = "local")]
pub mod rep3 {
    use circom_mpc_program::{Bank, Program};
    use circom_mpc_vm::{Vm, VmField};
    use mpc_core::protocols::rep3::{
        Rep3PrimeFieldShare, Rep3State, combine_field_elements, conversion::A2BType,
        share_field_element,
    };
    use mpc_net::local::LocalNetwork;

    /// Stitches one party's opened `public_inputs` prefix (identical across parties) back together
    /// with the three parties' secret-shared remainders, reconstructing the full flat witness in
    /// original witness order.
    fn combine_witness<F: VmField>(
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

    /// One `[share; 3]` triple per `Shared`-domain input, in the order `Program::classify_inputs`
    /// visits them - each party takes its own component.
    pub fn share_inputs<F: VmField>(
        program: &Program<F>,
        values: &[F],
    ) -> Vec<[Rep3PrimeFieldShare<F>; 3]> {
        let mut rng = rand::thread_rng();
        program
            .input_domains()
            .iter()
            .zip(values)
            .filter(|(bank, _)| matches!(bank, Bank::Shared))
            .map(|(_, &v)| share_field_element(v, &mut rng))
            .collect()
    }

    /// Runs `values` through real 3-party rep3 and returns the reconstructed witness.
    pub fn run_witness<F: VmField>(program: &Program<F>, values: &[F]) -> Vec<F> {
        run_witness_with_shares(program, values, &share_inputs(program, values))
    }

    /// [`run_witness`] with caller-supplied input shares, for callers that reuse the same shares
    /// across repeated runs instead of resharing every time.
    pub fn run_witness_with_shares<F: VmField>(
        program: &Program<F>,
        values: &[F],
        shares: &[[Rep3PrimeFieldShare<F>; 3]],
    ) -> Vec<F> {
        let networks = LocalNetwork::new(3);
        let witnesses: Vec<_> = std::thread::scope(|scope| {
            networks
                .into_iter()
                .enumerate()
                .map(|(party, net)| {
                    scope.spawn(move || {
                        let mut state = Rep3State::new(&net, A2BType::default()).unwrap();
                        let vm = Vm::rep3(program, &net, &mut state).unwrap();
                        let mut next = 0;
                        let inputs = program
                            .classify_inputs(values, |_v| {
                                let s = shares[next][party];
                                next += 1;
                                s
                            })
                            .unwrap();
                        vm.run(&inputs).unwrap()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });

        let [w0, w1, w2] = witnesses
            .try_into()
            .unwrap_or_else(|_| unreachable!("exactly three parties"));
        combine_witness(w0, w1, w2)
    }

    /// [`run_witness`], additionally reporting each party's network rounds, split into
    /// (driver preparation, online execution). Online now includes the closing `open` of the
    /// public-witness prefix that `Vm::run` performs internally.
    pub fn run_witness_counted<F: VmField>(
        program: &Program<F>,
        values: &[F],
    ) -> (Vec<F>, [usize; 3], [usize; 3]) {
        run_counted(program, values, false)
    }

    /// [`run_witness_counted`] through [`Vm::run_checked`], so online rounds include the
    /// cross-party consistency check.
    pub fn run_witness_counted_checked<F: VmField>(
        program: &Program<F>,
        values: &[F],
    ) -> (Vec<F>, [usize; 3], [usize; 3]) {
        run_counted(program, values, true)
    }

    /// Runs [`Vm::run_checked`] on three parties, where party `i` uses `programs[i]` and the
    /// public inputs in `values[i]`. Secret inputs are shared from `values[0]` according to
    /// `programs[0]`, so all three programs must declare the same input domains. Returns each
    /// party's own result, so a test can check that every party aborts.
    pub fn run_checked_per_party<F: VmField>(
        programs: [&Program<F>; 3],
        values: [&[F]; 3],
    ) -> [eyre::Result<circom_mpc_vm::Witness<F, Rep3PrimeFieldShare<F>>>; 3] {
        let shares = share_inputs(programs[0], values[0]);
        let networks = LocalNetwork::new(3);
        let results: Vec<_> = std::thread::scope(|scope| {
            networks
                .into_iter()
                .enumerate()
                .map(|(party, net)| {
                    let shares = &shares;
                    scope.spawn(move || {
                        let program = programs[party];
                        let mut state = Rep3State::new(&net, A2BType::default())?;
                        let vm = Vm::rep3(program, &net, &mut state)?;
                        let mut next = 0;
                        let inputs = program.classify_inputs(values[party], |_v| {
                            let s = shares[next][party];
                            next += 1;
                            s
                        })?;
                        vm.run_checked(&inputs)
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        results
            .try_into()
            .unwrap_or_else(|_| unreachable!("exactly three parties"))
    }

    fn run_counted<F: VmField>(
        program: &Program<F>,
        values: &[F],
        checked: bool,
    ) -> (Vec<F>, [usize; 3], [usize; 3]) {
        use circom_mpc_vm::counting_net::CountingNet;

        let shares = share_inputs(program, values);
        let networks: Vec<_> = LocalNetwork::new(3)
            .into_iter()
            .map(CountingNet::new)
            .collect();
        let results: Vec<_> = std::thread::scope(|scope| {
            networks
                .into_iter()
                .enumerate()
                .map(|(party, net)| {
                    let shares = &shares;
                    scope.spawn(move || {
                        let mut state = Rep3State::new(&net, A2BType::default()).unwrap();
                        net.reset();
                        let vm = Vm::rep3(program, &net, &mut state).unwrap();
                        let preparation = net.rounds();
                        net.reset();
                        let mut next = 0;
                        let inputs = program
                            .classify_inputs(values, |_v| {
                                let s = shares[next][party];
                                next += 1;
                                s
                            })
                            .unwrap();
                        let witness = if checked {
                            vm.run_checked(&inputs).unwrap()
                        } else {
                            vm.run(&inputs).unwrap()
                        };
                        (witness, preparation, net.rounds())
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });

        let [(w0, p0, o0), (w1, p1, o1), (w2, p2, o2)] = results
            .try_into()
            .unwrap_or_else(|_| unreachable!("exactly three parties"));
        (combine_witness(w0, w1, w2), [p0, p1, p2], [o0, o1, o2])
    }
}

/// The `n`-party in-process Shamir harness: the counterpart of [`rep3`] for any number of parties
/// and any threshold `t` with `1 <= t` and `2t + 1 <= n`.
#[cfg(feature = "local")]
pub mod shamir {
    use circom_mpc_program::{Bank, Program};
    use circom_mpc_vm::{Vm, VmField, Witness};
    use mpc_core::protocols::shamir::{
        self, ShamirPreprocessing, ShamirPrimeFieldShare, ShamirState,
    };
    use mpc_net::local::LocalNetwork;

    /// The sharings the tests run at: `(parties, threshold)`.
    pub const SHARINGS: [(usize, usize); 2] = [(3, 1), (5, 2)];

    /// A fresh [`ShamirState`] for this party, with no preprocessing: everything the VM needs is
    /// prepared by its driver.
    pub fn fresh_state<F: VmField, N: mpc_net::Network>(
        net: &N,
        (parties, threshold): (usize, usize),
    ) -> eyre::Result<ShamirState<F>> {
        let preprocessing = ShamirPreprocessing::new(parties, threshold, 0, net)?;
        Ok(ShamirState::from(preprocessing))
    }

    /// One row per party, holding that party's share of every `Shared`-domain input, in the order
    /// `Program::classify_inputs` visits them.
    pub fn share_inputs<F: VmField>(
        program: &Program<F>,
        values: &[F],
        (parties, threshold): (usize, usize),
    ) -> Vec<Vec<ShamirPrimeFieldShare<F>>> {
        let shared: Vec<F> = program
            .input_domains()
            .iter()
            .zip(values)
            .filter(|(bank, _)| matches!(bank, Bank::Shared))
            .map(|(_, &v)| v)
            .collect();
        shamir::share_field_elements(&shared, threshold, parties, &mut rand::thread_rng())
    }

    /// Stitches the parties' identical `public_inputs` prefix back together with their
    /// secret-shared remainders, reconstructing the full flat witness in original witness order.
    pub fn combine_witness<F: VmField>(
        witnesses: Vec<Witness<F, ShamirPrimeFieldShare<F>>>,
        threshold: usize,
    ) -> Vec<F> {
        let coeffs: Vec<usize> = (1..=witnesses.len()).collect();
        let mut full = witnesses[0].public_inputs.clone();
        let shares: Vec<_> = witnesses.into_iter().map(|w| w.witness).collect();
        full.extend(
            shamir::combine_field_elements(&shares, &coeffs, threshold)
                .expect("every party returned a witness of the same length"),
        );
        full
    }

    /// Runs `values` through a real Shamir execution and returns the reconstructed witness.
    ///
    /// # Panics
    ///
    /// Panics if any party fails.
    pub fn run_witness<F: VmField>(
        program: &Program<F>,
        values: &[F],
        sharing: (usize, usize),
    ) -> Vec<F> {
        let shares = share_inputs(program, values, sharing);
        let witnesses: Vec<_> = std::thread::scope(|scope| {
            LocalNetwork::new(sharing.0)
                .into_iter()
                .zip(&shares)
                .map(|(net, own)| {
                    scope.spawn(move || {
                        let mut state = fresh_state(&net, sharing).unwrap();
                        let vm = Vm::shamir(program, &net, &mut state).unwrap();
                        let mut next = own.iter();
                        let inputs = program
                            .classify_inputs(values, |_v| *next.next().unwrap())
                            .unwrap();
                        vm.run(&inputs).unwrap()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        combine_witness(witnesses, sharing.1)
    }

    /// The network rounds one party spent, split at the end of `Vm::prepare`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Rounds {
        /// Driver preparation: the correlated randomness, edaBits, daBits and Poseidon2 masks.
        pub preparation: usize,
        /// `Vm::run`, including its closing open of the public-witness prefix.
        pub online: usize,
    }

    /// [`run_witness`], additionally reporting every party's [`Rounds`]. Degree reduction is
    /// asymmetric (the king receives first), so the parties' counts can differ: the critical path
    /// is the maximum.
    ///
    /// # Panics
    ///
    /// Panics if any party fails.
    pub fn run_witness_counted<F: VmField>(
        program: &Program<F>,
        values: &[F],
        sharing: (usize, usize),
    ) -> (Vec<F>, Vec<Rounds>) {
        use circom_mpc_vm::counting_net::CountingNet;

        let shares = share_inputs(program, values, sharing);
        let runs: Vec<_> = std::thread::scope(|scope| {
            LocalNetwork::new(sharing.0)
                .into_iter()
                .map(CountingNet::new)
                .zip(&shares)
                .map(|(net, own)| {
                    scope.spawn(move || {
                        let mut state = fresh_state(&net, sharing).unwrap();
                        let mut vm = Vm::shamir(program, &net, &mut state).unwrap();
                        net.reset();
                        vm.prepare().unwrap();
                        let preparation = net.rounds();
                        net.reset();
                        let mut next = own.iter();
                        let inputs = program
                            .classify_inputs(values, |_v| *next.next().unwrap())
                            .unwrap();
                        let witness = vm.run(&inputs).unwrap();
                        let rounds = Rounds {
                            preparation,
                            online: net.rounds(),
                        };
                        (witness, rounds)
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        let (witnesses, rounds): (Vec<_>, Vec<_>) = runs.into_iter().unzip();
        (combine_witness(witnesses, sharing.1), rounds)
    }

    /// Runs [`Vm::run_checked`] on every party, where party `i` uses `programs[i]` and the public
    /// inputs in `values[i]`. Secret inputs are shared from `values[0]` according to
    /// `programs[0]`, so all programs must declare the same input domains. Returns each party's
    /// own result, so a test can check that every party aborts.
    ///
    /// # Panics
    ///
    /// Panics if `programs` and `values` do not both have one entry per party.
    pub fn run_checked_per_party<F: VmField>(
        programs: &[&Program<F>],
        values: &[&[F]],
        threshold: usize,
    ) -> Vec<eyre::Result<Witness<F, ShamirPrimeFieldShare<F>>>> {
        let parties = programs.len();
        assert_eq!(values.len(), parties, "one value list per party");
        let sharing = (parties, threshold);
        let shares = share_inputs(programs[0], values[0], sharing);
        std::thread::scope(|scope| {
            LocalNetwork::new(parties)
                .into_iter()
                .zip(&shares)
                .enumerate()
                .map(|(party, (net, own))| {
                    scope.spawn(move || {
                        let program = programs[party];
                        let mut state = fresh_state(&net, sharing)?;
                        let vm = Vm::shamir(program, &net, &mut state)?;
                        let mut next = own.iter();
                        let inputs =
                            program.classify_inputs(values[party], |_v| *next.next().unwrap())?;
                        vm.run_checked(&inputs)
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        })
    }
}
