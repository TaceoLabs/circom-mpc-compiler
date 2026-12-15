//! The five precomputation gadgets this compiler knows how to run, both plain and batched rep3 MPC.

pub(crate) mod aliascheck;
pub(crate) mod iszero;
mod linear;
pub(crate) mod num2bits;
pub mod poseidon2;

use std::num::NonZeroUsize;

use mpc_core::protocols::shamir::{ShamirPrimeFieldShare, ShamirState, bits};

use crate::VmField;

/// The threshold of `state`, which must be at least 1: with a threshold of 0 every share is the
/// secret itself, so every single party would learn all the values it holds a share of.
///
/// # Errors
///
/// Returns an error if the threshold is 0.
pub(crate) fn shamir_threshold<F: VmField>(state: &ShamirState<F>) -> eyre::Result<NonZeroUsize> {
    NonZeroUsize::new(state.threshold).ok_or_else(|| {
        eyre::eyre!(
            "Shamir threshold 0 gives no privacy: every share would be the secret itself, use a \
             threshold of at least 1"
        )
    })
}

/// The preprocessed bit material the Shamir gadgets draw on: an edaBit per decomposed value and a
/// daBit per bit moved between GF(2^8) and the field.
#[derive(Default)]
pub(crate) struct BitPools<F: VmField> {
    /// edaBits, which mask one decomposition each.
    pub(crate) edabits: bits::EdaBits<F>,
    /// daBits, which convert one bit each.
    pub(crate) dabits: bits::DaBits<F>,
}

impl<F: VmField> BitPools<F> {
    /// The `num_bits` low bits of every value, least significant first, one value after the
    /// other: `bits::decompose` without a `Vec` per value.
    fn decompose<N: mpc_net::Network>(
        &mut self,
        values: &[ShamirPrimeFieldShare<F>],
        num_bits: usize,
        net: &N,
        state: &mut ShamirState<F>,
    ) -> eyre::Result<Vec<ShamirPrimeFieldShare<F>>> {
        let selection = bits::decompose_binary(values, num_bits, &mut self.edabits, net, state)?;
        let (masks, dabits) = self.dabits.take(selection.len(), net, state)?;
        let opened = selection.open_masked(&masks, net, state.dealing())?;
        Ok(bits::unmask(&opened, &dabits))
    }
}

/// Batched arithmetic-to-binary conversion using the strategy selected on
/// [`mpc_core::protocols::rep3::Rep3State`].
///
/// `mpc-core` exposes a selector for one value, but its vector conversion API does not. Keeping the
/// selection here lets every VM gadget preserve circuit-wide batching without silently forcing the
/// high-round Direct protocol when the driver requested Yao.
fn a2b_many_selector<F: VmField, N: mpc_net::Network>(
    inputs: &[mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>],
    net: &N,
    state: &mut mpc_core::protocols::rep3::Rep3State,
) -> eyre::Result<Vec<mpc_core::protocols::rep3::Rep3UintShare<F>>> {
    use mpc_core::protocols::rep3::conversion::{self, A2BType};

    match state.a2b_type {
        A2BType::Direct => conversion::a2b_many(inputs, net, state),
        A2BType::Yao => conversion::a2y2b_many(inputs, net, state),
    }
}

/// Shared 3-party rep3 test harness for this module's own unit tests - each gadget's `rep3_trace`
/// is checked against its `plain_trace` twin on the same plaintext input, secret-shared and
/// reconstructed via real `LocalNetwork` execution. Not a value oracle (that lives in the
/// compiler-tests crate) - just proof the two implementations agree. [`run3_counted`] also reports
/// the round count each gadget's own tests pin.
#[cfg(test)]
pub(crate) mod test_support {
    use ark_bn254::Fr;
    use mpc_core::protocols::{
        rep3::{
            Rep3PrimeFieldShare, Rep3State, combine_field_elements, conversion::A2BType,
            share_field_element,
        },
        shamir::{self, ShamirPreprocessing, ShamirPrimeFieldShare, ShamirState},
    };
    use mpc_net::{Network, local::LocalNetwork};
    use rand::thread_rng;

    use super::BitPools;
    use crate::counting_net::CountingNet;

    /// Secret-shares `values` and runs `f` on each of the 3 parties' own network/state/shares,
    /// reconstructing the returned shares back into plaintext. Generic over the network type so the
    /// same closure serves both this and [`run3_counted`].
    fn run_networked<N: Network>(
        networks: Vec<N>,
        values: &[Fr],
        a2b_type: A2BType,
        f: impl Fn(
            &N,
            &mut Rep3State,
            &[Rep3PrimeFieldShare<Fr>],
        ) -> eyre::Result<Vec<Rep3PrimeFieldShare<Fr>>>
        + Sync,
    ) -> (Vec<Fr>, Vec<N>) {
        let mut rng = thread_rng();
        let shares: Vec<[Rep3PrimeFieldShare<Fr>; 3]> = values
            .iter()
            .map(|&v| share_field_element(v, &mut rng))
            .collect();

        let (witnesses, networks): (Vec<Vec<Rep3PrimeFieldShare<Fr>>>, Vec<N>) =
            std::thread::scope(|scope| {
                let handles: Vec<_> = networks
                    .into_iter()
                    .enumerate()
                    .map(|(party, net)| {
                        let shares = &shares;
                        let f = &f;
                        scope.spawn(move || {
                            let mut state = Rep3State::new(&net, a2b_type).expect(
                                "constructing Rep3State from a fresh LocalNetwork does not fail",
                            );
                            let own_shares: Vec<_> = shares.iter().map(|s| s[party]).collect();
                            let witness = f(&net, &mut state, &own_shares)
                                .expect("the test closure must succeed on well-formed shares");
                            (witness, net)
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("a test party thread must not panic"))
                    .unzip()
            });

        let [r0, r1, r2]: [Vec<Rep3PrimeFieldShare<Fr>>; 3] =
            witnesses
                .try_into()
                .unwrap_or_else(|w: Vec<Vec<Rep3PrimeFieldShare<Fr>>>| {
                    panic!("expected exactly 3 parties, got {}", w.len())
                });
        (combine_field_elements(&r0, &r1, &r2), networks)
    }

    /// [`run_networked`] over a plain `LocalNetwork`, discarding round counts - the common case for
    /// tests that only check plain/rep3 agreement.
    pub(crate) fn run3(
        values: &[Fr],
        f: impl Fn(
            &LocalNetwork,
            &mut Rep3State,
            &[Rep3PrimeFieldShare<Fr>],
        ) -> eyre::Result<Vec<Rep3PrimeFieldShare<Fr>>>
        + Sync,
    ) -> Vec<Fr> {
        run3_with_a2b(values, A2BType::default(), f)
    }

    /// The explicit-conversion-strategy form of [`run3`].
    pub(crate) fn run3_with_a2b(
        values: &[Fr],
        a2b_type: A2BType,
        f: impl Fn(
            &LocalNetwork,
            &mut Rep3State,
            &[Rep3PrimeFieldShare<Fr>],
        ) -> eyre::Result<Vec<Rep3PrimeFieldShare<Fr>>>
        + Sync,
    ) -> Vec<Fr> {
        run_networked(LocalNetwork::new(3), values, a2b_type, f).0
    }

    /// Per-party round counts for a three-party local execution.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct RoundCounts {
        pub(crate) by_party: [usize; 3],
    }

    impl RoundCounts {
        pub(crate) fn max(self) -> usize {
            self.by_party.into_iter().max().unwrap_or(0)
        }
    }

    /// [`run_networked`] over a [`CountingNet`]-wrapped `LocalNetwork`, returning the maximum of all
    /// three parties' measured round counts for `f` alone. The counter is reset right after
    /// `Rep3State::new`'s one-time correlated-randomness setup (2 rounds, spent before `f` ever
    /// runs), so the count reflects the gadget, not the harness.
    pub(crate) fn run3_counted(
        values: &[Fr],
        f: impl Fn(
            &CountingNet<LocalNetwork>,
            &mut Rep3State,
            &[Rep3PrimeFieldShare<Fr>],
        ) -> eyre::Result<Vec<Rep3PrimeFieldShare<Fr>>>
        + Sync,
    ) -> (Vec<Fr>, usize) {
        let (result, rounds) = run3_counted_with_a2b(values, A2BType::default(), f);
        (result, rounds.max())
    }

    /// The explicit-conversion-strategy form of [`run3_counted`], retaining all three parties'
    /// counters so asymmetric protocols are judged by their actual critical path.
    pub(crate) fn run3_counted_with_a2b(
        values: &[Fr],
        a2b_type: A2BType,
        f: impl Fn(
            &CountingNet<LocalNetwork>,
            &mut Rep3State,
            &[Rep3PrimeFieldShare<Fr>],
        ) -> eyre::Result<Vec<Rep3PrimeFieldShare<Fr>>>
        + Sync,
    ) -> (Vec<Fr>, RoundCounts) {
        let networks: Vec<_> = LocalNetwork::new(3)
            .into_iter()
            .map(CountingNet::new)
            .collect();
        let (result, networks) = run_networked(networks, values, a2b_type, |net, state, shares| {
            net.reset();
            f(net, state, shares)
        });
        let by_party = networks
            .iter()
            .map(CountingNet::rounds)
            .collect::<Vec<_>>()
            .try_into()
            .expect("LocalNetwork always has exactly three parties");
        (result, RoundCounts { by_party })
    }

    /// The `(parties, threshold)` pairs the Shamir tests run at: the smallest sharing, and one
    /// with more parties and a higher threshold.
    pub(crate) const SHAMIR_SHARINGS: [(usize, usize); 2] = [(3, 1), (5, 2)];

    /// Secret-shares `values` with Shamir at `threshold` over `networks` (one per party), runs
    /// `f` on each party's own network/state/bit pools/shares and reconstructs what it returns.
    pub(crate) fn run_shamir_networked<N: Network>(
        networks: Vec<N>,
        threshold: usize,
        values: &[Fr],
        f: impl Fn(
            &N,
            &mut ShamirState<Fr>,
            &mut BitPools<Fr>,
            &[ShamirPrimeFieldShare<Fr>],
        ) -> eyre::Result<Vec<ShamirPrimeFieldShare<Fr>>>
        + Sync,
    ) -> (Vec<Fr>, Vec<N>) {
        let parties = networks.len();
        let shares = shamir::share_field_elements(values, threshold, parties, &mut thread_rng());
        let (witnesses, networks): (Vec<Vec<ShamirPrimeFieldShare<Fr>>>, Vec<N>) =
            std::thread::scope(|scope| {
                let handles: Vec<_> = networks
                    .into_iter()
                    .zip(&shares)
                    .map(|(net, own_shares)| {
                        let f = &f;
                        scope.spawn(move || {
                            let preprocessing = ShamirPreprocessing::new(
                                parties, threshold, 0, &net,
                            )
                            .expect("preprocessing over a fresh LocalNetwork does not fail");
                            let mut state = ShamirState::from(preprocessing);
                            let mut pools = BitPools::default();
                            let witness = f(&net, &mut state, &mut pools, own_shares)
                                .expect("the test closure must succeed on well-formed shares");
                            (witness, net)
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("a test party thread must not panic"))
                    .unzip()
            });
        let coeffs: Vec<usize> = (1..=parties).collect();
        let combined = shamir::combine_field_elements(&witnesses, &coeffs, threshold)
            .expect("every party returned the same number of shares");
        (combined, networks)
    }

    /// What a gadget run draws, in the units `ShamirDriver::new` prepares them in.
    #[derive(Clone, Copy)]
    pub(crate) struct Draw {
        pub(crate) edabits: usize,
        pub(crate) dabits: usize,
        /// Pairs the gadget consumes online, on top of the ones its daBits consume.
        pub(crate) online_pairs: usize,
    }

    /// Prepares `draw` the way `ShamirDriver::new` does: one reservation of pairs, then the
    /// edaBits and the daBits. Gadget round counts are only meaningful once this is done, since a
    /// short pool would generate its randomness online.
    pub(crate) fn prepare<N: Network>(
        draw: Draw,
        net: &N,
        state: &mut ShamirState<Fr>,
        pools: &mut BitPools<Fr>,
    ) -> eyre::Result<()> {
        let dabit_pairs = draw
            .dabits
            .checked_mul(state.threshold)
            .ok_or_else(|| eyre::eyre!("daBit pairs overflow"))?;
        state.reserve(net, draw.online_pairs + dabit_pairs)?;
        pools.edabits.prepare(draw.edabits, net, state)?;
        pools.dabits.prepare(draw.dabits, net, state)?;
        Ok(())
    }

    /// [`run_shamir_networked`] over [`CountingNet`]s, returning every party's rounds. The counter
    /// is not reset for `f`: it calls [`prepare`], then `net.reset()`, so the count reflects the
    /// gadget alone.
    pub(crate) fn run_shamir_counted(
        (parties, threshold): (usize, usize),
        values: &[Fr],
        f: impl Fn(
            &CountingNet<LocalNetwork>,
            &mut ShamirState<Fr>,
            &mut BitPools<Fr>,
            &[ShamirPrimeFieldShare<Fr>],
        ) -> eyre::Result<Vec<ShamirPrimeFieldShare<Fr>>>
        + Sync,
    ) -> (Vec<Fr>, Vec<usize>) {
        let networks = LocalNetwork::new(parties)
            .into_iter()
            .map(CountingNet::new)
            .collect();
        let (result, networks) = run_shamir_networked(networks, threshold, values, f);
        (result, networks.iter().map(CountingNet::rounds).collect())
    }

    /// [`run_shamir_networked`] over a plain `LocalNetwork` of `parties` parties.
    pub(crate) fn run_shamir(
        (parties, threshold): (usize, usize),
        values: &[Fr],
        f: impl Fn(
            &LocalNetwork,
            &mut ShamirState<Fr>,
            &mut BitPools<Fr>,
            &[ShamirPrimeFieldShare<Fr>],
        ) -> eyre::Result<Vec<ShamirPrimeFieldShare<Fr>>>
        + Sync,
    ) -> Vec<Fr> {
        run_shamir_networked(LocalNetwork::new(parties), threshold, values, f).0
    }
}
