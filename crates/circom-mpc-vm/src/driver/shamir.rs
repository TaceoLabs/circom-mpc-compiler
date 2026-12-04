//! Real `n`-party Shamir execution over `mpc_net`/`mpc_core`, for any threshold `t` with
//! `2t + 1 <= n`. `Share = ShamirPrimeFieldShare<Fr>`.
//!
//! Multiplications and the gadgets that open products consume correlated randomness pairs;
//! gadgets that need the bits of a value decompose it with an edaBit and move every bit back into
//! the field with a daBit. [`budget::ShamirBudget`] counts all of that from the program, and
//! [`ShamirDriver::new`] prepares it before the first instruction runs, so the online phase never
//! generates randomness. [`VmDriver::finish`] checks that the count was exact.

mod budget;
#[cfg(test)]
mod fixtures;

use ark_bn254::Fr;
use circom_mpc_program::Program;
use mpc_core::protocols::shamir::{
    self, ShamirPrimeFieldShare, ShamirState, network::ShamirNetworkExt as _,
};
use mpc_net::Network;

use self::budget::ShamirBudget;
use super::{IsZeroRevealTrace, VmDriver};
use crate::gadgets::{self, BitPools, poseidon2};

/// One freshly prepared Shamir VM execution. The network connection and [`ShamirState`] are
/// borrowed so callers can reuse those long-lived resources, but this driver and its pools are
/// deliberately one-shot: construct a new [`Self::new`] for every [`crate::Vm::shamir`].
pub struct ShamirDriver<'a, N: Network> {
    /// The network connection to the other parties.
    pub net: &'a N,
    /// This party's Shamir protocol state.
    pub state: &'a mut ShamirState<Fr>,
    pools: BitPools,
    poseidon2: poseidon2::ShamirPoseidon2Preprocessing,
}

impl<'a, N: Network> ShamirDriver<'a, N> {
    /// Derives what `program` draws from the state and prepares all of it: one reservation of
    /// correlated randomness pairs, then the edaBits, the daBits and the Poseidon2 masks. The
    /// derived budget is runtime state and is not part of program serialization.
    ///
    /// # Errors
    ///
    /// Returns an error if the budget can't be derived or preparing any of the pools fails.
    pub fn new(
        net: &'a N,
        state: &'a mut ShamirState<Fr>,
        program: &Program,
    ) -> eyre::Result<Self> {
        let budget = ShamirBudget::of(program)?;
        state.reserve(net, budget.total_pairs(state.threshold)?)?;
        let mut pools = BitPools::default();
        pools.edabits.prepare(budget.edabits, net, state)?;
        pools.dabits.prepare(budget.dabits, net, state)?;
        let poseidon2 = poseidon2::preprocess_shamir(budget.poseidon2_masks, net, state)?;
        Ok(Self {
            net,
            state,
            pools,
            poseidon2,
        })
    }

    /// The parties whose digest differs from `digest`, given every party's digest by id.
    fn disagreeing(digests: &[[u8; 32]], digest: [u8; 32]) -> Vec<usize> {
        digests
            .iter()
            .enumerate()
            .filter(|(_, peer)| **peer != digest)
            .map(|(party, _)| party)
            .collect()
    }

    /// Verifies that the bit pools were used up exactly: no value took bits that were not
    /// prepared, and none were left over.
    fn ensure_pools_exact(&self) -> eyre::Result<()> {
        let BitPools { edabits, dabits } = &self.pools;
        eyre::ensure!(
            edabits.shortfall() == 0 && dabits.shortfall() == 0,
            "Shamir budget too small: {} edaBits and {} daBits were generated online",
            edabits.shortfall(),
            dabits.shortfall()
        );
        eyre::ensure!(
            edabits.is_empty() && dabits.is_empty(),
            "Shamir budget too large: {} edaBits and {} daBits were never used",
            edabits.len(),
            dabits.len()
        );
        Ok(())
    }
}

impl<N: Network> VmDriver for ShamirDriver<'_, N> {
    type Share = ShamirPrimeFieldShare<Fr>;

    fn finish(&mut self) -> eyre::Result<()> {
        self.poseidon2.ensure_consumed()?;
        self.ensure_pools_exact()?;
        eyre::ensure!(
            self.state.pairs_used() == self.state.reserved(),
            "Shamir budget mismatch: {} correlated randomness pairs consumed, {} reserved",
            self.state.pairs_used(),
            self.state.reserved()
        );
        Ok(())
    }

    /// One broadcast round of 32 bytes per link: send `digest` to every other party and compare
    /// theirs. Every party that sees a mismatch aborts, so a single disagreeing party stops all.
    fn check_agreement(&mut self, digest: [u8; 32]) -> eyre::Result<()> {
        let digests = self.net.broadcast(self.state.num_parties, digest)?;
        let disagreeing = Self::disagreeing(&digests, digest);
        eyre::ensure!(
            disagreeing.is_empty(),
            "consistency check failed: party {} disagrees with {:?} on the program or the public \
             inputs",
            self.net.id(),
            disagreeing
        );
        Ok(())
    }

    fn promote(&mut self, value: Fr) -> Self::Share {
        shamir::arithmetic::promote_to_trivial_share(value)
    }

    fn open(&mut self, shares: &[Self::Share]) -> eyre::Result<Vec<Fr>> {
        shamir::arithmetic::open_vec(shares, self.net, self.state)
    }

    fn add_ss(&mut self, a: &Self::Share, b: &Self::Share) -> Self::Share {
        shamir::arithmetic::add(*a, *b)
    }

    fn sub_ss(&mut self, a: &Self::Share, b: &Self::Share) -> Self::Share {
        shamir::arithmetic::sub(*a, *b)
    }

    fn add_sp(&mut self, a: &Self::Share, b: Fr) -> Self::Share {
        shamir::arithmetic::add_public(*a, b)
    }

    fn sub_sp(&mut self, a: &Self::Share, b: Fr) -> Self::Share {
        shamir::arithmetic::add_public(*a, -b)
    }

    fn sub_ps(&mut self, a: Fr, b: &Self::Share) -> Self::Share {
        shamir::arithmetic::add_public(shamir::arithmetic::neg(*b), a)
    }

    fn mul_sp(&mut self, a: &Self::Share, b: Fr) -> Self::Share {
        shamir::arithmetic::mul_public(*a, b)
    }

    fn mul_vec(&mut self, a: &[Self::Share], b: &[Self::Share]) -> eyre::Result<Vec<Self::Share>> {
        shamir::arithmetic::mul_vec(a, b, self.net, self.state)
    }

    fn poseidon2_requested_traces(
        &mut self,
        t: usize,
        states: &[Self::Share],
        result_requests: &[u32],
        result_offsets: &[u32],
    ) -> eyre::Result<Vec<Self::Share>> {
        poseidon2::shamir_trace_requested_preprocessed(
            t,
            states,
            self.net,
            self.state,
            &mut self.poseidon2,
            result_requests,
            result_offsets,
        )
    }

    fn num2bits_traces(
        &mut self,
        n: usize,
        inputs: &[Self::Share],
    ) -> eyre::Result<Vec<Self::Share>> {
        gadgets::num2bits::shamir_trace(n, inputs, self.net, self.state, &mut self.pools)
    }

    fn is_zero_traces(&mut self, inputs: &[Self::Share]) -> eyre::Result<Vec<Self::Share>> {
        gadgets::iszero::shamir_trace(inputs, self.net, self.state, &mut self.pools)
    }

    fn is_zero_reveal_traces(
        &mut self,
        inputs: &[Self::Share],
    ) -> eyre::Result<Vec<IsZeroRevealTrace<Self::Share>>> {
        gadgets::iszero::shamir_masked_reveal_trace(inputs, self.net, self.state)
    }

    fn alias_check_traces(&mut self, inputs: &[Self::Share]) -> eyre::Result<Vec<Self::Share>> {
        gadgets::aliascheck::shamir_trace(inputs, self.net, self.state, &mut self.pools)
    }
}

#[cfg(test)]
mod tests {
    use mpc_net::local::LocalNetwork;

    use super::{
        fixtures::{Step, batch, program},
        *,
    };
    use crate::gadgets::test_support::{SHAMIR_SHARINGS, run_shamir_networked};

    type Driver<'a> = ShamirDriver<'a, LocalNetwork>;

    /// A program that draws nothing, so a driver for it starts with empty pools and no reservation.
    fn drawing_nothing() -> Program {
        program(Vec::new(), &[], &[])
    }

    /// Runs `f` on every party with a fresh driver for [`drawing_nothing`]. `f` must check its own
    /// result: a failing assertion panics the party thread and fails the test.
    fn on_every_party(
        values: &[Fr],
        f: impl Fn(&LocalNetwork, ShamirDriver<'_, LocalNetwork>, &[ShamirPrimeFieldShare<Fr>]) + Sync,
    ) {
        let program = drawing_nothing();
        for (parties, threshold) in SHAMIR_SHARINGS {
            run_shamir_networked(
                LocalNetwork::new(parties),
                threshold,
                values,
                |net, state, _pools, shares| {
                    let driver = ShamirDriver::new(net, state, &program)?;
                    f(net, driver, shares);
                    Ok(shares.to_vec())
                },
            );
        }
    }

    #[test]
    fn finish_accepts_a_run_that_drew_exactly_what_was_prepared() {
        on_every_party(&[], |_, mut driver, _| {
            driver.finish().expect("an exactly prepared run finishes");
        });
    }

    #[test]
    fn finish_rejects_bits_generated_online() {
        on_every_party(&[Fr::from(5u64)], |net, mut driver, shares| {
            gadgets::num2bits::shamir_trace(12, shares, net, driver.state, &mut driver.pools)
                .expect("decomposing with empty pools falls back to online bits");
            let error = driver
                .finish()
                .expect_err("the pools were drawn from online")
                .to_string();
            assert!(error.contains("Shamir budget too small"), "{error}");
        });
    }

    #[test]
    fn finish_rejects_bits_that_were_never_used() {
        on_every_party(&[], |net, mut driver, _| {
            driver
                .pools
                .edabits
                .prepare(1, net, driver.state)
                .expect("preparing one edaBit succeeds");
            let error = driver
                .finish()
                .expect_err("an edaBit was left over")
                .to_string();
            assert!(error.contains("Shamir budget too large"), "{error}");
        });
    }

    #[test]
    fn finish_rejects_reserved_pairs_that_were_never_consumed() {
        on_every_party(&[], |net, mut driver, _| {
            driver
                .state
                .reserve(net, 3)
                .expect("reserving three pairs succeeds");
            let error = driver
                .finish()
                .expect_err("three reserved pairs were left over")
                .to_string();
            assert!(error.contains("Shamir budget mismatch"), "{error}");
        });
    }

    #[test]
    fn finish_rejects_poseidon2_masks_that_were_never_used() {
        on_every_party(&[], |net, mut driver, _| {
            let pairs =
                poseidon2::preprocessing_pairs(2).expect("two masks need a small number of pairs");
            driver
                .state
                .reserve(net, pairs)
                .expect("reserving the mask pairs succeeds");
            driver.poseidon2 = poseidon2::preprocess_shamir(2, net, driver.state)
                .expect("preparing two masks succeeds");
            let error = driver
                .finish()
                .expect_err("two masks were left over")
                .to_string();
            assert!(error.contains("mask pool consumption mismatch"), "{error}");
        });
    }

    #[test]
    fn new_prepares_what_the_program_draws() {
        let program = program(
            vec![batch(
                circom_mpc_program::BatchKind::Gadget(circom_mpc_program::GadgetKind::IsZero),
                2,
                circom_mpc_program::Bank::Shared,
            )],
            &[3],
            &[Step::Gadget(0), Step::Round(0)],
        );
        for (parties, threshold) in SHAMIR_SHARINGS {
            run_shamir_networked(
                LocalNetwork::new(parties),
                threshold,
                &[],
                |net, state, _pools, _shares| {
                    let driver = ShamirDriver::new(net, state, &program)?;
                    // Two IsZero sites: an edaBit and a daBit each. Online pairs are the two of
                    // each site and the three operands of the round; the daBits take `t` each.
                    assert_eq!(driver.pools.edabits.len(), 2);
                    assert_eq!(driver.pools.dabits.len(), 2);
                    assert_eq!(driver.state.reserved(), 2 * 2 + 3 + 2 * threshold);
                    Ok(Vec::new())
                },
            );
        }
    }

    #[test]
    fn disagreeing_names_the_parties_whose_digest_differs() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_eq!(Driver::disagreeing(&[a, a, a], a), Vec::<usize>::new());
        assert_eq!(Driver::disagreeing(&[a, b, a, b], a), vec![1, 3]);
    }
}
