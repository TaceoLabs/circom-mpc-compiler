//! Real `n`-party Shamir execution over `mpc_net`/`mpc_core`, for any threshold `t` with
//! `1 <= t` and `2t + 1 <= n`. `Share = ShamirPrimeFieldShare<F>`.
//!
//! Multiplications and the gadgets that open products consume correlated randomness pairs;
//! gadgets that need the bits of a value decompose it with an edaBit and move every bit back into
//! the field with a daBit. `budget::ShamirBudget` counts all of that from the program, and
//! [`VmDriver::prepare`] generates it before the first instruction runs. Every draw is then
//! checked against what is left before it runs, so a program that draws more than was counted
//! fails at that draw instead of generating the missing randomness online, and
//! [`VmDriver::finish`] checks that the count was exact.

mod budget;
#[cfg(test)]
mod fixtures;

use std::num::NonZeroUsize;

use circom_mpc_program::{BatchKind, GadgetKind, Program};
use mpc_core::protocols::shamir::{
    self, ShamirPrimeFieldShare, ShamirState, network::ShamirNetworkExt as _,
};
use mpc_net::Network;

use self::budget::{PerSite, ShamirBudget};
use super::{IsZeroRevealTrace, VmDriver};
use crate::{
    VmField,
    gadgets::{self, BitPools, aliascheck, poseidon2},
};

/// One Shamir VM execution. The network connection and [`ShamirState`] are borrowed so callers
/// can reuse those long-lived resources, but this driver and its pools are deliberately one-shot:
/// [`crate::Vm::shamir`] constructs a fresh one for every run.
pub struct ShamirDriver<'a, F: VmField, N: Network> {
    /// The network connection to the other parties.
    net: &'a N,
    /// This party's Shamir protocol state.
    state: &'a mut ShamirState<F>,
    /// The threshold of `state`.
    threshold: NonZeroUsize,
    phase: Phase,
    pools: BitPools<F>,
    poseidon2: poseidon2::ShamirPoseidon2Preprocessing<F>,
}

/// How far a driver is into its one run.
#[derive(Clone, Copy)]
enum Phase {
    /// Nothing was generated yet: what [`VmDriver::prepare`] will generate.
    Planned(ShamirBudget),
    /// Everything was generated. The state may be shared with other runs and protocols, so the
    /// pairs of this run are counted from where the state stood when it was prepared.
    Prepared {
        /// [`ShamirState::pairs_used`] before this run consumed its first pair.
        pairs_start: usize,
        /// The pairs this run consumes, preprocessing included.
        pairs: usize,
    },
}

impl<'a, N: Network, F: VmField> ShamirDriver<'a, F, N> {
    /// Derives what `program` draws from the state. Nothing is generated and no message is sent
    /// before [`VmDriver::prepare`], so the parties can first agree on what they run. The derived
    /// budget is runtime state and is not part of program serialization.
    ///
    /// # Errors
    ///
    /// Returns an error if the threshold of `state` is 0 or the budget can't be derived.
    pub fn new(
        net: &'a N,
        state: &'a mut ShamirState<F>,
        program: &Program<F>,
    ) -> eyre::Result<Self> {
        let threshold = gadgets::shamir_threshold(state)?;
        let budget = ShamirBudget::of(program)?;
        Ok(Self {
            net,
            state,
            threshold,
            phase: Phase::Planned(budget),
            pools: BitPools::default(),
            poseidon2: poseidon2::ShamirPoseidon2Preprocessing::empty(),
        })
    }

    /// The pairs this run was budgeted, and how many of them it has consumed so far.
    fn pairs_budgeted_and_consumed(&self) -> eyre::Result<(usize, usize)> {
        let Phase::Prepared { pairs_start, pairs } = self.phase else {
            eyre::bail!("the Shamir driver was used before it was prepared");
        };
        Ok((pairs, self.state.pairs_used() - pairs_start))
    }

    /// Fails if what is left of the prepared material does not cover `sites` sites of `per_site`.
    /// Called before every draw: `mpc-core` would otherwise generate what is missing on the spot,
    /// in extra rounds of a run that [`VmDriver::finish`] then rejects anyway.
    fn ensure_prepared(&self, per_site: PerSite, sites: usize) -> eyre::Result<()> {
        let draw = per_site.times(sites)?;
        let (pairs, consumed) = self.pairs_budgeted_and_consumed()?;
        let BitPools { edabits, dabits } = &self.pools;
        let pairs_left = pairs.saturating_sub(consumed);
        eyre::ensure!(
            draw.edabits <= edabits.len()
                && draw.dabits <= dabits.len()
                && draw.online_pairs <= pairs_left,
            "Shamir budget exhausted: a draw of {} edaBits, {} daBits and {} pairs exceeds the \
             {} edaBits, {} daBits and {} pairs left",
            draw.edabits,
            draw.dabits,
            draw.online_pairs,
            edabits.len(),
            dabits.len(),
            pairs_left
        );
        Ok(())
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

/// `digest` bound to the sharing, so parties that agree on the program but not on the number of
/// parties or the threshold disagree on the result.
fn sharing_digest(digest: [u8; 32], parties: usize, threshold: NonZeroUsize) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let as_u64 = |count: usize| u64::try_from(count).expect("a party count fits in u64");
    let mut hasher = Sha256::new();
    hasher.update(b"taceo-circom-mpc-vm/shamir-sharing/v1\0");
    hasher.update(digest);
    hasher.update(as_u64(parties).to_le_bytes());
    hasher.update(as_u64(threshold.get()).to_le_bytes());
    <[u8; 32]>::from(hasher.finalize())
}

/// The parties whose digest differs from `digest`, given every party's digest by id.
fn disagreeing_parties(digests: &[[u8; 32]], digest: [u8; 32]) -> Vec<usize> {
    digests
        .iter()
        .enumerate()
        .filter(|(_, peer)| **peer != digest)
        .map(|(party, _)| party)
        .collect()
}

impl<N: Network, F: VmField> VmDriver for ShamirDriver<'_, F, N> {
    type Field = F;
    type Share = ShamirPrimeFieldShare<F>;

    /// One reservation of correlated randomness pairs, then the edaBits, the daBits and the
    /// Poseidon2 masks. Does nothing when called again.
    fn prepare(&mut self) -> eyre::Result<()> {
        let Phase::Planned(budget) = self.phase else {
            return Ok(());
        };
        let (net, pairs) = (self.net, budget.total_pairs(self.threshold)?);
        let pairs_start = self.state.pairs_used();
        self.state.reserve(net, pairs)?;
        self.pools
            .edabits
            .prepare(budget.edabits, net, self.state)?;
        self.pools.dabits.prepare(budget.dabits, net, self.state)?;
        self.poseidon2 = poseidon2::preprocess_shamir(budget.poseidon2_masks, net, self.state)?;
        self.phase = Phase::Prepared { pairs_start, pairs };
        Ok(())
    }

    /// Checks the pairs this run consumed against its budget. Pairs that another run or protocol
    /// consumed or reserved on the same state do not count.
    fn finish(&mut self) -> eyre::Result<()> {
        let (pairs, consumed) = self.pairs_budgeted_and_consumed()?;
        self.poseidon2.ensure_consumed()?;
        self.ensure_pools_exact()?;
        eyre::ensure!(
            consumed == pairs,
            "Shamir budget mismatch: {consumed} correlated randomness pairs consumed, {pairs} \
             budgeted"
        );
        Ok(())
    }

    /// One broadcast round of 32 bytes per link: send `digest`, bound to the number of parties
    /// and the threshold, to every other party and compare theirs. Every party that sees a
    /// mismatch aborts, so a single disagreeing party stops all.
    fn check_agreement(&mut self, digest: [u8; 32]) -> eyre::Result<()> {
        let digest = sharing_digest(digest, self.state.num_parties, self.threshold);
        let digests = self.net.broadcast(self.state.num_parties, digest)?;
        let disagreeing = disagreeing_parties(&digests, digest);
        eyre::ensure!(
            disagreeing.is_empty(),
            "consistency check failed: party {} disagrees with {:?} on the program, the public \
             inputs or the sharing",
            self.net.id(),
            disagreeing
        );
        Ok(())
    }

    fn promote(&mut self, value: F) -> Self::Share {
        shamir::arithmetic::promote_to_trivial_share(value)
    }

    fn open(&mut self, shares: &[Self::Share]) -> eyre::Result<Vec<F>> {
        shamir::arithmetic::open_vec(shares, self.net, self.state)
    }

    fn add_ss(&mut self, a: &Self::Share, b: &Self::Share) -> Self::Share {
        shamir::arithmetic::add(*a, *b)
    }

    fn sub_ss(&mut self, a: &Self::Share, b: &Self::Share) -> Self::Share {
        shamir::arithmetic::sub(*a, *b)
    }

    fn add_sp(&mut self, a: &Self::Share, b: F) -> Self::Share {
        shamir::arithmetic::add_public(*a, b)
    }

    fn sub_sp(&mut self, a: &Self::Share, b: F) -> Self::Share {
        shamir::arithmetic::add_public(*a, -b)
    }

    fn sub_ps(&mut self, a: F, b: &Self::Share) -> Self::Share {
        shamir::arithmetic::add_public(shamir::arithmetic::neg(*b), a)
    }

    fn mul_sp(&mut self, a: &Self::Share, b: F) -> Self::Share {
        shamir::arithmetic::mul_public(*a, b)
    }

    fn mul_vec(&mut self, a: &[Self::Share], b: &[Self::Share]) -> eyre::Result<Vec<Self::Share>> {
        self.ensure_prepared(PerSite::MULTIPLICATION, a.len())?;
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
        let kind = BatchKind::Gadget(GadgetKind::Num2Bits { n });
        self.ensure_prepared(PerSite::of::<F>(kind), inputs.len())?;
        gadgets::num2bits::shamir_trace(n, inputs, self.net, self.state, &mut self.pools)
    }

    fn is_zero_traces(&mut self, inputs: &[Self::Share]) -> eyre::Result<Vec<Self::Share>> {
        let kind = BatchKind::Gadget(GadgetKind::IsZero);
        self.ensure_prepared(PerSite::of::<F>(kind), inputs.len())?;
        gadgets::iszero::shamir_trace(inputs, self.net, self.state, &mut self.pools)
    }

    fn is_zero_reveal_traces(
        &mut self,
        inputs: &[Self::Share],
    ) -> eyre::Result<Vec<IsZeroRevealTrace<Self::Field, Self::Share>>> {
        self.ensure_prepared(PerSite::of::<F>(BatchKind::IsZeroReveal), inputs.len())?;
        gadgets::iszero::shamir_masked_reveal_trace(inputs, self.net, self.state)
    }

    fn alias_check_traces(&mut self, inputs: &[Self::Share]) -> eyre::Result<Vec<Self::Share>> {
        let kind = BatchKind::Gadget(GadgetKind::AliasCheck);
        self.ensure_prepared(PerSite::of::<F>(kind), inputs.len() / aliascheck::INPUTS)?;
        aliascheck::shamir_trace(inputs, self.net, self.state, &mut self.pools)
    }
}

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;
    use mpc_net::local::LocalNetwork;

    use super::{fixtures::Step, *};
    use crate::gadgets::test_support::{self, SHAMIR_SHARINGS};

    /// A program that draws nothing, so a driver for it starts with empty pools and no reservation.
    fn drawing_nothing() -> Program<Fr> {
        fixtures::program(Vec::new(), &[], &[])
    }

    /// Runs `f` on every party with a prepared driver for [`drawing_nothing`]. `f` must check its
    /// own result: a failing assertion panics the party thread and fails the test.
    fn on_every_party(
        values: &[Fr],
        f: impl Fn(&LocalNetwork, ShamirDriver<'_, Fr, LocalNetwork>, &[ShamirPrimeFieldShare<Fr>])
        + Sync,
    ) {
        let program = drawing_nothing();
        for (parties, threshold) in SHAMIR_SHARINGS {
            test_support::run_shamir_networked(
                LocalNetwork::new(parties),
                threshold,
                values,
                |net, state, _pools, shares| {
                    let mut driver = ShamirDriver::new(net, state, &program)?;
                    driver.prepare()?;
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

    /// The state outlives the run: pairs reserved on it for what follows are not this run's.
    #[test]
    fn finish_accepts_pairs_reserved_for_what_follows_the_run() {
        on_every_party(&[], |net, mut driver, _| {
            driver
                .state
                .reserve(net, 3)
                .expect("reserving three pairs succeeds");
            driver
                .finish()
                .expect("pairs nobody consumed yet do not count against the run");
        });
    }

    #[test]
    fn finish_rejects_pairs_consumed_beyond_the_budget() {
        on_every_party(&[], |net, mut driver, _| {
            driver
                .state
                .rand_vec(net, 3)
                .expect("drawing three random shares succeeds");
            let error = driver
                .finish()
                .expect_err("three pairs were consumed that the budget does not hold")
                .to_string();
            assert!(error.contains("Shamir budget mismatch"), "{error}");
        });
    }

    /// The guard runs before the gadget does, so nothing is generated online.
    #[test]
    fn a_draw_beyond_the_budget_fails_before_it_generates_anything() {
        on_every_party(&[Fr::from(5u64)], |_, mut driver, shares| {
            let draws: [eyre::Result<Vec<_>>; 3] = [
                driver.num2bits_traces(12, shares),
                driver.is_zero_traces(shares),
                driver.mul_vec(shares, shares),
            ];
            for draw in draws {
                let error = draw.expect_err("the program draws nothing").to_string();
                assert!(error.contains("Shamir budget exhausted"), "{error}");
            }
            assert_eq!(driver.pools.edabits.shortfall(), 0);
            assert_eq!(driver.pools.dabits.shortfall(), 0);
            driver.finish().expect("nothing was drawn");
        });
    }

    #[test]
    fn a_driver_that_was_not_prepared_rejects_draws() {
        let program = drawing_nothing();
        for (parties, threshold) in SHAMIR_SHARINGS {
            test_support::run_shamir_networked(
                LocalNetwork::new(parties),
                threshold,
                &[Fr::from(5u64)],
                |net, state, _pools, shares| {
                    let mut driver = ShamirDriver::new(net, state, &program)?;
                    let error = driver
                        .mul_vec(shares, shares)
                        .expect_err("nothing was prepared")
                        .to_string();
                    assert!(error.contains("before it was prepared"), "{error}");
                    Ok(shares.to_vec())
                },
            );
        }
    }

    /// With a threshold of 0 every share is the secret itself.
    #[test]
    fn new_rejects_a_threshold_of_zero() {
        let program = drawing_nothing();
        test_support::run_shamir_networked(
            LocalNetwork::new(3),
            0,
            &[],
            |net, state, _pools, _shares| {
                let error = ShamirDriver::new(net, state, &program)
                    .err()
                    .expect("a threshold of 0 is rejected")
                    .to_string();
                assert!(error.contains("threshold 0 gives no privacy"), "{error}");
                Ok(Vec::new())
            },
        );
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
    fn prepare_generates_what_the_program_draws_once() {
        let program = fixtures::program(
            vec![fixtures::batch(
                circom_mpc_program::BatchKind::Gadget(circom_mpc_program::GadgetKind::IsZero),
                2,
                circom_mpc_program::Bank::Shared,
            )],
            &[3],
            &[Step::Gadget(0), Step::Round(0)],
        );
        for (parties, threshold) in SHAMIR_SHARINGS {
            test_support::run_shamir_networked(
                LocalNetwork::new(parties),
                threshold,
                &[],
                |net, state, _pools, _shares| {
                    let mut driver = ShamirDriver::new(net, state, &program)?;
                    assert!(driver.pools.edabits.is_empty(), "new generates nothing");
                    assert_eq!(driver.state.reserved(), 0, "new reserves nothing");
                    // Two IsZero sites: an edaBit and a daBit each. Online pairs are the two of
                    // each site and the three operands of the round; the daBits take `t` each.
                    // Preparing again changes nothing.
                    for _ in 0..2 {
                        driver.prepare()?;
                        assert_eq!(driver.pools.edabits.len(), 2);
                        assert_eq!(driver.pools.dabits.len(), 2);
                        assert_eq!(driver.state.reserved(), 2 * 2 + 3 + 2 * threshold);
                    }
                    Ok(Vec::new())
                },
            );
        }
    }

    #[test]
    fn the_agreed_digest_depends_on_the_sharing() {
        let threshold = |t| NonZeroUsize::new(t).expect("the test thresholds are not zero");
        let digest = [7u8; 32];
        let agreed = sharing_digest(digest, 5, threshold(2));
        assert_eq!(agreed, sharing_digest(digest, 5, threshold(2)));
        assert_ne!(agreed, sharing_digest(digest, 5, threshold(1)));
        assert_ne!(agreed, sharing_digest(digest, 7, threshold(2)));
        assert_ne!(agreed, sharing_digest([8u8; 32], 5, threshold(2)));
    }

    #[test]
    fn disagreeing_names_the_parties_whose_digest_differs() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_eq!(disagreeing_parties(&[a, a, a], a), Vec::<usize>::new());
        assert_eq!(disagreeing_parties(&[a, b, a, b], a), vec![1, 3]);
    }
}
