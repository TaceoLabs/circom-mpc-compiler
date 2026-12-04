//! Real `n`-party Shamir execution over `mpc_net`/`mpc_core`, for any threshold `t` with
//! `2t + 1 <= n`. `Share = ShamirPrimeFieldShare<Fr>`.
//!
//! Multiplications and the gadgets that open products consume correlated randomness pairs;
//! gadgets that need the bits of a value decompose it with an edaBit and move every bit back into
//! the field with a daBit. [`budget::ShamirBudget`] counts all of that from the program, and
//! [`ShamirDriver::new`] prepares it before the first instruction runs, so the online phase never
//! generates randomness. [`VmDriver::finish`] checks that the count was exact.

mod budget;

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
