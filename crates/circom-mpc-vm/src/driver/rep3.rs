//! Real three-party rep3 execution over `mpc_net`/`mpc_core`. `Share = Rep3PrimeFieldShare<F>`;
//! `Local = F` - the `a` component of a replicated share is already a valid additive-3 sharing on
//! its own, so there's nothing to wrap.

use circom_mpc_program::Program;
use mpc_core::{
    MpcState,
    protocols::rep3::{
        self, Rep3PrimeFieldShare, Rep3State, id::PartyID, network::Rep3NetworkExt as _,
    },
};
use mpc_net::Network;

use super::{IsZeroRevealTrace, VmDriver};
use crate::{VmField, gadgets};

/// One freshly prepared rep3 VM execution. The network connection and [`Rep3State`] are borrowed so
/// callers can reuse those long-lived resources, but this driver and its Poseidon2 mask pool are
/// deliberately one-shot: construct a new [`Self::new`] for every [`crate::Vm::rep3`]. Consuming
/// `Vm::run` enforces that at the type level - there is no reuse to reject at runtime.
pub struct Rep3Driver<'a, F: VmField, N: Network> {
    /// The network connection to the other two parties.
    pub net: &'a N,
    /// This party's rep3 protocol state.
    pub state: &'a mut Rep3State,
    /// The Poseidon2 mask budget until [`VmDriver::prepare`] generates the pool.
    pending_masks: Option<usize>,
    poseidon2: gadgets::poseidon2::Rep3Poseidon2Preprocessing<F>,
}

impl<'a, N: Network, F: VmField> Rep3Driver<'a, F, N> {
    /// Derives `program`'s checked mask budget from executable shared-Poseidon2 instructions. Sends
    /// nothing: [`VmDriver::prepare`] generates the pool, after [`crate::Vm::check_consistency`]
    /// if the caller runs it, so parties holding different programs (or the same circuit over
    /// different fields) abort there instead of desynchronizing in preprocessing. The derived
    /// budget is runtime state and is not part of program serialization.
    ///
    /// # Errors
    ///
    /// Returns an error if the mask budget can't be derived.
    pub fn new(net: &'a N, state: &'a mut Rep3State, program: &Program<F>) -> eyre::Result<Self> {
        Ok(Self {
            net,
            state,
            pending_masks: Some(gadgets::poseidon2::mask_budget(program)?),
            poseidon2: gadgets::poseidon2::Rep3Poseidon2Preprocessing::empty(),
        })
    }
}

impl<N: Network, F: VmField> VmDriver for Rep3Driver<'_, F, N> {
    type Field = F;
    type Share = Rep3PrimeFieldShare<F>;

    /// Prepares the complete fresh Poseidon2 mask pool in three rounds (or zero rounds when the
    /// budget is zero). Does nothing when called again after it succeeded.
    fn prepare(&mut self) -> eyre::Result<()> {
        if let Some(masks) = self.pending_masks {
            self.poseidon2 = gadgets::poseidon2::preprocess_rep3(masks, self.net, self.state)?;
            self.pending_masks = None;
        }
        Ok(())
    }

    fn finish(&mut self) -> eyre::Result<()> {
        self.poseidon2.ensure_consumed()
    }

    /// One broadcast round of 32 bytes per link: send `digest` to both peers and compare theirs.
    /// Every party that sees a mismatch aborts, so a single disagreeing party stops all three.
    fn check_agreement(&mut self, digest: [u8; 32]) -> eyre::Result<()> {
        let (prev, next) = self.net.broadcast(digest)?;
        let id = PartyID::try_from(self.net.id())?;
        let disagreeing: Vec<usize> = [(id.prev(), prev), (id.next(), next)]
            .into_iter()
            .filter(|(_, peer)| *peer != digest)
            .map(|(party, _)| usize::from(party))
            .collect();
        eyre::ensure!(
            disagreeing.is_empty(),
            "consistency check failed: party {} disagrees with {:?} on the program or the public \
             inputs",
            self.net.id(),
            disagreeing
        );
        Ok(())
    }

    fn promote(&mut self, value: F) -> Self::Share {
        Rep3PrimeFieldShare::promote_from_trivial(&value, self.state.id())
    }

    fn open(&mut self, shares: &[Self::Share]) -> eyre::Result<Vec<F>> {
        rep3::arithmetic::open_vec(shares, self.net)
    }

    fn add_ss(&mut self, a: &Self::Share, b: &Self::Share) -> Self::Share {
        rep3::arithmetic::add(*a, *b)
    }

    fn sub_ss(&mut self, a: &Self::Share, b: &Self::Share) -> Self::Share {
        rep3::arithmetic::sub(*a, *b)
    }

    fn add_sp(&mut self, a: &Self::Share, b: F) -> Self::Share {
        rep3::arithmetic::add_public(*a, b, self.state.id())
    }

    fn sub_sp(&mut self, a: &Self::Share, b: F) -> Self::Share {
        rep3::arithmetic::sub_shared_by_public(*a, b, self.state.id())
    }

    fn sub_ps(&mut self, a: F, b: &Self::Share) -> Self::Share {
        rep3::arithmetic::sub_public_by_shared(a, *b, self.state.id())
    }

    fn mul_sp(&mut self, a: &Self::Share, b: F) -> Self::Share {
        rep3::arithmetic::mul_public(*a, b)
    }

    fn mul_vec(&mut self, a: &[Self::Share], b: &[Self::Share]) -> eyre::Result<Vec<Self::Share>> {
        let local = rep3::arithmetic::local_mul_vec(a, b, self.state);
        rep3::arithmetic::reshare_vec(local, self.net)
    }

    fn poseidon2_requested_traces(
        &mut self,
        t: usize,
        states: &[Self::Share],
        result_requests: &[u32],
        result_offsets: &[u32],
    ) -> eyre::Result<Vec<Self::Share>> {
        gadgets::poseidon2::rep3_trace_requested_preprocessed(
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
        gadgets::num2bits::rep3_trace(n, inputs, self.net, self.state)
    }

    fn is_zero_traces(&mut self, inputs: &[Self::Share]) -> eyre::Result<Vec<Self::Share>> {
        gadgets::iszero::rep3_trace(inputs, self.net, self.state)
    }

    fn is_zero_reveal_traces(
        &mut self,
        inputs: &[Self::Share],
    ) -> eyre::Result<Vec<IsZeroRevealTrace<Self::Field, Self::Share>>> {
        gadgets::iszero::rep3_masked_reveal_trace(inputs, self.net, self.state)
    }

    fn alias_check_traces(&mut self, inputs: &[Self::Share]) -> eyre::Result<Vec<Self::Share>> {
        gadgets::aliascheck::rep3_trace(inputs, self.net, self.state)
    }
}
