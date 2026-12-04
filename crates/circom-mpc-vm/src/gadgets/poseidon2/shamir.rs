//! Poseidon2 traces in the Shamir domain: the same walk as the rep3 one, with the s-box layer
//! backed by `r..r^5` masks that are shared with Shamir.

use ark_bn254::Fr;
use mpc_core::protocols::shamir::{self, ShamirPrimeFieldShare, ShamirState};

use super::{
    MaskPool, Ops, RequestPlan, SboxTrace, SiteOutput, check_width, empty_site_traces,
    expand_masked_sbox, full_outputs, mask_elements, result_slots, walk_spending_pool,
};
use crate::gadgets::linear::ShamirLinear;

type Share = ShamirPrimeFieldShare<Fr>;

/// The masks of a program execution in the Shamir domain.
pub(crate) type ShamirPoseidon2Preprocessing = MaskPool<Share>;

/// How many correlated randomness pairs [`preprocess_shamir`] consumes for `total_elements`
/// masks: one per mask for `r`, then one per multiplication for `r²`, `r⁴`, `r³` and `r⁵`.
pub(crate) fn preprocessing_pairs(total_elements: usize) -> Option<usize> {
    total_elements.checked_mul(5)
}

/// Prepares `r, r², r³, r⁴, r⁵` for a complete program execution in exactly three
/// multiplication rounds, independent of `total_elements`. A zero budget performs no network
/// operation.
pub(crate) fn preprocess_shamir<N: mpc_net::Network>(
    total_elements: usize,
    net: &N,
    state: &mut ShamirState<Fr>,
) -> eyre::Result<ShamirPoseidon2Preprocessing> {
    use shamir::arithmetic;

    if total_elements == 0 {
        return Ok(MaskPool::empty());
    }
    let n = total_elements;
    let r = state.rand_vec(net, n)?;
    let r2 = arithmetic::mul_vec(&r, &r, net, state)?;
    let r4 = arithmetic::mul_vec(&r2, &r2, net, state)?;
    let lhs: Vec<_> = r.iter().chain(&r).copied().collect();
    let rhs: Vec<_> = r2.iter().chain(&r4).copied().collect();
    let mut r35 = arithmetic::mul_vec(&lhs, &rhs, net, state)?;
    let r5 = r35.split_off(n);
    let r3 = r35;
    Ok(MaskPool::new(r, r2, r3, r4, r5))
}

/// Shamir backend. The s-box uses the same masked opening as rep3: one round per layer.
struct ShamirOps<'a, N: mpc_net::Network> {
    net: &'a N,
    state: &'a mut ShamirState<Fr>,
    pool: &'a mut ShamirPoseidon2Preprocessing,
}

impl<N: mpc_net::Network> Ops for ShamirOps<'_, N> {
    type V = Share;

    fn public(&mut self, c: Fr) -> Self::V {
        shamir::arithmetic::promote_to_trivial_share(c)
    }

    fn add(&mut self, a: &Self::V, b: &Self::V) -> Self::V {
        shamir::arithmetic::add(*a, *b)
    }

    fn add_public(&mut self, a: &Self::V, c: Fr) -> Self::V {
        shamir::arithmetic::add_public(*a, c)
    }

    fn mul_public(&mut self, a: &Self::V, c: Fr) -> Self::V {
        shamir::arithmetic::mul_public(*a, c)
    }

    fn sbox_layer(
        &mut self,
        xs: &[Self::V],
        out: &mut Vec<SboxTrace<Self::V>>,
    ) -> eyre::Result<()> {
        use shamir::arithmetic;

        let masks = self.pool.take(xs.len())?;
        let masked: Vec<Self::V> = xs
            .iter()
            .zip(masks.r)
            .map(|(x, r)| arithmetic::sub(*x, *r))
            .collect();
        let y = arithmetic::open_vec(&masked, self.net, self.state)?;
        expand_masked_sbox(&ShamirLinear, &y, &masks, out);
        Ok(())
    }
}

/// Sparse-trace path backed by a caller-owned, program-wide preprocessing pool. It spends only the
/// online `8 + partial_rounds(t)` rounds; preparation is deliberately outside this call.
pub(crate) fn shamir_trace_requested_preprocessed<N: mpc_net::Network>(
    t: usize,
    states: &[Share],
    net: &N,
    state: &mut ShamirState<Fr>,
    preprocessing: &mut ShamirPoseidon2Preprocessing,
    result_requests: &[u32],
    result_offsets: &[u32],
) -> eyre::Result<Vec<Share>> {
    let sites = check_width(t, states.len())?;
    let plan = RequestPlan::new(sites, result_slots(t), result_requests, result_offsets)?;
    let mut out = vec![Share::default(); result_requests.len()];
    shamir_walk(t, states, net, state, preprocessing, plan.outputs(&mut out))?;
    Ok(out)
}

/// Walks every site of `states` (already width-checked) into its `outputs` entry, spending exactly
/// its pool slice.
fn shamir_walk<N: mpc_net::Network>(
    t: usize,
    states: &[Share],
    net: &N,
    state: &mut ShamirState<Fr>,
    preprocessing: &mut ShamirPoseidon2Preprocessing,
    outputs: Vec<SiteOutput<'_, Share>>,
) -> eyre::Result<()> {
    let mut ops = ShamirOps {
        net,
        state,
        pool: preprocessing,
    };
    walk_spending_pool(&mut ops, |ops| &*ops.pool, t, states, outputs)
}

/// A standalone Poseidon2 trace producer for Shamir, usable outside a `Vm::run`: it precomputes a
/// batch of `TACEO_PRECOMPUTATION_Poseidon2` sites' traces before a proof run, so the proof run
/// can inline them via `Vm::run` with attached precomputation. The round cost is that of the same
/// permutations inside the VM: 3 preprocessing rounds (once per `new`) plus `8 +
/// partial_rounds(t)` online rounds per [`Self::trace`] call, however many sites it covers.
pub struct ShamirPoseidon2Service {
    t: usize,
    preprocessing: ShamirPoseidon2Preprocessing,
}

impl ShamirPoseidon2Service {
    /// Prepares the correlated randomness for `sites` sites' worth of Poseidon2(t) traces: one
    /// reservation of the pairs it needs, then exactly 3 multiplication rounds.
    ///
    /// # Errors
    ///
    /// Returns an error if `t` is unsupported or preparing the mask pool fails.
    pub fn new<N: mpc_net::Network>(
        t: usize,
        sites: usize,
        net: &N,
        state: &mut ShamirState<Fr>,
    ) -> eyre::Result<Self> {
        let masks = mask_elements(t, sites)?;
        let pairs = preprocessing_pairs(masks)
            .ok_or_else(|| eyre::eyre!("Poseidon2 preprocessing for {sites} sites overflows"))?;
        state.reserve(net, pairs)?;
        let preprocessing = preprocess_shamir(masks, net, state)?;
        Ok(Self { t, preprocessing })
    }

    /// Runs the permutation over `states` (`sites * t` values, one length-`t` state per site,
    /// concatenated) and returns each site's full trace. A public entry is promoted to a trivial
    /// share before the permutation runs, at no network cost. Consumes exactly this call's share
    /// of the pool `new` prepared; calling it for more sites than `new` was sized for fails
    /// cleanly rather than running out of randomness mid-round.
    ///
    /// # Errors
    ///
    /// Returns an error if `t` doesn't match the width `new` was prepared for, `states.len()`
    /// isn't a multiple of `t`, or the pool or a network round fails.
    pub fn trace<N: mpc_net::Network>(
        &mut self,
        t: usize,
        states: &[circom_mpc_program::InputValue<Share>],
        net: &N,
        state: &mut ShamirState<Fr>,
    ) -> eyre::Result<Vec<crate::SiteTrace<Share>>> {
        eyre::ensure!(
            t == self.t,
            "ShamirPoseidon2Service was prepared for t={}, called with t={t}",
            self.t
        );
        let states: Vec<_> = states
            .iter()
            .map(|value| match value {
                circom_mpc_program::InputValue::Public(v) => {
                    shamir::arithmetic::promote_to_trivial_share(*v)
                }
                circom_mpc_program::InputValue::Secret(share) => *share,
            })
            .collect();
        let sites = check_width(t, states.len())?;
        let mut traces = empty_site_traces(t, sites);
        shamir_walk(
            t,
            &states,
            net,
            state,
            &mut self.preprocessing,
            full_outputs(&mut traces),
        )?;
        Ok(traces)
    }

    /// Verifies every prepared mask was actually consumed.
    ///
    /// # Errors
    ///
    /// Returns an error if any prepared mask was never consumed.
    pub fn finish(self) -> eyre::Result<()> {
        self.preprocessing.ensure_consumed()
    }
}
