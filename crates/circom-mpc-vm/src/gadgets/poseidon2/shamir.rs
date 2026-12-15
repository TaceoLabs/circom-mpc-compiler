//! Poseidon2 traces in the Shamir domain: the same walk as the rep3 one, with the s-box layer
//! backed by `r..r^5` masks that are shared with Shamir.

use mpc_core::protocols::shamir::{
    self, ShamirPrimeFieldShare, ShamirState, network::ShamirNetworkExt as _,
};

use super::{MaskPool, Ops, RequestPlan, SboxTrace, SiteOutput};
use crate::{VmField, gadgets::linear::ShamirLinear};

type Share<F> = ShamirPrimeFieldShare<F>;

/// The masks of a program execution in the Shamir domain.
pub(crate) type ShamirPoseidon2Preprocessing<F> = MaskPool<Share<F>>;

/// How many correlated randomness pairs [`preprocess_shamir`] consumes for `total_elements`
/// masks: one per mask for `r`, then one per multiplication for `r²`, `r⁴`, `r³` and `r⁵`.
pub(crate) fn preprocessing_pairs(total_elements: usize) -> Option<usize> {
    total_elements.checked_mul(5)
}

/// Prepares `r, r², r³, r⁴, r⁵` for a complete program execution in exactly three
/// multiplication rounds, independent of `total_elements`. A zero budget performs no network
/// operation.
pub(crate) fn preprocess_shamir<F: VmField, N: mpc_net::Network>(
    total_elements: usize,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<ShamirPoseidon2Preprocessing<F>> {
    use shamir::arithmetic;

    if total_elements == 0 {
        return Ok(MaskPool::empty());
    }
    let n = total_elements;
    let r = state.rand_vec(net, n)?;
    let r2 = arithmetic::mul_vec(&r, &r, net, state)?;
    let r4 = arithmetic::mul_vec(&r2, &r2, net, state)?;
    // `r * r²` and `r * r⁴` in one round, as `mul_vec` would, without copying the operands.
    let operands = r.iter().zip(&r2).chain(r.iter().zip(&r4));
    let products = operands.map(|(a, b)| a.a * b.a).collect();
    let mut r3 = net.degree_reduce_many(state, products)?;
    let r5 = r3.split_off(n);
    r3.shrink_to_fit();
    Ok(MaskPool::new(r, r2, r3, r4, r5))
}

/// Shamir backend. The s-box uses the same masked opening as rep3: one round per layer.
struct ShamirOps<'a, F: VmField, N: mpc_net::Network> {
    net: &'a N,
    state: &'a mut ShamirState<F>,
    pool: &'a mut ShamirPoseidon2Preprocessing<F>,
}

impl<N: mpc_net::Network, F: VmField> Ops<F> for ShamirOps<'_, F, N> {
    type V = Share<F>;

    fn public(&mut self, c: F) -> Self::V {
        shamir::arithmetic::promote_to_trivial_share(c)
    }

    fn add(&mut self, a: &Self::V, b: &Self::V) -> Self::V {
        shamir::arithmetic::add(*a, *b)
    }

    fn add_public(&mut self, a: &Self::V, c: F) -> Self::V {
        shamir::arithmetic::add_public(*a, c)
    }

    fn mul_public(&mut self, a: &Self::V, c: F) -> Self::V {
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
        super::expand_masked_sbox(&ShamirLinear, &y, &masks, out);
        Ok(())
    }
}

/// Sparse-trace path backed by a caller-owned, program-wide preprocessing pool. It spends only the
/// online `8 + partial_rounds(t)` rounds; preparation is deliberately outside this call.
pub(crate) fn shamir_trace_requested_preprocessed<F: VmField, N: mpc_net::Network>(
    t: usize,
    states: &[Share<F>],
    net: &N,
    state: &mut ShamirState<F>,
    preprocessing: &mut ShamirPoseidon2Preprocessing<F>,
    result_requests: &[u32],
    result_offsets: &[u32],
) -> eyre::Result<Vec<Share<F>>> {
    let sites = super::check_width(t, states.len())?;
    let slots = super::result_slots(t);
    let plan = RequestPlan::new(sites, slots, result_requests, result_offsets)?;
    let mut out = vec![Share::<F>::default(); result_requests.len()];
    shamir_walk(t, states, net, state, preprocessing, plan.outputs(&mut out))?;
    Ok(out)
}

/// Walks every site of `states` (already width-checked) into its `outputs` entry, spending exactly
/// its pool slice.
fn shamir_walk<F: VmField, N: mpc_net::Network>(
    t: usize,
    states: &[Share<F>],
    net: &N,
    state: &mut ShamirState<F>,
    preprocessing: &mut ShamirPoseidon2Preprocessing<F>,
    outputs: Vec<SiteOutput<'_, Share<F>>>,
) -> eyre::Result<()> {
    let mut ops = ShamirOps {
        net,
        state,
        pool: preprocessing,
    };
    super::walk_spending_pool(&mut ops, |ops| &*ops.pool, t, states, outputs)
}

/// A standalone Poseidon2 trace producer for Shamir, usable outside a `Vm::run`: it precomputes a
/// batch of `TACEO_PRECOMPUTATION_Poseidon2` sites' traces before a proof run, so the proof run
/// can inline them via `Vm::run` with attached precomputation. The round cost is that of the same
/// permutations inside the VM: one reservation of pairs and 3 multiplication rounds (once per
/// `new`) plus `8 + partial_rounds(t)` online rounds per [`Self::trace`] call, however many sites
/// it covers.
pub struct ShamirPoseidon2Service<F: VmField> {
    t: usize,
    preprocessing: ShamirPoseidon2Preprocessing<F>,
}

impl<F: VmField> ShamirPoseidon2Service<F> {
    /// Prepares the correlated randomness for `sites` sites' worth of Poseidon2(t) traces: one
    /// reservation of the pairs it needs, then exactly 3 multiplication rounds.
    ///
    /// # Errors
    ///
    /// Returns an error if the threshold of `state` is 0, `t` is unsupported or preparing the mask
    /// pool fails.
    pub fn new<N: mpc_net::Network>(
        t: usize,
        sites: usize,
        net: &N,
        state: &mut ShamirState<F>,
    ) -> eyre::Result<Self> {
        crate::gadgets::shamir_threshold(state)?;
        let masks = super::mask_elements(t, sites)?;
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
        states: &[circom_mpc_program::InputValue<F, Share<F>>],
        net: &N,
        state: &mut ShamirState<F>,
    ) -> eyre::Result<Vec<crate::SiteTrace<Share<F>>>> {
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
        let sites = super::check_width(t, states.len())?;
        let mut traces = super::empty_site_traces(t, sites);
        shamir_walk(
            t,
            &states,
            net,
            state,
            &mut self.preprocessing,
            super::full_outputs(&mut traces),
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

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;
    use circom_mpc_program::InputValue;

    use super::*;
    use crate::gadgets::{
        poseidon2::{self, SUPPORTED_WIDTHS},
        test_support::{self, SHAMIR_SHARINGS},
    };

    fn states_for(t: usize, sites: usize) -> Vec<Fr> {
        (0..sites * t)
            .map(|i| Fr::from(7 * u64::try_from(i).expect("small index") + 1))
            .collect()
    }

    /// A CSR request table asking for every logical slot of every site.
    fn full_csr(t: usize, sites: usize) -> (Vec<u32>, Vec<u32>) {
        let capacity = u32::try_from(poseidon2::result_slots(t)).expect("capacity fits in u32");
        let requests = (0..sites).flat_map(|_| 0..capacity).collect();
        let offsets = (0..=u32::try_from(sites).expect("site count fits in u32"))
            .map(|site| site * capacity)
            .collect();
        (requests, offsets)
    }

    /// One pool sized for `sites` sites and one requested trace, the way the Shamir driver runs it.
    fn shamir_requested<N: mpc_net::Network>(
        t: usize,
        shares: &[Share<Fr>],
        net: &N,
        state: &mut ShamirState<Fr>,
        requests: &[u32],
        offsets: &[u32],
    ) -> eyre::Result<Vec<Share<Fr>>> {
        let sites = poseidon2::check_width(t, shares.len())?;
        let masks = poseidon2::mask_elements(t, sites)?;
        state.reserve(net, preprocessing_pairs(masks).expect("small budget"))?;
        let mut preprocessing = preprocess_shamir(masks, net, state)?;
        let out = shamir_trace_requested_preprocessed(
            t,
            shares,
            net,
            state,
            &mut preprocessing,
            requests,
            offsets,
        )?;
        preprocessing.ensure_consumed()?;
        Ok(out)
    }

    #[test]
    fn full_trace_agrees_with_plain_across_widths_and_sites() {
        for t in SUPPORTED_WIDTHS {
            let states = states_for(t, 2);
            let (requests, offsets) = full_csr(t, 2);
            let expected = poseidon2::plain_trace_requested(t, &states, &requests, &offsets)
                .expect("a full CSR over a supported width succeeds");
            for sharing in SHAMIR_SHARINGS {
                let got =
                    test_support::run_shamir(sharing, &states, |net, state, _pools, shares| {
                        shamir_requested(t, shares, net, state, &requests, &offsets)
                    });
                assert_eq!(got, expected, "t={t} sharing={sharing:?}");
            }
        }
    }

    /// Rows A, B and an empty one ride the same permutation batch, each selecting its own slots.
    #[test]
    fn sparse_rows_agree_with_plain() {
        let t = 3;
        let states = states_for(t, 3);
        let capacity = u32::try_from(poseidon2::result_slots(t)).expect("capacity fits in u32");
        let row_a: Vec<u32> = (0..capacity).step_by(97).collect();
        let row_b: Vec<u32> = vec![1, capacity - 1];
        let mut requests = row_a.clone();
        let mut offsets = vec![
            0,
            u32::try_from(requests.len()).expect("the request count fits in u32"),
        ];
        requests.extend(&row_b);
        offsets.push(u32::try_from(requests.len()).expect("the request count fits in u32"));
        offsets.push(u32::try_from(requests.len()).expect("the request count fits in u32"));

        let expected = poseidon2::plain_trace_requested(t, &states, &requests, &offsets)
            .expect("a well-formed CSR over a supported width succeeds");
        assert_eq!(expected.len(), row_a.len() + row_b.len());
        for sharing in SHAMIR_SHARINGS {
            let got = test_support::run_shamir(sharing, &states, |net, state, _pools, shares| {
                shamir_requested(t, shares, net, state, &requests, &offsets)
            });
            assert_eq!(got, expected, "sharing={sharing:?}");
        }
    }

    /// An empty budget does nothing, and a real one costs the same rounds however many masks it
    /// covers: `r` is local, the three products are each one batched round.
    #[test]
    fn preprocessing_cost_is_independent_of_the_budget() {
        let t = 3;
        let masks = |sites: usize| {
            poseidon2::mask_elements(t, sites).expect("a supported width has a mask count")
        };
        for sharing in SHAMIR_SHARINGS {
            let counted = |elements: usize| {
                let (_, rounds) = test_support::run_shamir_counted(
                    sharing,
                    &[],
                    |net, state, _pools, _shares| {
                        net.reset();
                        if elements > 0 {
                            state.reserve(
                                net,
                                preprocessing_pairs(elements)
                                    .expect("a small mask count does not overflow"),
                            )?;
                        }
                        net.reset();
                        preprocess_shamir(elements, net, state)?;
                        Ok(Vec::new())
                    },
                );
                rounds
            };
            assert!(
                counted(0).iter().all(|&rounds| rounds == 0),
                "sharing={sharing:?}"
            );
            let one_site = counted(masks(1));
            assert!(
                one_site.iter().any(|&rounds| rounds > 0),
                "sharing={sharing:?}"
            );
            assert_eq!(one_site, counted(masks(4)), "sharing={sharing:?}");
        }
    }

    /// Every s-box layer is one open, so a trace costs `8 + poseidon2::partial_rounds(t)` rounds for every
    /// party, however many sites it covers.
    #[test]
    fn trace_costs_one_round_per_sbox_layer_for_every_party() {
        let t = 3;
        let layers = 8 + poseidon2::partial_rounds(t);
        for sharing in SHAMIR_SHARINGS {
            for sites in [1, 3] {
                let states = states_for(t, sites);
                let (_, rounds) = test_support::run_shamir_counted(
                    sharing,
                    &states,
                    |net, state, _pools, shares| {
                        let mut service = ShamirPoseidon2Service::new(t, sites, net, state)?;
                        net.reset();
                        let secret: Vec<_> =
                            shares.iter().copied().map(InputValue::Secret).collect();
                        service.trace(t, &secret, net, state)?;
                        service.finish()?;
                        Ok(shares.to_vec())
                    },
                );
                assert!(
                    rounds.iter().all(|&party| party == layers),
                    "sharing={sharing:?} sites={sites}: {rounds:?}"
                );
            }
        }
    }

    /// Tracing more sites than the pool was sized for, or at another width, must fail before any
    /// network round rather than run dry mid-layer.
    #[test]
    fn trace_rejects_what_the_pool_was_not_sized_for() {
        let t = 3;
        let states = states_for(t, 2);
        for sharing in SHAMIR_SHARINGS {
            let (_, rounds) =
                test_support::run_shamir_counted(sharing, &states, |net, state, _pools, shares| {
                    let mut service = ShamirPoseidon2Service::new(t, 1, net, state)?;
                    net.reset();
                    let secret: Vec<_> = shares.iter().copied().map(InputValue::Secret).collect();

                    let too_many = service.trace(t, &secret, net, state);
                    assert!(too_many.is_err(), "two sites against a one-site pool");
                    let other_width = service.trace(4, &secret[..4.min(secret.len())], net, state);
                    assert!(
                        other_width.is_err(),
                        "a width the service was not prepared for"
                    );
                    Ok(shares.to_vec())
                });
            assert!(
                rounds.iter().all(|&party| party == 0),
                "sharing={sharing:?}: {rounds:?}"
            );
        }
    }

    /// With a threshold of 0 every share is the secret itself.
    #[test]
    fn new_rejects_a_threshold_of_zero() {
        let (_, rounds) = test_support::run_shamir_counted((3, 0), &[], |net, state, _, _| {
            net.reset();
            let error = ShamirPoseidon2Service::new(3, 1, net, state)
                .err()
                .expect("a threshold of 0 is rejected")
                .to_string();
            assert!(error.contains("threshold 0 gives no privacy"), "{error}");
            Ok(Vec::new())
        });
        assert!(rounds.iter().all(|&party| party == 0), "{rounds:?}");
    }

    #[test]
    fn finish_fails_when_prepared_masks_were_never_used() {
        let t = 3;
        let states = states_for(t, 1);
        for sharing in SHAMIR_SHARINGS {
            test_support::run_shamir_counted(sharing, &states, |net, state, _pools, shares| {
                let service = ShamirPoseidon2Service::new(t, 1, net, state)?;
                assert!(
                    service.finish().is_err(),
                    "nothing consumed the prepared masks"
                );
                Ok(shares.to_vec())
            });
        }
    }
}
