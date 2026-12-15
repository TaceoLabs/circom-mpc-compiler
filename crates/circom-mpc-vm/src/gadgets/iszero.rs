//! `IsZero`: `out = 1` iff `in == 0`, plus `inv` (the helper `circuits/node_modules/circomlib/circuits/comparators.circom`
//! needs to constrain it: `inv <-- in!=0 ? 1/in : 0`, `out <== -in*inv + 1`). See
//! `ir::GadgetKind::IsZero`.

use mpc_core::protocols::shamir::{ShamirPrimeFieldShare, ShamirState};

use super::linear::{LinearOps, Rep3Linear, ShamirLinear};
use crate::{VmField, driver::IsZeroRevealTrace};

/// `[out, inv]`.
///
/// # Panics
///
/// Never panics: `x.inverse()` is only called once `x` is known non-zero.
#[must_use]
pub fn plain_trace<F: VmField>(x: F) -> [F; 2] {
    if x.is_zero() {
        [F::one(), F::zero()]
    } else {
        [
            F::zero(),
            x.inverse().expect("x is non-zero, checked above"),
        ]
    }
}

/// [`plain_trace`] over every site of a batch, flattened site-major. Uses one batch inversion
/// (Montgomery's trick: a single field inversion plus three multiplications per input) instead of
/// one inversion per site; zeros are skipped, matching `plain_trace`'s `inv = 0` for `x = 0`.
#[must_use]
pub fn plain_trace_many<F: VmField>(inputs: &[F]) -> Vec<F> {
    let mut inverses = inputs.to_vec();
    ark_ff::batch_inversion(&mut inverses);
    inputs
        .iter()
        .zip(inverses)
        .flat_map(|(x, inv)| {
            if x.is_zero() {
                [F::one(), F::zero()]
            } else {
                [F::zero(), inv]
            }
        })
        .collect()
}

/// `in + is_zero` of every site: what is inverted, so that a genuine zero never is.
fn masked_inputs<F: VmField, L: LinearOps<F>>(
    ops: &L,
    inputs: &[L::Share],
    is_zero: &[L::Share],
) -> Vec<L::Share> {
    inputs
        .iter()
        .zip(is_zero)
        .map(|(&x, &z)| ops.add(x, z))
        .collect()
}

/// `[out, inv]` of every site: `is_zero`, and the inverse with the mask cancelled back out.
fn site_traces<F: VmField, L: LinearOps<F>>(
    ops: &L,
    is_zero: &[L::Share],
    invs: &[L::Share],
) -> Vec<L::Share> {
    let mut results = Vec::with_capacity(is_zero.len() * 2);
    for (&iz, &inv) in is_zero.iter().zip(invs) {
        results.push(iz);
        results.push(ops.sub(inv, iz));
    }
    results
}

/// The rep3 twin of [`plain_trace`], batched across every site in one `Vm::run_batch` call (dispatched at `Opcode::Gadget`)
/// (the same technique the co-snarks gadget uses, `circom-mpc-vm/src/gadget.rs`'s
/// `register_iszero`, generalized from one value to a batch): convert every input to binary with
/// the strategy selected on `Rep3State`, test the binary shares for zero, and inject the result
/// back into arithmetic sharing. Masking `in` by `is_zero` before inverting avoids ever inverting
/// a genuine zero; `helper = inv - is_zero` cancels the mask back out. `out = is_zero`, `inv =
/// helper`.
///
/// # Errors
///
/// Returns an error if any underlying computation/network round fails.
pub fn rep3_trace<F: VmField, N: mpc_net::Network>(
    inputs: &[mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>],
    net: &N,
    state: &mut mpc_core::protocols::rep3::Rep3State,
) -> eyre::Result<Vec<mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>>> {
    use mpc_core::protocols::rep3::{arithmetic, binary, conversion};

    let bits = super::a2b_many_selector(inputs, net, state)?;
    let is_zero_bits = binary::is_zero_many(bits, net, state)?;
    let is_zero = conversion::bit_inject_many(&is_zero_bits, net, state)?;
    let ops = Rep3Linear { id: state.id };
    let invs = arithmetic::inv_vec(&masked_inputs(&ops, inputs, &is_zero), net, state)?;
    Ok(site_traces(&ops, &is_zero, &invs))
}

/// One-round masked `IsZero` plus explicit reveal, batched across every site. This is the optimized
/// primitive used only for the VM's conservative whole-batch `IsZero -> Reveal(1)` fusion.
///
/// Each input is multiplied by its own fresh secret arithmetic mask and the products are opened
/// together. A non-zero product gives `inv = mask / product = 1 / input`; a zero product gives the
/// public zero predicate. A uniformly random mask is itself zero with probability `1/|F|`, which
/// can falsely classify a non-zero input - a statistical-soundness tradeoff reviewed for fields of
/// at least 254 bits (see `circom_mpc_program`'s `field` module).
///
/// # Panics
///
/// Never panics: `product.inverse()` is only called once `product` is known non-zero.
///
/// # Errors
///
/// Returns an error if `inputs` is empty, or the underlying computation/network round fails.
pub fn rep3_masked_reveal_trace<F: VmField, N: mpc_net::Network>(
    inputs: &[mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>],
    net: &N,
    state: &mut mpc_core::protocols::rep3::Rep3State,
) -> eyre::Result<Vec<IsZeroRevealTrace<F, mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>>>> {
    use mpc_core::{
        MpcState,
        protocols::rep3::{Rep3PrimeFieldShare, arithmetic},
    };

    eyre::ensure!(!inputs.is_empty(), "masked IsZero/Reveal batch is empty");

    let masks: Vec<_> = (0..inputs.len()).map(|_| arithmetic::rand(state)).collect();
    let opened = arithmetic::mul_open_vec(inputs, &masks, net, state)?;
    Ok(masks
        .into_iter()
        .zip(opened)
        .map(|(mask, product)| {
            if product.is_zero() {
                let is_zero = F::one();
                IsZeroRevealTrace {
                    is_zero: Rep3PrimeFieldShare::promote_from_trivial(&is_zero, state.id()),
                    inverse: Rep3PrimeFieldShare::default(),
                    revealed: is_zero,
                }
            } else {
                let inverse = product.inverse().expect("non-zero product checked above");
                IsZeroRevealTrace {
                    is_zero: Rep3PrimeFieldShare::default(),
                    inverse: arithmetic::mul_public(mask, inverse),
                    revealed: F::zero(),
                }
            }
        })
        .collect())
}

/// The Shamir twin of [`rep3_trace`], batched across every site: test every input for zero over
/// GF(2^8) with an edaBit, move the result into the field with a daBit, and mask `in` by it before
/// inverting, so a genuine zero is never inverted.
///
/// # Errors
///
/// Returns an error if any underlying computation/network round fails.
pub(crate) fn shamir_trace<F: VmField, N: mpc_net::Network>(
    inputs: &[ShamirPrimeFieldShare<F>],
    net: &N,
    state: &mut ShamirState<F>,
    pools: &mut super::BitPools<F>,
) -> eyre::Result<Vec<ShamirPrimeFieldShare<F>>> {
    use mpc_core::protocols::shamir::{arithmetic, bits};

    let zero_bits = bits::eq_zero_binary(inputs, &mut pools.edabits, net, state)?;
    let is_zero = bits::to_field(&zero_bits, &mut pools.dabits, net, state)?;
    let ops = ShamirLinear;
    let invs = arithmetic::inv_vec(&masked_inputs(&ops, inputs, &is_zero), net, state)?;
    Ok(site_traces(&ops, &is_zero, &invs))
}

/// The Shamir twin of [`rep3_masked_reveal_trace`]: each input is multiplied by its own fresh
/// random mask and the products are opened together, in one round. The same statistical-soundness
/// tradeoff applies.
///
/// # Panics
///
/// Never panics: `product.inverse()` is only called once `product` is known non-zero.
///
/// # Errors
///
/// Returns an error if `inputs` is empty, or the underlying computation/network round fails.
pub(crate) fn shamir_masked_reveal_trace<F: VmField, N: mpc_net::Network>(
    inputs: &[ShamirPrimeFieldShare<F>],
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<IsZeroRevealTrace<F, ShamirPrimeFieldShare<F>>>> {
    use mpc_core::protocols::shamir::arithmetic;

    eyre::ensure!(!inputs.is_empty(), "masked IsZero/Reveal batch is empty");

    let masks = state.rand_vec(net, inputs.len())?;
    let opened = arithmetic::mul_open_vec(inputs, &masks, net, state)?;
    Ok(masks
        .into_iter()
        .zip(opened)
        .map(|(mask, product)| {
            if product.is_zero() {
                IsZeroRevealTrace {
                    is_zero: arithmetic::promote_to_trivial_share(F::one()),
                    inverse: ShamirPrimeFieldShare::default(),
                    revealed: F::one(),
                }
            } else {
                let inverse = product.inverse().expect("non-zero product checked above");
                IsZeroRevealTrace {
                    is_zero: ShamirPrimeFieldShare::default(),
                    inverse: arithmetic::mul_public(mask, inverse),
                    revealed: F::zero(),
                }
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;
    use ark_ff::{One as _, Zero as _};
    use mpc_core::protocols::rep3::conversion::A2BType;

    use super::*;
    use crate::gadgets::test_support::run3_with_a2b;

    #[test]
    fn plain_trace_many_agrees_with_plain_trace() {
        let values = [0u64, 7, 0, 0, 1, 12345, 0].map(Fr::from);
        let expected: Vec<Fr> = values.iter().flat_map(|&x| plain_trace(x)).collect();
        assert_eq!(plain_trace_many(&values), expected);
        assert_eq!(plain_trace_many::<Fr>(&[]), Vec::<Fr>::new());
    }

    #[test]
    fn rep3_agrees_with_plain_on_zero_and_nonzero() {
        let values = [Fr::from(0u64), Fr::from(7u64)];
        let expected: Vec<Fr> = values.iter().flat_map(|&x| plain_trace(x)).collect();

        for strategy in [A2BType::Yao, A2BType::Direct] {
            let got = run3_with_a2b(&values, strategy, |net, state, shares| {
                rep3_trace(shares, net, state)
            });
            assert_eq!(got, expected, "strategy={strategy:?}");
        }
    }

    #[test]
    fn masked_reveal_batches_zero_and_nonzero_together() {
        let values = [Fr::from(0u64), Fr::from(7u64)];
        let expected: Vec<Fr> = values.iter().flat_map(|&x| plain_trace(x)).collect();
        let got = run3_with_a2b(&values, A2BType::default(), |net, state, shares| {
            let traces = rep3_masked_reveal_trace(shares, net, state)?;
            assert_eq!(
                traces
                    .iter()
                    .map(|trace| trace.revealed)
                    .collect::<Vec<_>>(),
                [Fr::from(1u64), Fr::from(0u64)]
            );
            Ok(traces
                .into_iter()
                .flat_map(|trace| [trace.is_zero, trace.inverse])
                .collect())
        });
        assert_eq!(got, expected);
    }

    #[test]
    fn masked_reveal_two_lane_batch_costs_one_round_for_every_party() {
        use crate::gadgets::test_support::run3_counted_with_a2b;

        let values = [Fr::from(0u64), Fr::from(7u64)];
        let (_, rounds) =
            run3_counted_with_a2b(&values, A2BType::default(), |net, state, shares| {
                Ok(rep3_masked_reveal_trace(shares, net, state)?
                    .into_iter()
                    .flat_map(|trace| [trace.is_zero, trace.inverse])
                    .collect())
            });
        assert_eq!(rounds.by_party, [1, 1, 1]);
    }

    /// Pins both conversion strategies' all-party critical path, as well as the circuit-wide
    /// batching guarantee.
    #[test]
    fn rep3_cost_by_strategy_is_independent_of_site_count() {
        use crate::gadgets::test_support::run3_counted_with_a2b;

        let one_site = [Fr::from(0u64)];
        let four_sites = [
            Fr::from(0u64),
            Fr::from(7u64),
            Fr::from(0u64),
            Fr::from(3u64),
        ];

        for (strategy, expected_max) in [(A2BType::Yao, 11), (A2BType::Direct, 29)] {
            let (_, rounds_one) =
                run3_counted_with_a2b(&one_site, strategy, |net, state, shares| {
                    rep3_trace(shares, net, state)
                });
            let (_, rounds_four) =
                run3_counted_with_a2b(&four_sites, strategy, |net, state, shares| {
                    rep3_trace(shares, net, state)
                });

            assert_eq!(rounds_one.max(), expected_max, "strategy={strategy:?}");
            assert_eq!(rounds_four.max(), expected_max, "strategy={strategy:?}");
            assert_eq!(
                rounds_one.by_party, rounds_four.by_party,
                "round count must not scale with site count for {strategy:?}"
            );
        }
    }

    #[test]
    fn shamir_agrees_with_plain_on_zero_and_nonzero() {
        use crate::gadgets::test_support::{self, SHAMIR_SHARINGS};

        let values = [Fr::zero(), Fr::from(7u64), -Fr::one(), Fr::zero()];
        let expected: Vec<Fr> = values.iter().flat_map(|&x| plain_trace(x)).collect();
        for sharing in SHAMIR_SHARINGS {
            let got = test_support::run_shamir(sharing, &values, |net, state, pools, shares| {
                shamir_trace(shares, net, state, pools)
            });
            assert_eq!(got, expected, "sharing={sharing:?}");
        }
    }

    #[test]
    fn shamir_masked_reveal_matches_plain_semantics() {
        use mpc_net::{Network as _, local::LocalNetwork};

        use crate::gadgets::test_support::{self, SHAMIR_SHARINGS};

        let values = [Fr::zero(), Fr::from(7u64), Fr::zero()];
        for (parties, threshold) in SHAMIR_SHARINGS {
            // The shares of `is_zero` and `inverse` are packed into one result vector.
            let revealed = std::sync::Mutex::new(Vec::new());
            let (got, _) = test_support::run_shamir_networked(
                LocalNetwork::new(parties),
                threshold,
                &values,
                |net, state, _pools, shares| {
                    let traces = shamir_masked_reveal_trace(shares, net, state)?;
                    if net.id() == 0 {
                        *revealed
                            .lock()
                            .expect("no test thread panics holding the lock") =
                            traces.iter().map(|t| t.revealed).collect();
                    }
                    Ok(traces.iter().flat_map(|t| [t.is_zero, t.inverse]).collect())
                },
            );
            let expected: Vec<Fr> = values
                .iter()
                .flat_map(|&x| {
                    let [out, inv] = plain_trace(x);
                    [out, inv]
                })
                .collect();
            assert_eq!(got, expected, "sharing=({parties}, {threshold})");
            let revealed = revealed
                .into_inner()
                .expect("no test thread panics holding the lock");
            assert_eq!(
                revealed,
                [Fr::one(), Fr::zero(), Fr::one()],
                "sharing=({parties}, {threshold})"
            );
        }
    }

    /// The rounds are those of one batched zero test and inversion, independent of site count,
    /// once the edaBits, daBits and pairs are prepared.
    #[test]
    fn shamir_cost_is_independent_of_site_count() {
        use crate::gadgets::test_support::{self, Draw, SHAMIR_SHARINGS};

        let counted = |sharing: (usize, usize), values: &[Fr]| {
            let draw = Draw {
                edabits: values.len(),
                dabits: values.len(),
                online_pairs: 2 * values.len(),
            };
            let (_, rounds) =
                test_support::run_shamir_counted(sharing, values, |net, state, pools, shares| {
                    test_support::prepare(draw, net, state, pools)?;
                    net.reset();
                    shamir_trace(shares, net, state, pools)
                });
            rounds
        };
        let one_site = [Fr::zero()];
        let four_sites = [Fr::zero(), Fr::from(7u64), Fr::zero(), Fr::from(3u64)];
        for sharing in SHAMIR_SHARINGS {
            let rounds_one = counted(sharing, &one_site);
            assert!(
                rounds_one.iter().all(|&rounds| rounds > 0),
                "sharing={sharing:?}"
            );
            assert_eq!(
                rounds_one,
                counted(sharing, &four_sites),
                "sharing={sharing:?}"
            );
        }
    }

    /// The masked reveal is one `mul_open_vec`: one round for every party, however many sites.
    #[test]
    fn shamir_masked_reveal_costs_one_round_for_every_party() {
        use crate::gadgets::test_support::{self, Draw, SHAMIR_SHARINGS};

        for sharing in SHAMIR_SHARINGS {
            for values in [
                vec![Fr::zero()],
                vec![Fr::zero(), Fr::from(7u64), Fr::zero()],
            ] {
                let draw = Draw {
                    edabits: 0,
                    dabits: 0,
                    online_pairs: 2 * values.len(),
                };
                let (_, rounds) = test_support::run_shamir_counted(
                    sharing,
                    &values,
                    |net, state, pools, shares| {
                        test_support::prepare(draw, net, state, pools)?;
                        net.reset();
                        Ok(shamir_masked_reveal_trace(shares, net, state)?
                            .into_iter()
                            .flat_map(|trace| [trace.is_zero, trace.inverse])
                            .collect())
                    },
                );
                assert!(
                    rounds.iter().all(|&party| party == 1),
                    "sharing={sharing:?} sites={}: {rounds:?}",
                    values.len()
                );
            }
        }
    }
}
