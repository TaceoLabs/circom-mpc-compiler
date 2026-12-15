//! `Num2Bits(n)`: bit-decomposes one field element into `n` bits, least-significant first -
//! `out[i] = (in >> i) & 1` (`circuits/node_modules/circomlib/circuits/bitify.circom`). No intermediates: `n` outputs, and
//! nothing else - see `ir::GadgetKind::Num2Bits`.

use ark_ff::BigInteger as _;
use mpc_core::protocols::shamir::{ShamirPrimeFieldShare, ShamirState};

use crate::VmField;

/// `x`'s canonical representative, as `n` bits, least-significant first.
#[must_use]
pub fn plain_trace<F: VmField>(x: F, n: usize) -> Vec<F> {
    let bigint = x.into_bigint();
    (0..n)
        .map(|i| {
            if bigint.get_bit(i) {
                F::one()
            } else {
                F::zero()
            }
        })
        .collect()
}

/// The rep3 twin of [`plain_trace`], batched across every site in one `Vm::run_batch` call (dispatched at `Opcode::Gadget`):
/// one strategy-selected A2B conversion across every site's input, then one `bit_inject_many`
/// across every site's bits.
///
/// # Errors
///
/// Returns an error if any underlying computation/network round fails.
pub fn rep3_trace<F: VmField, N: mpc_net::Network>(
    n: usize,
    inputs: &[mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>],
    net: &N,
    state: &mut mpc_core::protocols::rep3::Rep3State,
) -> eyre::Result<Vec<mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>>> {
    use mpc_core::{protocols::rep3::conversion, uint::FieldUint};

    let a2b = super::a2b_many_selector(inputs, net, state)?;
    let mut all_bits = Vec::with_capacity(inputs.len() * n);
    for a2b in &a2b {
        all_bits.extend((0..n).map(|i| (a2b >> i).and_mask(&<F as FieldUint>::Uint::from(1u64))));
    }
    conversion::bit_inject_many(&all_bits, net, state)
}

/// The Shamir twin of [`rep3_trace`]: every site's input is decomposed into its low `n` bits
/// with one edaBit per site and one daBit per bit. Bits beyond the field's width are zero, as in
/// [`plain_trace`].
///
/// # Errors
///
/// Returns an error if any underlying computation/network round fails.
pub(crate) fn shamir_trace<F: VmField, N: mpc_net::Network>(
    n: usize,
    inputs: &[ShamirPrimeFieldShare<F>],
    net: &N,
    state: &mut ShamirState<F>,
    pools: &mut super::BitPools<F>,
) -> eyre::Result<Vec<ShamirPrimeFieldShare<F>>> {
    let decomposed = decomposed_width::<F>(n);
    if decomposed == 0 {
        return Ok(Vec::new());
    }
    let bits = pools.decompose(inputs, decomposed, net, state)?;
    if n == decomposed {
        return Ok(bits);
    }
    let mut padded = vec![ShamirPrimeFieldShare::zero_share(); inputs.len() * n];
    for (site, bits) in padded.chunks_mut(n).zip(bits.chunks(decomposed)) {
        site[..decomposed].copy_from_slice(bits);
    }
    Ok(padded)
}

/// How many of the `n` output bits can be nonzero: the width of the field.
pub(crate) fn decomposed_width<F: VmField>(n: usize) -> usize {
    n.min(usize::try_from(F::MODULUS_BIT_SIZE).expect("the modulus bit size fits in usize"))
}

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;
    use ark_ff::One as _;
    use mpc_core::protocols::rep3::conversion::A2BType;

    use super::*;
    use crate::gadgets::test_support::run3_with_a2b;

    #[test]
    fn rep3_agrees_with_plain_across_two_sites() {
        let values = [Fr::from(0b101_1010u64), Fr::from(0b000_1111u64)];
        let n = 12;
        let expected: Vec<Fr> = values.iter().flat_map(|&x| plain_trace(x, n)).collect();

        for strategy in [A2BType::Yao, A2BType::Direct] {
            let got = run3_with_a2b(&values, strategy, |net, state, shares| {
                rep3_trace(n, shares, net, state)
            });
            assert_eq!(got, expected, "strategy={strategy:?}");
        }
    }

    /// Pins the round count: one strategy-selected A2B call across the whole batch, then one
    /// `bit_inject_many` - independent of site count.
    #[test]
    fn rep3_cost_is_independent_of_site_count() {
        use crate::gadgets::test_support::run3_counted_with_a2b;

        let n = 12;
        let one_site = [Fr::from(1u64)];
        let four_sites: Vec<Fr> = (1..=4).map(Fr::from).collect();

        let mut max_by_strategy = Vec::new();
        for strategy in [A2BType::Yao, A2BType::Direct] {
            let (_, rounds_one) =
                run3_counted_with_a2b(&one_site, strategy, |net, state, shares| {
                    rep3_trace(n, shares, net, state)
                });
            let (_, rounds_four) =
                run3_counted_with_a2b(&four_sites, strategy, |net, state, shares| {
                    rep3_trace(n, shares, net, state)
                });

            assert_eq!(
                rounds_one.by_party, rounds_four.by_party,
                "strategy={strategy:?}"
            );
            max_by_strategy.push(rounds_one.max());
        }
        assert!(
            max_by_strategy[0] < max_by_strategy[1],
            "Yao must remain the lower-round A2B strategy"
        );
    }

    #[test]
    fn shamir_agrees_with_plain_across_two_sites() {
        use crate::gadgets::test_support::{self, SHAMIR_SHARINGS};

        // 12 bits, fewer than the value has when it is large, and 300, more than the field has.
        let values = [Fr::from(0b101_1010u64), -Fr::one()];
        for n in [12, 254, 300] {
            let expected: Vec<Fr> = values.iter().flat_map(|&x| plain_trace(x, n)).collect();
            for sharing in SHAMIR_SHARINGS {
                let got =
                    test_support::run_shamir(sharing, &values, |net, state, pools, shares| {
                        shamir_trace(n, shares, net, state, pools)
                    });
                assert_eq!(got, expected, "n={n} sharing={sharing:?}");
            }
        }
    }

    /// The rounds are those of one batched decomposition, independent of site count, once the
    /// edaBits and daBits are prepared.
    #[test]
    fn shamir_cost_is_independent_of_site_count() {
        use crate::gadgets::test_support::{self, Draw, SHAMIR_SHARINGS};

        let n = 12;
        let counted = |sharing: (usize, usize), sites: u64| {
            let values: Vec<Fr> = (1..=sites).map(Fr::from).collect();
            let draw = Draw {
                edabits: values.len(),
                dabits: values.len() * n,
                online_pairs: 0,
            };
            let (_, rounds) =
                test_support::run_shamir_counted(sharing, &values, |net, state, pools, shares| {
                    test_support::prepare(draw, net, state, pools)?;
                    net.reset();
                    shamir_trace(n, shares, net, state, pools)
                });
            rounds
        };
        for sharing in SHAMIR_SHARINGS {
            let one_site = counted(sharing, 1);
            assert!(
                one_site.iter().all(|&rounds| rounds > 0),
                "sharing={sharing:?}"
            );
            assert_eq!(one_site, counted(sharing, 4), "sharing={sharing:?}");
        }
    }
}
