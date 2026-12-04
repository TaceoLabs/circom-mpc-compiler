//! `AliasCheck`: proves a 254-bit decomposition is the canonical (non-aliased) representative,
//! i.e. `< p` (BN254's scalar field modulus) - `circuits/node_modules/circomlib/circuits/aliascheck.circom` wraps
//! `CompConstant(-1)` (`circuits/node_modules/circomlib/circuits/compconstant.circom`), which itself wraps `Num2Bits(135)`.
//!
//! See `ir::GadgetKind::AliasCheck` for why the 519-slot result layout below is derived
//! directly from the real circuit's own signal numbering, and how it differs by one from a
//! reference `DEFAULT_ALIAS_TRACE` implementation elsewhere - that trace omits `Num2Bits`' own
//! single input signal (`num2bits.in`), which this compiler's signal-span accounting doesn't let
//! it skip.
//!
//! Slot order (519 total, no outputs): `[0] compConstant.out` (`== bits[127]`, still a genuine
//! witness signal despite aliasing one of `Num2Bits`' own outputs), `[1..255] compConstant.in[0..254]`
//! (copies of `AliasCheck`'s own 254 inputs, per circom's `==>` semantics), `[255..382] parts[0..127]`,
//! `[382] sout`, `[383..518] num2bits.out[0..135]`, `[518] num2bits.in` (a second copy of `sout`).

use ark_bn254::Fr;
use ark_ff::{One, Zero};
use mpc_core::protocols::shamir::{ShamirPrimeFieldShare, ShamirState};

use super::{linear::LinearOps, num2bits};

/// The inputs of one site.
pub(crate) const INPUTS: usize = 254;
/// The products `in[2i] * in[2i + 1]` of one site, one per part.
pub(crate) const PRODUCTS: usize = INPUTS / 2;
/// The bits the sum of one site's parts is decomposed into.
pub(crate) const SUM_BITS: usize = 135;

/// `CompConstant`'s compile-time constant bits, for `ct = -1` (i.e. `p - 1`, BN254's scalar field
/// modulus minus one) - the same table other rep3 implementations use (`CT_BITS_MINUS_ONE`),
/// since it's an intrinsic property of the field, not implementation-specific logic.
#[rustfmt::skip]
const CT_BITS_MINUS_ONE: [bool; 254] = [
    false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, true, true, true, true, true, true, false, false, true, false, false, true, true,
    false, true, false, true, true, true, true, true, false, false, false, false, true, true, true,
    true, true, false, false, false, false, true, false, true, false, false, false, true, false,
    false, true, false, false, false, false, true, true, true, false, true, false, false, true,
    true, true, false, true, true, false, false, true, true, true, true, false, false, false,
    false, true, false, false, true, false, false, false, false, true, false, true, true, true,
    true, true, false, false, true, true, false, false, false, false, false, true, false, true,
    false, false, true, false, true, true, true, false, true, false, false, false, false, true,
    true, false, true, false, true, false, false, false, false, false, false, true, true, false,
    false, false, false, false, false, true, false, true, true, false, true, true, false, true,
    true, false, true, false, false, false, true, false, false, false, false, false, true, false,
    true, false, false, false, false, true, true, true, false, true, true, false, false, true,
    false, true, false, false, false, false, false, false, false, true, false, true, true, false,
    false, false, true, true, false, false, true, false, false, false, false, true, true, true,
    false, true, false, false, true, true, true, false, false, true, true, true, false, false,
    true, false, false, false, true, false, false, true, true, false, false, false, false, false,
    true, true,
];

/// The 519-slot result trace for one `AliasCheck` site, given its 254 inputs (`in[0..254]`).
///
/// # Panics
///
/// Panics if `input.len() != 254`.
#[must_use]
pub fn plain_trace(input: &[Fr]) -> Vec<Fr> {
    assert_eq!(
        input.len(),
        254,
        "AliasCheck input must be 254 field elements"
    );
    let ct_bits = &CT_BITS_MINUS_ONE;

    let mut b = Fr::from(u128::MAX);
    let mut a = Fr::one();
    let mut e = Fr::one();
    let mut sum = Fr::zero();
    let mut parts = Vec::with_capacity(PRODUCTS);

    for i in 0..PRODUCTS {
        let lo = i * 2;
        let hi = lo + 1;
        let (low_bit, high_bit) = (ct_bits[lo], ct_bits[hi]);
        let (low_sig, high_sig) = (input[lo], input[hi]);
        let part = match (high_bit, low_bit) {
            (false, false) => -b * high_sig * low_sig + b * high_sig + b * low_sig,
            (false, true) => a * high_sig * low_sig - a * low_sig + b * high_sig - a * high_sig + a,
            (true, false) => b * high_sig * low_sig - a * high_sig + a,
            (true, true) => -a * high_sig * low_sig + a,
        };
        sum += part;
        parts.push(part);
        b -= e;
        a += e;
        e += e;
    }

    let sout = sum;
    let bits = num2bits::plain_trace(sout, SUM_BITS);
    let compconstant_out = bits[127];

    let mut trace = Vec::with_capacity(519);
    trace.push(compconstant_out);
    trace.extend_from_slice(input);
    trace.extend(parts);
    trace.push(sout);
    trace.extend(bits);
    trace.push(sout); // num2bits.in - a second copy of sout in circom's own signal numbering
    trace
}

/// Appends the [`PRODUCTS`] `parts` of one site to `parts` and returns their sum, from its 254
/// inputs and the products `in[2i] * in[2i + 1]`. Linear in both, so one implementation serves
/// every protocol.
fn linear_parts<L: LinearOps>(
    ops: &L,
    site: &[L::Share],
    products: &[L::Share],
    parts: &mut Vec<L::Share>,
) -> L::Share {
    let mut b = Fr::from(u128::MAX);
    let mut a = Fr::one();
    let mut e = Fr::one();
    let mut sum = ops.zero();
    for (i, &smsb_times_slsb) in products.iter().enumerate() {
        let lo = i * 2;
        let hi = lo + 1;
        let (low_bit, high_bit) = (CT_BITS_MINUS_ONE[lo], CT_BITS_MINUS_ONE[hi]);
        let (low_sig, high_sig) = (site[lo], site[hi]);
        let part = match (high_bit, low_bit) {
            (false, false) => ops.add(
                ops.add(
                    ops.mul_public(smsb_times_slsb, -b),
                    ops.mul_public(high_sig, b),
                ),
                ops.mul_public(low_sig, b),
            ),
            (false, true) => ops.add_public(
                ops.sub(
                    ops.add(
                        ops.sub(
                            ops.mul_public(smsb_times_slsb, a),
                            ops.mul_public(low_sig, a),
                        ),
                        ops.mul_public(high_sig, b),
                    ),
                    ops.mul_public(high_sig, a),
                ),
                a,
            ),
            (true, false) => ops.add_public(
                ops.sub(
                    ops.mul_public(smsb_times_slsb, b),
                    ops.mul_public(high_sig, a),
                ),
                a,
            ),
            (true, true) => ops.add_public(ops.mul_public(smsb_times_slsb, -a), a),
        };
        sum = ops.add(sum, part);
        parts.push(part);
        b -= e;
        a += e;
        e += e;
    }
    sum
}

/// The operands of every site's products: `in[2i]` and `in[2i + 1]`, for every pair of inputs.
fn pair_operands<S: Copy>(inputs: &[S]) -> (Vec<S>, Vec<S>) {
    let pairs = inputs.as_chunks::<2>().0;
    pairs.iter().map(|&[low, high]| (low, high)).unzip()
}

/// Every site's parts, one site after the other, and every site's sum.
fn all_linear_parts<L: LinearOps>(
    ops: &L,
    inputs: &[L::Share],
    products: &[L::Share],
) -> (Vec<L::Share>, Vec<L::Share>) {
    let mut parts = Vec::with_capacity(products.len());
    let sums = inputs
        .as_chunks::<INPUTS>()
        .0
        .iter()
        .zip(products.as_chunks::<PRODUCTS>().0)
        .map(|(site, products)| linear_parts(ops, site, products, &mut parts))
        .collect();
    (parts, sums)
}

/// The rep3 twin of [`plain_trace`], batched across every site in one `Vm::run_batch` call (dispatched at `Opcode::Gadget`).
/// Ported from a reference `alias_check_trace_helper_rep3` implementation, generalized from one
/// site to a batch and from that implementation's own (518-slot, zero-padded) trace convention
/// to the real 519-slot layout above - `compConstant.in[0..254]` and `compConstant.out` are
/// genuine values here (already in hand as this function's own input, and `bits[127]`
/// respectively), not zero placeholders, at no extra round cost.
///
/// The 127-way products (`mul_vec`) batch across every site in one round - genuinely circuit-wide.
/// The strategy-selected A2B conversion and `bit_inject_many` are batched the same way.
///
/// # Errors
///
/// Returns an error if `inputs` is empty or its length isn't a multiple of 254, or if any
/// underlying network round fails.
pub fn rep3_trace<N: mpc_net::Network>(
    inputs: &[mpc_core::protocols::rep3::Rep3PrimeFieldShare<Fr>],
    net: &N,
    state: &mut mpc_core::protocols::rep3::Rep3State,
) -> eyre::Result<Vec<mpc_core::protocols::rep3::Rep3PrimeFieldShare<Fr>>> {
    use mpc_core::{
        protocols::rep3::{arithmetic, conversion},
        uint::FieldUint,
    };

    eyre::ensure!(
        !inputs.is_empty() && inputs.len().is_multiple_of(INPUTS),
        "AliasCheck rep3_trace: {} inputs is not a multiple of 254",
        inputs.len()
    );
    // Every site's pairwise products, batched into one round.
    let (lhs, rhs) = pair_operands(inputs);
    let products = arithmetic::mul_vec(&lhs, &rhs, net, state)?;
    let ops = super::linear::Rep3Linear { id: state.id };
    let (parts, sums) = all_linear_parts(&ops, inputs, &products);

    // One a2b across every site's sum, then one combined bit-injection.
    let a2b = super::a2b_many_selector(&sums, net, state)?;
    let mut all_bit_shares = Vec::with_capacity(sums.len() * SUM_BITS);
    for a_bits in &a2b {
        all_bit_shares.extend(
            (0..SUM_BITS).map(|i| (a_bits >> i).and_mask(&<Fr as FieldUint>::Uint::from(1u64))),
        );
    }
    let bits = conversion::bit_inject_many(&all_bit_shares, net, state)?;
    Ok(site_traces(inputs, &parts, &sums, &bits))
}

/// Every site's 519 slots, in the layout described at the top of this module, from every site's
/// inputs, parts, sum and sum bits.
fn site_traces<S: Copy>(inputs: &[S], parts: &[S], sums: &[S], bits: &[S]) -> Vec<S> {
    let mut results = Vec::with_capacity(sums.len() * 519);
    for (((input, parts), &sum), bits) in inputs
        .as_chunks::<INPUTS>()
        .0
        .iter()
        .zip(parts.as_chunks::<PRODUCTS>().0)
        .zip(sums)
        .zip(bits.as_chunks::<SUM_BITS>().0)
    {
        results.push(bits[127]);
        results.extend_from_slice(input);
        results.extend_from_slice(parts);
        results.push(sum);
        results.extend_from_slice(bits);
        results.push(sum);
    }
    results
}

/// The Shamir twin of [`rep3_trace`]: the same 127-way products and linear parts, then one
/// decomposition of every site's sum into its 135 bits.
///
/// # Errors
///
/// Returns an error if `inputs` is empty or its length isn't a multiple of 254, or if any
/// underlying network round fails.
pub(crate) fn shamir_trace<N: mpc_net::Network>(
    inputs: &[ShamirPrimeFieldShare<Fr>],
    net: &N,
    state: &mut ShamirState<Fr>,
    pools: &mut super::BitPools,
) -> eyre::Result<Vec<ShamirPrimeFieldShare<Fr>>> {
    use mpc_core::protocols::shamir::arithmetic;

    eyre::ensure!(
        !inputs.is_empty() && inputs.len().is_multiple_of(INPUTS),
        "AliasCheck shamir_trace: {} inputs is not a multiple of 254",
        inputs.len()
    );
    let (lhs, rhs) = pair_operands(inputs);
    let products = arithmetic::mul_vec(&lhs, &rhs, net, state)?;
    let (parts, sums) = all_linear_parts(&super::linear::ShamirLinear, inputs, &products);
    let bits = pools.decompose(&sums, SUM_BITS, net, state)?;
    Ok(site_traces(inputs, &parts, &sums, &bits))
}

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;
    use mpc_core::protocols::rep3::conversion::A2BType;

    use super::*;
    use crate::gadgets::test_support::run3_with_a2b;

    #[test]
    fn rep3_agrees_with_plain_across_two_sites() {
        // Genuine 254-bit decompositions of two small canonical values - exactly the shape
        // AliasCheck's own caller (Num2Bits_strict) feeds it in a real circuit.
        let mut input = super::num2bits::plain_trace(Fr::from(123_456_789u64), 254);
        input.extend(super::num2bits::plain_trace(Fr::from(42u64), 254));
        let mut expected = Vec::new();
        for site in input.as_chunks::<254>().0 {
            expected.extend(plain_trace(site));
        }

        for strategy in [A2BType::Yao, A2BType::Direct] {
            let got = run3_with_a2b(&input, strategy, |net, state, shares| {
                rep3_trace(shares, net, state)
            });
            assert_eq!(got, expected, "strategy={strategy:?}");
        }
    }

    /// Pins the round count: one batched 127-way `mul_vec`, one strategy-selected A2B across the
    /// whole batch, then one `bit_inject_many` - independent of site count.
    #[test]
    fn rep3_cost_is_independent_of_site_count() {
        use crate::gadgets::test_support::run3_counted_with_a2b;

        let input_for = |sites: usize| -> Vec<Fr> {
            let mut input = Vec::new();
            for i in 0..sites {
                input.extend(super::num2bits::plain_trace(
                    Fr::from(123_456_789u64 + i as u64),
                    254,
                ));
            }
            input
        };

        let mut max_by_strategy = Vec::new();
        for strategy in [A2BType::Yao, A2BType::Direct] {
            let (_, rounds_one) =
                run3_counted_with_a2b(&input_for(1), strategy, |net, state, shares| {
                    rep3_trace(shares, net, state)
                });
            let (_, rounds_two) =
                run3_counted_with_a2b(&input_for(2), strategy, |net, state, shares| {
                    rep3_trace(shares, net, state)
                });

            assert_eq!(
                rounds_one.by_party, rounds_two.by_party,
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

        let mut input = super::num2bits::plain_trace(Fr::from(123_456_789u64), 254);
        input.extend(super::num2bits::plain_trace(Fr::from(42u64), 254));
        let mut expected = Vec::new();
        for site in input.as_chunks::<254>().0 {
            expected.extend(plain_trace(site));
        }
        for sharing in SHAMIR_SHARINGS {
            let got = test_support::run_shamir(sharing, &input, |net, state, pools, shares| {
                shamir_trace(shares, net, state, pools)
            });
            assert_eq!(got, expected, "sharing={sharing:?}");
        }
    }

    /// The rounds are those of one batched 127-way `mul_vec` and one decomposition, independent of
    /// site count, once the edaBits, daBits and pairs are prepared.
    #[test]
    fn shamir_cost_is_independent_of_site_count() {
        use crate::gadgets::test_support::{self, Draw, SHAMIR_SHARINGS};

        let counted = |sharing: (usize, usize), sites: u64| {
            let mut input = Vec::new();
            for i in 0..sites {
                input.extend(super::num2bits::plain_trace(
                    Fr::from(123_456_789u64 + i),
                    254,
                ));
            }
            let sites = usize::try_from(sites).expect("a small site count fits in usize");
            let draw = Draw {
                edabits: sites,
                dabits: 135 * sites,
                online_pairs: 127 * sites,
            };
            let (_, rounds) =
                test_support::run_shamir_counted(sharing, &input, |net, state, pools, shares| {
                    test_support::prepare(draw, net, state, pools)?;
                    net.reset();
                    shamir_trace(shares, net, state, pools)
                });
            rounds
        };
        for sharing in SHAMIR_SHARINGS {
            let rounds_one = counted(sharing, 1);
            assert!(
                rounds_one.iter().all(|&rounds| rounds > 0),
                "sharing={sharing:?}"
            );
            assert_eq!(rounds_one, counted(sharing, 2), "sharing={sharing:?}");
        }
    }
}
