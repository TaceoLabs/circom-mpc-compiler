//! Compile-time folding for circom operators that `ir::Op` has no runtime variant for, plus
//! `Add`/`Sub`/`Mul` when they occur at the root of a static branch condition.
//!
//! `ir::Op` only carries `Add`/`Sub`/`Mul` as runtime ops. Circom
//! source can still use `/`, `\`, `**`, shifts, and bitwise ops, but only where every operand is a
//! compile-time constant - the moment one operand is a genuine circuit value, lowering it becomes
//! an `non-constant-operator` error (`build.rs::handle_compute_bucket`) instead of
//! reaching this module.

use std::cmp::Ordering;

use ark_ff::{BigInteger, PrimeField};
use circom_compiler::intermediate_representation::ir_interface::{OperatorType, SizeOption};
use num_bigint::BigUint;
use num_traits::Zero as _;

/// Field elements as an unsigned big integer, matching circom's own semantics for `\`, `<<`, `>>`,
/// `|`, `&`, `^` (which all operate on the canonical integer representative, not the field element
/// as such).
fn to_bigint<F: PrimeField>(f: F) -> BigUint {
    f.into()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShiftDir {
    Left,
    Right,
}

/// `lhs << rhs` / `lhs >> rhs` with circom's semantics (witness generator `Fr_shl`/`Fr_shr`,
/// equivalently `circom_algebra::modular_arithmetic::shift_l`/`shift_r`):
///
/// - A shift amount `k > floor(p / 2)` is a *negative* shift and reverses direction by `p - k`
///   (so `x << -1 == x >> 1`).
/// - A left shift keeps only the low `F::MODULUS_BIT_SIZE` bits, then reduces mod p.
/// - Shifting by at least 254 bits in either direction gives 0.
fn circom_shift<F: PrimeField>(lhs: F, rhs: F, dir: ShiftDir) -> F {
    let bits = F::MODULUS_BIT_SIZE as usize;
    let modulus = BigUint::from_bytes_le(&F::MODULUS.to_bytes_le());
    let shift = to_bigint(rhs);
    let (amount, dir) = if shift > (&modulus >> 1usize) {
        let flipped = match dir {
            ShiftDir::Left => ShiftDir::Right,
            ShiftDir::Right => ShiftDir::Left,
        };
        (&modulus - shift, flipped)
    } else {
        (shift, dir)
    };
    let amount = match usize::try_from(&amount) {
        Ok(amount) if amount < bits => amount,
        _ => return F::zero(),
    };
    let val = to_bigint(lhs);
    match dir {
        ShiftDir::Left => {
            let mask = (BigUint::from(1u8) << bits) - BigUint::from(1u8);
            F::from(((val << amount) & mask) % modulus)
        }
        ShiftDir::Right => F::from(val >> amount),
    }
}

/// Evaluates `op(lhs, rhs)` at compile time. Most callers use this for operators that have no
/// runtime `Op` variant; branch conditions additionally use it for `Add`/`Sub`/`Mul`, because the
/// root of `if (a + b)` must be evaluated before it can become an IR node.
///
/// Returns `None` if `op` has no compile-time-constant arithmetic semantics here (comparisons,
/// booleans, `Mod`, ...).
pub(super) fn fold_binary<F: PrimeField>(op: &OperatorType, lhs: F, rhs: F) -> Option<F> {
    match op {
        OperatorType::Add => Some(lhs + rhs),
        OperatorType::Sub => Some(lhs - rhs),
        OperatorType::Mul => Some(lhs * rhs),
        OperatorType::Div => (!rhs.is_zero()).then(|| lhs / rhs),
        OperatorType::IntDiv => {
            let lhs = to_bigint(lhs);
            let rhs = to_bigint(rhs);
            (!rhs.is_zero()).then(|| F::from(lhs / rhs))
        }
        OperatorType::Pow => Some(lhs.pow(rhs.into_bigint())),
        OperatorType::ShiftL => Some(circom_shift(lhs, rhs, ShiftDir::Left)),
        OperatorType::ShiftR => Some(circom_shift(lhs, rhs, ShiftDir::Right)),
        OperatorType::BitOr => Some(F::from(to_bigint(lhs) | to_bigint(rhs))),
        OperatorType::BitAnd => Some(F::from(to_bigint(lhs) & to_bigint(rhs))),
        OperatorType::BitXor => Some(F::from(to_bigint(lhs) ^ to_bigint(rhs))),
        _ => None,
    }
}

/// Orders canonical field representatives the way circom orders them: values from
/// `floor(p / 2) + 1` through `p - 1` represent negative integers and therefore precede the
/// non-negative half. Within either half, the canonical representatives retain their usual order.
fn circom_cmp<F: PrimeField>(lhs: F, rhs: F) -> Ordering {
    let lhs = to_bigint(lhs);
    let rhs = to_bigint(rhs);
    let modulus = BigUint::from_bytes_le(&F::MODULUS.to_bytes_le());
    let negative_threshold = (modulus >> 1usize) + BigUint::from(1u8);
    match (lhs >= negative_threshold, rhs >= negative_threshold) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        _ => lhs.cmp(&rhs),
    }
}

/// Evaluates a *comparison or boolean* `op(lhs, rhs)` at compile time, for use as an `if`/`else`
/// condition (`build.rs`'s `Instruction::Branch` arm).
///
/// Deliberately separate from [`fold_binary`], which returns a field element for arithmetic
/// operators. These return a `bool`, are never lowered to a node, and have no runtime counterpart
/// at all - a comparison on a genuine circuit value stays an `Unsupported` error regardless of
/// this function (there is no select/mux `Op` to arithmetize it into). This mirrors
/// how `unroll.rs::get_induction_iter` already evaluates a *loop* condition's comparison at compile
/// time; a branch condition is the same problem, so it gets the same treatment rather than a new one.
///
/// Ordering uses circom's signed field convention: canonical representatives at or above
/// `floor(p / 2) + 1` denote negative integers.
pub(super) fn fold_condition<F: PrimeField>(op: &OperatorType, lhs: F, rhs: F) -> Option<bool> {
    match op {
        // `Eq(n)`'s payload is an array length: `n == Single(1)` is the scalar comparison circom
        // emits for `a == b` on single signals/vars. A wider compare is a genuine element-wise
        // array comparison, which this returns `None` for rather than silently checking only
        // element 0.
        OperatorType::Eq(SizeOption::Single(1)) => Some(lhs == rhs),
        OperatorType::NotEq => Some(lhs != rhs),
        OperatorType::Lesser => Some(circom_cmp(lhs, rhs).is_lt()),
        OperatorType::Greater => Some(circom_cmp(lhs, rhs).is_gt()),
        OperatorType::LesserEq => Some(circom_cmp(lhs, rhs).is_le()),
        OperatorType::GreaterEq => Some(circom_cmp(lhs, rhs).is_ge()),
        OperatorType::BoolAnd => Some(!lhs.is_zero() && !rhs.is_zero()),
        OperatorType::BoolOr => Some(!lhs.is_zero() || !rhs.is_zero()),
        _ => None,
    }
}

/// The unary counterpart of [`fold_condition`], for `if (!x)`.
pub(super) fn fold_unary_condition<F: PrimeField>(op: &OperatorType, operand: F) -> Option<bool> {
    match op {
        OperatorType::BoolNot => Some(operand.is_zero()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use ark_bn254::Fr;
    use ark_ff::Field as _;

    use super::*;

    fn fr(s: &str) -> Fr {
        Fr::from_str(s).expect("valid field element")
    }

    fn pow2(k: u32) -> Fr {
        Fr::from(2u8).pow([u64::from(k)])
    }

    fn shl(a: Fr, k: Fr) -> Fr {
        fold_binary(&OperatorType::ShiftL, a, k).expect("<< folds")
    }

    fn shr(a: Fr, k: Fr) -> Fr {
        fold_binary(&OperatorType::ShiftR, a, k).expect(">> folds")
    }

    #[test]
    fn shift_left_masks_to_254_bits() {
        assert_eq!(shl(Fr::from(1u8), Fr::from(252u16)), pow2(252));
        assert_eq!(shl(Fr::from(1u8), Fr::from(253u16)), pow2(253));
        // circom drops bits at or above 2^254 instead of reducing them mod p.
        assert_eq!(shl(Fr::from(1u8), Fr::from(254u16)), Fr::zero());
        assert_eq!(shl(Fr::from(1u8), Fr::from(255u16)), Fr::zero());
        assert_eq!(shl(Fr::from(3u8), Fr::from(253u16)), pow2(253));
        // (p - 1) << 1 overflows 254 bits; circom masks, it does not reduce 2p - 2 mod p.
        assert_eq!(
            shl(-Fr::from(1u8), Fr::from(1u8)),
            fr("14828463434349501588600065238342573213779232634421927677532012371173334581248")
        );
    }

    #[test]
    fn negative_shift_reverses_direction() {
        let x = Fr::from(8u8);
        for (i, (left, right)) in [(4u8, 16u8), (2, 32), (1, 64)].into_iter().enumerate() {
            let k = -Fr::from(i as u64 + 1);
            assert_eq!(shl(x, k), Fr::from(left), "8 << -{}", i + 1);
            assert_eq!(shr(x, k), Fr::from(right), "8 >> -{}", i + 1);
        }
        // A large negative shift is a large shift the other way, which drops everything.
        assert_eq!(shl(x, -Fr::from(300u16)), Fr::zero());
        assert_eq!(shr(x, -Fr::from(254u16)), Fr::zero());
        assert_eq!(shr(x, -Fr::from(250u16)), pow2(253));
    }

    #[test]
    fn shift_right_matches_integer_shift() {
        assert_eq!(shr(Fr::from(16u8), Fr::from(2u8)), Fr::from(4u8));
        assert_eq!(shr(Fr::from(1u8), Fr::from(1u8)), Fr::zero());
        assert_eq!(shr(-Fr::from(1u8), Fr::from(253u16)), Fr::from(1u8));
        assert_eq!(shr(Fr::from(5u8), Fr::from(1000u16)), Fr::zero());
        // floor(p / 2) is the largest non-negative shift amount.
        let half =
            fr("10944121435919637611123202872628637544274182200208017171849102093287904247808");
        assert_eq!(shr(Fr::from(5u8), half), Fr::zero());
        assert_eq!(shl(Fr::from(5u8), half), Fr::zero());
        assert_eq!(shl(Fr::from(5u8), half + Fr::from(1u8)), Fr::zero());
    }
}
