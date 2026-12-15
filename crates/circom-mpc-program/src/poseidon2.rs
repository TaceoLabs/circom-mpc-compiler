//! Poseidon2's round constants for every supported field and width, which the VM's gadget
//! computes with. All come from the `taceo-poseidon2` crate.

/// How many partial rounds `Poseidon2(t)` runs (`amount_partial_rounds` in the circuit). Part of
/// the circuit's signal layout, and the same for every field.
#[must_use]
pub const fn poseidon2_partial_rounds(t: usize) -> usize {
    if t <= 4 { 56 } else { 57 }
}

use crate::Poseidon2Width;

/// Every table for one width of `Poseidon2(t)` over one field.
#[derive(Debug)]
pub struct Poseidon2RoundConstants<F: 'static> {
    /// The first 4 full rounds x `t`, row-major.
    pub full1: &'static [F],
    /// One constant per partial round.
    pub partial: &'static [F],
    /// The last 4 full rounds x `t`, row-major.
    pub full2: &'static [F],
    /// The internal matrix's diagonal minus 1. Empty for `t` in {2, 3}, whose circuit hardcodes
    /// the internal matrix instead.
    pub diag: &'static [F],
}

/// One width's tables from `taceo-poseidon2`: its external round constants split into the first
/// and last four full rounds, and its diagonal only for `t >= 4`.
macro_rules! tables {
    ($field:ty, $curve:ident, $t:ident) => {{
        use taceo_poseidon2::$curve::$t as p;

        const _: () = assert!(p::ROUNDS_F == 8 && p::ROUNDS_P == poseidon2_partial_rounds(p::T));
        static EXTERNAL: [[$field; p::T]; 8] = p::EXTERNAL_RC;
        static INTERNAL: [$field; p::ROUNDS_P] = p::INTERNAL_RC;
        static DIAG: [$field; p::T] = p::MAT_DIAG_M_1;
        static TABLES: Poseidon2RoundConstants<$field> = Poseidon2RoundConstants {
            full1: EXTERNAL.split_at(4).0.as_flattened(),
            partial: &INTERNAL,
            full2: EXTERNAL.split_at(4).1.as_flattened(),
            diag: if p::T >= 4 { &DIAG } else { &[] },
        };
        &TABLES
    }};
}

macro_rules! curve_tables {
    ($name:ident, $field:ty, $curve:ident, $doc:literal) => {
        #[doc = $doc]
        pub(crate) fn $name(t: Poseidon2Width) -> &'static Poseidon2RoundConstants<$field> {
            match t.get() {
                2 => tables!($field, $curve, t2),
                3 => tables!($field, $curve, t3),
                4 => tables!($field, $curve, t4),
                8 => tables!($field, $curve, t8),
                12 => tables!($field, $curve, t12),
                16 => tables!($field, $curve, t16),
                t => unreachable!("Poseidon2Width {t} has no tables"),
            }
        }
    };
}

curve_tables!(
    bn254,
    ark_bn254::Fr,
    bn254,
    "BN254's tables: `@taceo/circom-lib`'s `poseidon2_constants_bn254.circom`."
);
curve_tables!(
    bls12_381,
    ark_bls12_381::Fr,
    bls12_381,
    "BLS12-381's tables: `@taceo/circom-lib`'s `poseidon2_constants_bls12_381.circom`."
);

#[cfg(test)]
mod tests {
    use crate::{CircomField, POSEIDON2_SUPPORTED_WIDTHS, Poseidon2Width};

    /// Every field has a table for every supported width, in the shape of the circuit's round
    /// schedule.
    fn assert_tables<F: CircomField>() {
        for t in POSEIDON2_SUPPORTED_WIDTHS {
            let rc =
                F::poseidon2_round_constants(Poseidon2Width::new(t).expect("a supported width"));
            assert_eq!(rc.full1.len(), 4 * t, "t={t} full1");
            assert_eq!(rc.full2.len(), 4 * t, "t={t} full2");
            assert_eq!(
                rc.partial.len(),
                super::poseidon2_partial_rounds(t),
                "t={t}"
            );
            assert_eq!(rc.diag.len(), if t >= 4 { t } else { 0 }, "t={t} diag");
        }
    }

    #[test]
    fn every_field_has_tables_for_every_supported_width() {
        assert_tables::<ark_bn254::Fr>();
        assert_tables::<ark_bls12_381::Fr>();
    }
}
