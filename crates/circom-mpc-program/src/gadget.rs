//! Which gadget a compiler-side `GadgetSite` runs, and how many result slots
//! it produces. Lives in this crate (rather than `circom-mpc-compiler::ir`) because `Program`'s
//! own instruction/batch types and its on-disk format both need it, and this crate has no
//! dependency on the compiler.

/// A Poseidon2 permutation's state width (`t`), checked at construction against
/// [`crate::POSEIDON2_SUPPORTED_WIDTHS`] rather than at every site that would otherwise
/// re-validate a bare `usize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Poseidon2Width(u32);

impl Poseidon2Width {
    /// Builds a width, checking it against [`crate::POSEIDON2_SUPPORTED_WIDTHS`].
    ///
    /// # Errors
    ///
    /// Returns an error if `t` is not one of the supported widths.
    ///
    /// # Panics
    ///
    /// Never - every value in [`crate::POSEIDON2_SUPPORTED_WIDTHS`] fits into `u32`.
    pub fn new(t: usize) -> eyre::Result<Self> {
        eyre::ensure!(
            crate::POSEIDON2_SUPPORTED_WIDTHS.contains(&t),
            "unsupported Poseidon2 width {t}"
        );
        Ok(Self(
            u32::try_from(t).expect("supported widths fit into u32"),
        ))
    }

    /// The width as a `usize`, for width arithmetic.
    #[must_use]
    pub fn get(self) -> usize {
        self.0 as usize
    }

    /// The width as its wire-format `u32`.
    #[must_use]
    pub fn as_u32(self) -> u32 {
        self.0
    }

    /// Builds a width from its wire-format `u32`, checking it against
    /// [`crate::POSEIDON2_SUPPORTED_WIDTHS`].
    ///
    /// # Errors
    ///
    /// Returns an error if `t` is not one of the supported widths.
    pub fn from_u32(t: u32) -> eyre::Result<Self> {
        Self::new(t as usize)
    }
}

impl std::fmt::Display for Poseidon2Width {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Which gadget a `GadgetSite` runs. Resolved from the instantiated template's
/// name in the compiler's `frontend::build::handle_create_cmp_bucket`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GadgetKind {
    /// Poseidon2 permutation over a `t`-element state (`t` in `{2, 3, 4, 8, 12, 16}`).
    Poseidon2 {
        /// The state width.
        t: Poseidon2Width,
    },
    /// Bit decomposition of one field element into `n` bits.
    Num2Bits {
        /// The number of output bits.
        n: usize,
    },
    /// `1` iff the input is zero, plus the field-inversion helper trace.
    IsZero,
    /// circomlib's `AliasCheck`: over BN254, proves a 254-bit decomposition is the canonical
    /// (non-aliased) representative.
    AliasCheck,
    /// Declassifies `n` values: opens them to every MPC party in the clear if they were `Shared`,
    /// or is the identity if they were already `Public`. A genuine MPC event, not deterministic
    /// local work - see the compiler's `passes::mpc::level`'s re-keyed `GadgetResult` rule for
    /// how a `Reveal` site still charges a network level exactly when its own input was `Shared`,
    /// even though its result's *domain* is unconditionally `Public`.
    Reveal {
        /// The number of values revealed.
        n: usize,
    },
}

impl GadgetKind {
    /// How many result slots (outputs plus intermediates) this gadget produces. Every kind has a
    /// closed form independent of its own implementation - the compiler's `frontend/inline.rs`
    /// cross-checks it against the circom-derived count from
    /// `frontend/mod.rs::compute_signal_spans`, so a trace-layout mistake is a compile-time error
    /// instead of a silently wrong witness.
    #[must_use]
    pub fn expected_results(self) -> usize {
        match self {
            // Mirrors the template structure of `circuits/node_modules/@taceo/circom-lib/circuits/poseidon2.circom`,
            // the same for `Poseidon2(t)` and `Poseidon2Bls12381(t)`:
            //   Poseidon2(t) = [out[t]][in[t]] + Poseidon2Permutation(t)
            //   Poseidon2Permutation(t) = [out[t]][in[t]][rcFull1[4][t]][rcPartial[pr]]
            //                  [rcFull2[4][t]][diag[t]][state[(9+pr)][t]]
            //                  + ExternalMatMulT(t) + 8 x FullRound(t) + pr x PartialRound(t)
            // and result slots are every signal except the site's own `t` inputs. Kept here rather
            // than in `circom-mpc-vm::gadgets` so both crates that need it (this one, for the wire
            // format; the vm crate's gadgets, unit-tested against this for every supported width)
            // depend on it instead of on each other.
            GadgetKind::Poseidon2 { t } => {
                let t = t.get();
                let pr = crate::poseidon2_partial_rounds(t);
                // Acc(n) = [out][in[n]][sums[n]]
                let acc = |n: usize| 2 * n + 1;
                // ExternalMatMul2/3/4 - the fixed-width leaves.
                let emm_leaf = |t: usize| match t {
                    2 => 5,
                    3 => 7,
                    _ => 18,
                };
                // ExternalMatMulT(t) = [out[t]][in[t]] + subtree. For t >= 8 the subtree is
                // (t/4) x ExternalMatMul4 followed by 4 x Acc(t/4).
                let emmt = |t: usize| {
                    if let 2..=4 = t {
                        2 * t + emm_leaf(t)
                    } else {
                        let m = t / 4;
                        2 * t + m * 18 + 4 * acc(m)
                    }
                };
                // InternalMatMulT(t) = [out[t]][in[t]][diag[t]] + a nested InternalMatMul2/3 for
                // those widths, else the own `acc` intermediate plus an Acc(t) subtree.
                let immt = |t: usize| match t {
                    2 => 3 * t + 5,
                    3 => 3 * t + 7,
                    _ => (3 * t + 1) + acc(t),
                };
                // FullRound  = [out][in][RC][linear_layer][sbox] (5t) + ExternalMatMulT + Sbox(t),
                //              where Sbox(t) = [out[t]][in[t]] + t x Sbox_e(4) = 6t.
                let full = 5 * t + emmt(t) + 6 * t;
                // PartialRound = [out[t]][in[t]][RC][diag[t]][linear_layer][sbox] (3t+3)
                //                + Sbox_e(4) + InternalMatMulT.
                let partial = (3 * t + 3) + 4 + immt(t);
                // Poseidon2Permutation's own inputs: in, the round constants and diag.
                let permutation_inputs = t + 8 * t + pr + t;
                let permutation =
                    t + permutation_inputs + (9 + pr) * t + emmt(t) + 8 * full + pr * partial;
                let total = 2 * t + permutation;
                total - t
            }
            // n output bits/values, no intermediates - both Num2Bits(n) and a `TACEO_REVEAL(n)`
            // site's own signal layout skip the site's own inputs.
            GadgetKind::Num2Bits { n } | GadgetKind::Reveal { n } => n,
            // 1 output (is_zero) + 1 intermediate (the masked-inverse helper).
            GadgetKind::IsZero => 2,
            // No outputs. AliasCheck's subtree is its CompConstant subcomponent: 254 input-signal
            // copies + 1 output = 255, + 127 `parts` + 1 `sout`, + CompConstant's child
            // Num2Bits(135) (1 input + 135 bits = 136). Cross-checked directly against
            // `circuits/node_modules/circomlib/circuits/{aliascheck,compconstant}.circom`.
            GadgetKind::AliasCheck => 255 + 127 + 1 + 136,
        }
    }
}
