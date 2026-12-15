//! What one execution of a program draws from a Shamir state, counted from its instructions before
//! the run, so the whole preprocessing happens up front and the online phase never has to generate
//! randomness. A pool that ends the run neither short nor with leftovers proves the count exact.

use std::num::NonZeroUsize;

use circom_mpc_program::{BatchKind, GadgetBatch, GadgetKind, Instruction, Program};

use crate::{
    VmField,
    gadgets::{aliascheck, num2bits, poseidon2},
};

/// What a program draws, in the units of the pools it draws from.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct ShamirBudget {
    /// edaBits, one per decomposed or zero-tested value.
    pub(super) edabits: usize,
    /// daBits, one per bit moved from GF(2^8) into the field.
    pub(super) dabits: usize,
    /// Pairs the online phase consumes: one per multiplication and per opened product or mask.
    pub(super) online_pairs: usize,
    /// Elements of the Poseidon2 s-box mask pool, see `poseidon2::mask_elements`.
    pub(super) poseidon2_masks: usize,
}

/// What one site of a gadget draws.
#[derive(Debug, Clone, Copy)]
pub(super) struct PerSite {
    pub(super) edabits: usize,
    pub(super) dabits: usize,
    pub(super) online_pairs: usize,
}

impl PerSite {
    const NONE: Self = Self {
        edabits: 0,
        dabits: 0,
        online_pairs: 0,
    };

    /// One operand of a multiplication round, which draws one pair.
    pub(super) const MULTIPLICATION: Self = Self {
        edabits: 0,
        dabits: 0,
        online_pairs: 1,
    };

    /// The draw of `sites` sites.
    ///
    /// # Errors
    ///
    /// Returns an error if a count overflows.
    pub(super) fn times(self, sites: usize) -> eyre::Result<Self> {
        let scaled = |count: usize| {
            count
                .checked_mul(sites)
                .ok_or_else(|| eyre::eyre!("Shamir preprocessing budget overflows"))
        };
        Ok(Self {
            edabits: scaled(self.edabits)?,
            dabits: scaled(self.dabits)?,
            online_pairs: scaled(self.online_pairs)?,
        })
    }

    /// The draw of one site of `kind`, when `kind` is serviced by the driver.
    pub(super) fn of<F: VmField>(kind: BatchKind) -> Self {
        match kind {
            BatchKind::Gadget(GadgetKind::Num2Bits { n }) => {
                let bits = num2bits::decomposed_width::<F>(n);
                Self {
                    edabits: usize::from(bits > 0),
                    dabits: bits,
                    online_pairs: 0,
                }
            }
            // One edaBit and daBit for the zero bit, then the two pairs of `inv_vec`: a random
            // mask and its opened product.
            BatchKind::Gadget(GadgetKind::IsZero) => Self {
                edabits: 1,
                dabits: 1,
                online_pairs: 2,
            },
            // A random mask and its opened product.
            BatchKind::IsZeroReveal => Self {
                edabits: 0,
                dabits: 0,
                online_pairs: 2,
            },
            BatchKind::Gadget(GadgetKind::AliasCheck) => Self {
                edabits: 1,
                dabits: aliascheck::SUM_BITS,
                online_pairs: aliascheck::PRODUCTS,
            },
            // `Reveal` opens, Poseidon2 draws from its own pool and a host-precomputed batch
            // draws nothing from the driver.
            BatchKind::Gadget(GadgetKind::Reveal { .. } | GadgetKind::Poseidon2 { .. })
            | BatchKind::PrecomputedPoseidon2 { .. } => Self::NONE,
        }
    }
}

impl ShamirBudget {
    /// Counts the draw of every executable instruction of `program`. Walking instructions rather
    /// than the batch table ignores unreachable batches and counts a repeated one every time.
    ///
    /// # Errors
    ///
    /// Returns an error if an instruction references a missing batch or round, or a count
    /// overflows.
    pub(super) fn of<F: VmField>(program: &Program<F>) -> eyre::Result<Self> {
        let mut budget = Self {
            poseidon2_masks: poseidon2::mask_budget(program)?,
            ..Self::default()
        };
        for (index, instruction) in program.instructions().iter().enumerate() {
            match instruction {
                Instruction::Arith { .. } => {}
                Instruction::Reshare(round) => {
                    let entry = program.rounds().get(round.index()).ok_or_else(|| {
                        eyre::eyre!("instruction {index} references missing round {round}")
                    })?;
                    budget.add(PerSite::MULTIPLICATION, usize::try_from(entry.len)?)?;
                }
                Instruction::Gadget(batch) => {
                    let batch = program.gadget_batches().get(batch.index()).ok_or_else(|| {
                        eyre::eyre!("instruction {index} references missing gadget batch {batch}")
                    })?;
                    budget.add_batch::<F>(batch)?;
                }
            }
        }
        Ok(budget)
    }

    /// Adds `batch`, if the VM runs it through the driver: a batch of public inputs only takes
    /// the plain path, and draws nothing.
    fn add_batch<F: VmField>(&mut self, batch: &GadgetBatch) -> eyre::Result<()> {
        // `IsZeroReveal` is only ever built from shared inputs.
        if batch.has_shared_input() || batch.kind == BatchKind::IsZeroReveal {
            self.add(PerSite::of::<F>(batch.kind), batch.sites)?;
        }
        Ok(())
    }

    fn add(&mut self, per_site: PerSite, sites: usize) -> eyre::Result<()> {
        let draw = per_site.times(sites)?;
        let sum = |total: usize, count: usize| {
            total
                .checked_add(count)
                .ok_or_else(|| eyre::eyre!("Shamir preprocessing budget overflows"))
        };
        self.edabits = sum(self.edabits, draw.edabits)?;
        self.dabits = sum(self.dabits, draw.dabits)?;
        self.online_pairs = sum(self.online_pairs, draw.online_pairs)?;
        Ok(())
    }

    /// Every correlated randomness pair the run consumes, preprocessing included, for a sharing
    /// of threshold `threshold`: the online pairs, `t` per daBit and the powers of the Poseidon2
    /// masks. edaBits are dealt directly by the parties and consume no pairs.
    ///
    /// # Errors
    ///
    /// Returns an error if the count overflows.
    pub(super) fn total_pairs(&self, threshold: NonZeroUsize) -> eyre::Result<usize> {
        let overflow = || eyre::eyre!("Shamir preprocessing budget overflows");
        let dabit_pairs = self
            .dabits
            .checked_mul(threshold.get())
            .ok_or_else(overflow)?;
        let mask_pairs =
            poseidon2::preprocessing_pairs(self.poseidon2_masks).ok_or_else(overflow)?;
        [self.online_pairs, dabit_pairs, mask_pairs]
            .into_iter()
            .try_fold(0usize, usize::checked_add)
            .ok_or_else(overflow)
    }
}

#[cfg(test)]
mod tests {
    use circom_mpc_program::{Bank, BatchKind, GadgetKind, Poseidon2Width};

    use super::{
        super::fixtures::{self, Step},
        *,
    };

    const NUM2BITS_12: BatchKind = BatchKind::Gadget(GadgetKind::Num2Bits { n: 12 });
    const IS_ZERO: BatchKind = BatchKind::Gadget(GadgetKind::IsZero);

    /// The budget of one batch of `sites` sites of `kind`, run `runs` times.
    fn budget_of(kind: BatchKind, sites: usize, bank: Bank, runs: usize) -> ShamirBudget {
        let steps: Vec<_> = (0..runs).map(|_| Step::Gadget(0)).collect();
        ShamirBudget::of(&fixtures::program(
            vec![fixtures::batch(kind, sites, bank)],
            &[],
            &steps,
        ))
        .expect("the fixture program derives a budget")
    }

    fn threshold(threshold: usize) -> NonZeroUsize {
        NonZeroUsize::new(threshold).expect("the test thresholds are not zero")
    }

    fn budget(edabits: usize, dabits: usize, online_pairs: usize) -> ShamirBudget {
        ShamirBudget {
            edabits,
            dabits,
            online_pairs,
            poseidon2_masks: 0,
        }
    }

    #[test]
    fn a_program_without_instructions_draws_nothing() {
        let empty = fixtures::program(Vec::new(), &[], &[]);
        assert_eq!(
            ShamirBudget::of(&empty).expect("the fixture program derives a budget"),
            ShamirBudget::default()
        );
    }

    #[test]
    fn num2bits_draws_one_edabit_per_site_and_one_dabit_per_bit() {
        assert_eq!(budget_of(NUM2BITS_12, 3, Bank::Shared, 1), budget(3, 36, 0));
    }

    #[test]
    fn num2bits_beyond_the_field_width_draws_for_the_field_width_only() {
        let kind = BatchKind::Gadget(GadgetKind::Num2Bits { n: 300 });
        assert_eq!(budget_of(kind, 1, Bank::Shared, 1), budget(1, 254, 0));
    }

    #[test]
    fn iszero_draws_a_bit_and_a_masked_inversion_per_site() {
        assert_eq!(budget_of(IS_ZERO, 2, Bank::Shared, 1), budget(2, 2, 4));
    }

    #[test]
    fn the_fused_iszero_reveal_draws_only_its_mask_and_product() {
        assert_eq!(
            budget_of(BatchKind::IsZeroReveal, 2, Bank::Shared, 1),
            budget(0, 0, 4)
        );
    }

    #[test]
    fn aliascheck_draws_its_decomposition_and_products() {
        let kind = BatchKind::Gadget(GadgetKind::AliasCheck);
        assert_eq!(budget_of(kind, 1, Bank::Shared, 1), budget(1, 135, 127));
    }

    #[test]
    fn reveal_draws_nothing() {
        let kind = BatchKind::Gadget(GadgetKind::Reveal { n: 2 });
        assert_eq!(budget_of(kind, 1, Bank::Shared, 1), ShamirBudget::default());
    }

    /// A batch of public inputs takes the plain path, so the driver draws nothing for it.
    #[test]
    fn an_all_public_batch_draws_nothing() {
        assert_eq!(
            budget_of(NUM2BITS_12, 3, Bank::Public, 1),
            ShamirBudget::default()
        );
        assert_eq!(
            budget_of(IS_ZERO, 2, Bank::Public, 1),
            ShamirBudget::default()
        );
    }

    /// The budget walks instructions, so a batch run twice is drawn twice.
    #[test]
    fn a_repeated_batch_is_counted_every_time() {
        assert_eq!(budget_of(IS_ZERO, 2, Bank::Shared, 3), budget(6, 6, 12));
    }

    /// The batch table is not the budget: a batch no instruction runs draws nothing.
    #[test]
    fn an_unreachable_batch_draws_nothing() {
        let unreachable =
            fixtures::program(vec![fixtures::batch(IS_ZERO, 2, Bank::Shared)], &[], &[]);
        assert_eq!(
            ShamirBudget::of(&unreachable).expect("the fixture program derives a budget"),
            ShamirBudget::default()
        );
    }

    #[test]
    fn a_reshare_round_draws_one_pair_per_operand() {
        let rounds = fixtures::program(
            Vec::new(),
            &[5, 2],
            &[Step::Round(0), Step::Round(1), Step::Round(0)],
        );
        assert_eq!(
            ShamirBudget::of(&rounds).expect("the fixture program derives a budget"),
            budget(0, 0, 12)
        );
    }

    #[test]
    fn poseidon2_draws_masks_for_shared_sites_only() {
        let t = Poseidon2Width::new(3).expect("3 is a supported width");
        let kind = BatchKind::Gadget(GadgetKind::Poseidon2 { t });

        let shared = budget_of(kind, 2, Bank::Shared, 1);
        // 8 full rounds of 3 s-boxes and 56 partial rounds of 1, per site.
        assert_eq!(shared.poseidon2_masks, 2 * (8 * 3 + 56));
        assert_eq!(
            (shared.edabits, shared.dabits, shared.online_pairs),
            (0, 0, 0)
        );

        assert_eq!(budget_of(kind, 2, Bank::Public, 1).poseidon2_masks, 0);
    }

    #[test]
    fn a_host_precomputed_poseidon2_draws_nothing() {
        let t = Poseidon2Width::new(3).expect("3 is a supported width");
        let kind = BatchKind::PrecomputedPoseidon2 { t };
        assert_eq!(budget_of(kind, 2, Bank::Shared, 1), ShamirBudget::default());
    }

    /// `t` pairs per daBit, the online pairs, and five per Poseidon2 mask.
    #[test]
    fn total_pairs_adds_online_pairs_dabit_pairs_and_mask_pairs() {
        let total = ShamirBudget {
            edabits: 9,
            dabits: 4,
            online_pairs: 10,
            poseidon2_masks: 3,
        };
        assert_eq!(
            total
                .total_pairs(threshold(2))
                .expect("a small budget does not overflow"),
            10 + 4 * 2 + 3 * 5
        );
        assert_eq!(
            total
                .total_pairs(threshold(1))
                .expect("a small budget does not overflow"),
            10 + 4 + 3 * 5
        );
    }

    #[test]
    fn total_pairs_reports_an_overflow() {
        let dabits = ShamirBudget {
            dabits: usize::MAX,
            ..ShamirBudget::default()
        };
        drop(
            dabits
                .total_pairs(threshold(2))
                .expect_err("the daBit pairs overflow"),
        );
        let masks = ShamirBudget {
            poseidon2_masks: usize::MAX,
            ..ShamirBudget::default()
        };
        drop(
            masks
                .total_pairs(threshold(1))
                .expect_err("the mask pairs overflow"),
        );
        let sum = ShamirBudget {
            online_pairs: usize::MAX,
            dabits: 1,
            ..ShamirBudget::default()
        };
        drop(
            sum.total_pairs(threshold(1))
                .expect_err("the total overflows"),
        );
    }
}
