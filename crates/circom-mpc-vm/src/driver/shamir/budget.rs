//! What one execution of a program draws from a Shamir state, counted from its instructions before
//! the run, so the whole preprocessing happens up front and the online phase never has to generate
//! randomness. A pool that ends the run neither short nor with leftovers proves the count exact.

use circom_mpc_program::{BatchKind, GadgetBatch, GadgetKind, Instruction, Program};

use crate::gadgets::{num2bits, poseidon2};

/// The bits of the decomposition of an `AliasCheck` sum, see `gadgets::aliascheck`.
const ALIAS_CHECK_SUM_BITS: usize = 135;
/// The products of one `AliasCheck` site, see `gadgets::aliascheck`.
const ALIAS_CHECK_PRODUCTS: usize = 127;
/// The correlated randomness pairs of one edaBit, see `edabit_pairs`.
const EDABIT_PAIRS: usize = 0;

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
struct PerSite {
    edabits: usize,
    dabits: usize,
    online_pairs: usize,
}

impl PerSite {
    const NONE: Self = Self {
        edabits: 0,
        dabits: 0,
        online_pairs: 0,
    };

    /// The draw of one site of `kind`, when `kind` is serviced by the driver.
    fn of(kind: BatchKind) -> Self {
        match kind {
            BatchKind::Gadget(GadgetKind::Num2Bits { n }) => {
                let bits = num2bits::decomposed_width(n);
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
                dabits: ALIAS_CHECK_SUM_BITS,
                online_pairs: ALIAS_CHECK_PRODUCTS,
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
    pub(super) fn of(program: &Program) -> eyre::Result<Self> {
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
                    let elements = usize::try_from(entry.len)?;
                    budget.add(
                        PerSite {
                            edabits: 0,
                            dabits: 0,
                            online_pairs: elements,
                        },
                        1,
                    )?;
                }
                Instruction::Gadget(batch) => {
                    let batch = program.gadget_batches().get(batch.index()).ok_or_else(|| {
                        eyre::eyre!("instruction {index} references missing gadget batch {batch}")
                    })?;
                    budget.add_batch(batch)?;
                }
            }
        }
        Ok(budget)
    }

    /// Adds `batch`, if the VM runs it through the driver: a batch of public inputs only takes
    /// the plain path, and draws nothing.
    fn add_batch(&mut self, batch: &GadgetBatch) -> eyre::Result<()> {
        let shared = batch
            .input_slots
            .iter()
            .any(|input| input.bank == circom_mpc_program::Bank::Shared);
        // `IsZeroReveal` is only ever built from shared inputs.
        if shared || batch.kind == BatchKind::IsZeroReveal {
            self.add(PerSite::of(batch.kind), batch.sites)?;
        }
        Ok(())
    }

    fn add(&mut self, per_site: PerSite, sites: usize) -> eyre::Result<()> {
        let scaled = |count: usize| {
            count
                .checked_mul(sites)
                .ok_or_else(|| eyre::eyre!("Shamir preprocessing budget overflows"))
        };
        let sum = |total: usize, count: usize| {
            total
                .checked_add(scaled(count)?)
                .ok_or_else(|| eyre::eyre!("Shamir preprocessing budget overflows"))
        };
        self.edabits = sum(self.edabits, per_site.edabits)?;
        self.dabits = sum(self.dabits, per_site.dabits)?;
        self.online_pairs = sum(self.online_pairs, per_site.online_pairs)?;
        Ok(())
    }

    /// Every correlated randomness pair the run consumes, preprocessing included, for a sharing
    /// of threshold `threshold`: the online pairs, `t` per daBit, the pairs of every edaBit and
    /// the powers of the Poseidon2 masks.
    ///
    /// # Errors
    ///
    /// Returns an error if the count overflows.
    pub(super) fn total_pairs(&self, threshold: usize) -> eyre::Result<usize> {
        let overflow = || eyre::eyre!("Shamir preprocessing budget overflows");
        let dabit_pairs = self.dabits.checked_mul(threshold).ok_or_else(overflow)?;
        let edabit_pairs = self
            .edabits
            .checked_mul(EDABIT_PAIRS)
            .ok_or_else(overflow)?;
        let mask_pairs =
            poseidon2::preprocessing_pairs(self.poseidon2_masks).ok_or_else(overflow)?;
        [self.online_pairs, dabit_pairs, edabit_pairs, mask_pairs]
            .into_iter()
            .try_fold(0usize, usize::checked_add)
            .ok_or_else(overflow)
    }
}
