//! Poseidon2 permutation traces for `circuits/node_modules/@taceo/circom-lib/circuits/poseidon2.circom`, computed from **that
//! template's own signal layout**.
//!
//! The layout rule that is easy to get wrong: circom lays out each component as
//! `[outputs][inputs][own intermediates][subcomponent subtrees]`, and **sibling subcomponent
//! subtrees are ordered by the callee template's definition order in the source file**, not by the
//! order their creating statements execute. Hence `FullRound` emits `ExternalMatMulT` before
//! `Sbox`, `ExternalMatMulT`'s `t >= 8` branch emits its `Acc` subtrees before its
//! `ExternalMatMul4`s, and all 8 `FullRound` blocks precede every `PartialRound` block even though
//! execution interleaves them - so **layout order is not execution order**. All confirmed against
//! circom's own R1CS by the compiler-tests crate's `precomputation_poseidon2_test`.
//!
//! Structure: `Ops` is the arithmetic backend (plain and rep3; only `Ops::sbox_layer`
//! communicates), `walk` the permutation itself (layer-major across every site in lock-step, so a
//! batch's s-boxes at one round are a single `sbox_layer` call), and `SiteOutput` the sparse sink
//! that records only requested result slots while the walk still evolves the full state.

use std::collections::HashMap;

/// Every width `poseidon2.circom` defines.
use circom_mpc_program::POSEIDON2_SUPPORTED_WIDTHS as SUPPORTED_WIDTHS;
pub use circom_mpc_program::Poseidon2RoundConstants;
use circom_mpc_program::poseidon2_partial_rounds as partial_rounds;
use mpc_core::MpcState as _;

use crate::VmField;

/// `F`'s constant tables for `t`.
///
/// # Errors
///
/// Returns an error if `t` is not a supported width.
fn load_round_constants<F: VmField>(t: usize) -> eyre::Result<&'static Poseidon2RoundConstants<F>> {
    Ok(F::poseidon2_round_constants(
        circom_mpc_program::Poseidon2Width::new(t)?,
    ))
}

mod shamir;

pub use shamir::ShamirPoseidon2Service;
pub(crate) use shamir::{
    ShamirPoseidon2Preprocessing, preprocess_shamir, preprocessing_pairs,
    shamir_trace_requested_preprocessed,
};

// --- Signal counts, mirroring the circuit's own template structure ---

/// `Acc(n)`: `[out][in[n]][sums[n]]`.
const fn acc_signals(n: usize) -> usize {
    2 * n + 1
}

/// `ExternalMatMul2`/`3`/`4` - the fixed-width leaves of `ExternalMatMulT`.
const fn external_matmul_leaf_signals(t: usize) -> usize {
    match t {
        2 => 5,  // [out[2]][in[2]][sum]
        3 => 7,  // [out[3]][in[3]][sum]
        _ => 18, // [out[4]][in[4]][10 named intermediates]
    }
}

/// `ExternalMatMulT(t)`: `[out[t]][in[t]]` plus its subtree.
const fn external_matmul_signals(t: usize) -> usize {
    if let 2..=4 = t {
        2 * t + external_matmul_leaf_signals(t)
    } else {
        let m = t / 4;
        // 4 x Acc(m), then m x ExternalMatMul4 - in that order, per the instance-id rule (a sum,
        // so the two terms' order here doesn't matter; see `external_matmul` for where it does).
        2 * t + m * 18 + 4 * acc_signals(m)
    }
}

/// `InternalMatMulT(t)`: `[out[t]][in[t]][diag[t]]` (+ `acc` and an `Acc(t)` subtree for
/// `t >= 4`).
const fn internal_matmul_signals(t: usize) -> usize {
    match t {
        2 => 3 * t + 5,
        3 => 3 * t + 7,
        _ => (3 * t + 1) + acc_signals(t),
    }
}

/// `Sbox_e`: `[out][in][square][pow_4]`.
const SBOX_E_SIGNALS: usize = 4;

/// `Sbox(t)`: `[out[t]][in[t]]` + `t` x `Sbox_e`.
const fn sbox_signals(t: usize) -> usize {
    2 * t + t * SBOX_E_SIGNALS
}

/// `FullRound(t)`: `[out[t]][in[t]][RC[t]][linear_layer[t]][sbox[t]]` + `ExternalMatMulT` + `Sbox`.
const fn full_round_signals(t: usize) -> usize {
    5 * t + external_matmul_signals(t) + sbox_signals(t)
}

/// `PartialRound(t)`: `[out[t]][in[t]][RC][diag[t]][linear_layer][sbox]` + `Sbox_e` +
/// `InternalMatMulT`.
const fn partial_round_signals(t: usize) -> usize {
    (3 * t + 3) + SBOX_E_SIGNALS + internal_matmul_signals(t)
}

/// `Poseidon2Permutation(t)`'s own inputs: `[in[t]][rcFull1[4][t]][rcPartial[pr]][rcFull2[4][t]]
/// [diag[t]]`.
const fn permutation_inputs(t: usize) -> usize {
    10 * t + partial_rounds(t)
}

/// Every signal `Poseidon2(t)`'s own body and transitive subtree declare, **inputs included**.
pub(crate) const fn total_signals(t: usize) -> usize {
    let pr = partial_rounds(t);
    // Poseidon2(t): [out[t]][in[t]] + Poseidon2Permutation(t), which is
    // [out[t]][inputs][state[(9+pr)][t]] + ExternalMatMulT + 8 x FullRound + pr x PartialRound
    2 * t
        + t
        + permutation_inputs(t)
        + (9 + pr) * t
        + external_matmul_signals(t)
        + 8 * full_round_signals(t)
        + pr * partial_round_signals(t)
}

/// How many result slots one site occupies - every signal except the site's own `t` inputs, which the
/// caller supplies rather than the gadget producing. Must equal
/// `ir::GadgetKind::Poseidon2 { t }.expected_results()`.
pub(crate) const fn result_slots(t: usize) -> usize {
    total_signals(t) - t
}

// --- The arithmetic backend ---

/// One `Sbox_e`'s three witness values, for `x^5`.
struct SboxTrace<V> {
    square: V,
    pow4: V,
    out: V,
}

/// The field operations the walker needs. Everything except [`Self::sbox_layer`] is local work, free
/// in every domain.
trait Ops<F: VmField> {
    type V: Clone + Default;

    /// A known constant as a value. The circuit's `RC[..]` signals are real witness positions, so
    /// these must be representable in `V`, not just used as scalars.
    fn public(&mut self, c: F) -> Self::V;
    fn add(&mut self, a: &Self::V, b: &Self::V) -> Self::V;
    fn add_public(&mut self, a: &Self::V, c: F) -> Self::V;
    fn mul_public(&mut self, a: &Self::V, c: F) -> Self::V;
    /// One s-box layer for a whole batch at once, into `out` (reused across rounds) - the only
    /// step that communicates.
    fn sbox_layer(&mut self, xs: &[Self::V], out: &mut Vec<SboxTrace<Self::V>>)
    -> eyre::Result<()>;
}

struct PlainOps;

impl<F: VmField> Ops<F> for PlainOps {
    type V = F;

    fn public(&mut self, c: F) -> F {
        c
    }
    fn add(&mut self, a: &F, b: &F) -> F {
        *a + *b
    }
    fn add_public(&mut self, a: &F, c: F) -> F {
        *a + c
    }
    fn mul_public(&mut self, a: &F, c: F) -> F {
        *a * c
    }
    fn sbox_layer(&mut self, xs: &[F], out: &mut Vec<SboxTrace<F>>) -> eyre::Result<()> {
        out.clear();
        out.extend(xs.iter().map(|&x| {
            let square = x * x;
            let pow4 = square * square;
            SboxTrace {
                square,
                pow4,
                out: pow4 * x,
            }
        }));
        Ok(())
    }
}

// --- The permutation, layer-major over every site ---

/// Marks a logical slot a sparse site did not request in its [`SiteOutput`] lookup table.
const NOT_REQUESTED: u32 = u32::MAX;

/// Index-addressed output for one site, writing only the requested logical result slots straight
/// into that site's row of the caller's flat result buffer. The witness layout is not execution
/// ordered: the second full-round group executes after the partial rounds but precedes them in
/// signal order. Directly addressing requested logical slots preserves that layout without
/// retaining whole round blocks.
struct SiteOutput<'a, V> {
    /// `logical -> position` for a sparse row (shared by every site with the same row); `None` for
    /// a full row, where a logical slot is its own position.
    positions: Option<&'a [u32]>,
    /// Positions `0..head.len()`; empty except for a full row split into a [`crate::SiteTrace`]'s
    /// `output`/`intermediate`, which is then written in place.
    head: &'a mut [V],
    /// Positions `head.len()..`.
    values: &'a mut [V],
    /// Which positions have been written; `finish` rejects any left unwritten.
    written: Vec<bool>,
}

impl<'a, V: Clone> SiteOutput<'a, V> {
    fn new(positions: Option<&'a [u32]>, values: &'a mut [V]) -> Self {
        Self::split(positions, &mut [], values)
    }

    fn split(positions: Option<&'a [u32]>, head: &'a mut [V], values: &'a mut [V]) -> Self {
        Self {
            positions,
            written: vec![false; head.len() + values.len()],
            head,
            values,
        }
    }

    fn destination(&self, logical: usize) -> Option<usize> {
        match self.positions {
            None => Some(logical),
            Some(positions) => {
                let position = positions[logical];
                (position != NOT_REQUESTED).then_some(position as usize)
            }
        }
    }

    fn wants(&self, logical: usize) -> bool {
        self.destination(logical).is_some()
    }

    fn write(&mut self, destination: usize, value: V) {
        debug_assert!(
            !self.written[destination],
            "result position {destination} recorded twice"
        );
        self.written[destination] = true;
        match destination.checked_sub(self.head.len()) {
            None => self.head[destination] = value,
            Some(position) => self.values[position] = value,
        }
    }

    fn record(&mut self, logical: usize, value: &V) {
        if let Some(destination) = self.destination(logical) {
            self.write(destination, value.clone());
        }
    }

    fn record_owned(&mut self, logical: usize, value: V) {
        if let Some(destination) = self.destination(logical) {
            self.write(destination, value);
        }
    }

    fn record_slice(&mut self, start: usize, values: &[V]) {
        for (offset, value) in values.iter().enumerate() {
            self.record(start + offset, value);
        }
    }

    fn finish(&self, site: usize) -> eyre::Result<()> {
        if let Some(position) = self.written.iter().position(|&written| !written) {
            eyre::bail!("Poseidon2 site {site} did not emit requested result position {position}");
        }
        Ok(())
    }
}

/// Starts of the sections in one site's logical result layout: `Poseidon2(t)`'s `out[t]` at 0, then
/// its `Poseidon2Permutation(t)` subtree. The site's top-level inputs are supplied by the caller and
/// therefore omitted from the result slots.
struct Layout {
    /// `Poseidon2Permutation`'s `out[t]`, then its inputs `in[t]`, `rcFull1[4][t]`,
    /// `rcPartial[pr]`, `rcFull2[4][t]` and `diag[t]`.
    permutation_out: usize,
    permutation_in: usize,
    rc_full1: usize,
    rc_partial: usize,
    rc_full2: usize,
    diag: usize,
    states: usize,
    initial_matmul: usize,
    full: usize,
    partial: usize,
}

impl Layout {
    fn new(t: usize) -> Self {
        let pr = partial_rounds(t);
        let permutation_out = t;
        let permutation_in = permutation_out + t;
        let rc_full1 = permutation_in + t;
        let rc_partial = rc_full1 + 4 * t;
        let rc_full2 = rc_partial + pr;
        let diag = rc_full2 + 4 * t;
        let states = diag + t;
        debug_assert_eq!(
            states,
            permutation_out + t + permutation_inputs(t),
            "the permutation's out and inputs precede its state"
        );
        let initial_matmul = states + (9 + pr) * t;
        let full = initial_matmul + external_matmul_signals(t);
        let partial = full + 8 * full_round_signals(t);
        debug_assert_eq!(
            partial + pr * partial_round_signals(t),
            result_slots(t),
            "Layout::new must account for every result slot"
        );
        Self {
            permutation_out,
            permutation_in,
            rc_full1,
            rc_partial,
            rc_full2,
            diag,
            states,
            initial_matmul,
            full,
            partial,
        }
    }
}

/// Records the constant `c` at `logical`, if requested. The circuit's round constants and
/// diagonals are real witness positions, so they must be representable in `V`.
fn record_public<F: VmField, O: Ops<F>>(
    ops: &mut O,
    output: &mut SiteOutput<'_, O::V>,
    logical: usize,
    c: F,
) {
    if output.wants(logical) {
        let value = ops.public(c);
        output.record_owned(logical, value);
    }
}

/// Records a `diag[t]` input signal at `base`. For `t` in {2, 3} the circuit leaves it zero:
/// `diag` is empty there, since the internal matrix is hardcoded.
fn record_diag<F: VmField, O: Ops<F>>(
    ops: &mut O,
    output: &mut SiteOutput<'_, O::V>,
    base: usize,
    t: usize,
    diag: &[F],
) {
    for i in 0..t {
        record_public(
            ops,
            output,
            base + i,
            diag.get(i).copied().unwrap_or(F::ZERO),
        );
    }
}

/// `Acc(n)` over `input`. Records `[out][in[n]][sums[n]]` at `base`, while retaining only the
/// running sum needed by state evolution.
fn acc<'v, F: VmField, O: Ops<F>>(
    ops: &mut O,
    input: impl ExactSizeIterator<Item = &'v O::V>,
    trace: &mut SiteOutput<'_, O::V>,
    base: usize,
) -> O::V
where
    O::V: 'v,
{
    let n = input.len();
    let mut input = input.enumerate();
    let (_, first) = input.next().expect("Acc takes at least one element");
    let mut sum = first.clone();
    trace.record(base + 1, first);
    trace.record(base + 1 + n, &sum);
    for (i, x) in input {
        sum = ops.add(&sum, x);
        trace.record(base + 1 + i, x);
        trace.record(base + 1 + n + i, &sum);
    }
    trace.record(base, &sum);
    sum
}

/// `2 * x` as an addition - cheaper than a `mul_public` by 2 in every domain.
fn double<F: VmField, O: Ops<F>>(ops: &mut O, x: &O::V) -> O::V {
    ops.add(x, x)
}

/// `ExternalMatMul2`/`3`/`4` over exactly 2, 3 or 4 elements, writing its outputs into `out`.
fn external_matmul_leaf<F: VmField, O: Ops<F>>(
    ops: &mut O,
    input: &[O::V],
    out: &mut [O::V],
    trace: &mut SiteOutput<'_, O::V>,
    base: usize,
) {
    let t = input.len();
    trace.record_slice(base + t, input);
    match t {
        2 | 3 => {
            // out[i] = in[i] + sum
            let mut sum = input[0].clone();
            for x in &input[1..] {
                sum = ops.add(&sum, x);
            }
            for (o, x) in out.iter_mut().zip(input) {
                *o = ops.add(x, &sum);
            }
            trace.record(base + 2 * t, &sum);
        }
        4 => {
            let double_in1 = double(ops, &input[1]);
            let double_in3 = double(ops, &input[3]);
            let t_0 = ops.add(&input[0], &input[1]);
            let t_1 = ops.add(&input[2], &input[3]);
            let quad_t_0 = double(ops, &t_0);
            let quad_t_0 = double(ops, &quad_t_0);
            let quad_t_1 = double(ops, &t_1);
            let quad_t_1 = double(ops, &quad_t_1);
            let t_2 = ops.add(&double_in1, &t_1);
            let t_3 = ops.add(&double_in3, &t_0);
            let t_4 = ops.add(&quad_t_1, &t_3);
            let t_5 = ops.add(&quad_t_0, &t_2);
            out[0] = ops.add(&t_3, &t_5);
            out[1] = t_5.clone();
            out[2] = ops.add(&t_2, &t_4);
            out[3] = t_4.clone();
            // Source-declaration order of the 10 named intermediates.
            for (i, value) in [
                &double_in1,
                &double_in3,
                &t_0,
                &t_1,
                &quad_t_0,
                &quad_t_1,
                &t_2,
                &t_3,
                &t_4,
                &t_5,
            ]
            .into_iter()
            .enumerate()
            {
                trace.record(base + 2 * t + i, value);
            }
        }
        n => unreachable!("external_matmul_leaf takes 2, 3 or 4 elements, got {n}"),
    }
    trace.record_slice(base, out);
}

/// `ExternalMatMulT(t)`: `[out[t]][in[t]][subtree]`, writing its outputs into `out`. For `t >= 8`,
/// `mds_out` (length `t`) holds the `ExternalMatMul4` outputs.
fn external_matmul<F: VmField, O: Ops<F>>(
    ops: &mut O,
    input: &[O::V],
    out: &mut [O::V],
    mds_out: &mut [O::V],
    trace: &mut SiteOutput<'_, O::V>,
    base: usize,
) {
    let t = input.len();
    trace.record_slice(base + t, input);
    if t <= 4 {
        external_matmul_leaf(ops, input, out, trace, base + 2 * t);
    } else {
        let m = t / 4;
        // `mds[]` is created textually before `accs[]` in `ExternalMatMulT`'s source, but circom
        // orders sibling subcomponents by *template definition order in the file*, not by
        // creation-statement order within the enclosing body - `template Acc(t)` is defined before
        // `template ExternalMatMul4` in `poseidon2.circom`, so every `accs[]` instance is numbered
        // before every `mds[]` instance. Cross-checked against a real circom witness
        // (`main.Poseidon2_..ExternalMatMulT_...accs[0].out` precedes `.mds[0].out[0]`).
        let accs_base = base + 2 * t;
        let mds_base = accs_base + 4 * acc_signals(m);
        for i in 0..m {
            external_matmul_leaf(
                ops,
                &input[4 * i..4 * i + 4],
                &mut mds_out[4 * i..4 * i + 4],
                trace,
                mds_base + i * external_matmul_leaf_signals(4),
            );
        }
        // Column `l` is every `mds` output's element `l`.
        let acc_out: [O::V; 4] = std::array::from_fn(|l| {
            let column = mds_out.iter().skip(l).step_by(4);
            acc(ops, column, trace, accs_base + l * acc_signals(m))
        });
        for (o, (x, a)) in out
            .iter_mut()
            .zip(mds_out.iter().zip(acc_out.iter().cycle()))
        {
            *o = ops.add(x, a);
        }
    }
    trace.record_slice(base, out);
}

/// `InternalMatMul2`/`3` - a genuine nested subcomponent for those widths, hence its own block
/// (`[out[t]][in[t]][sum]`) rather than inlined arithmetic.
fn internal_matmul_leaf<F: VmField, O: Ops<F>>(
    ops: &mut O,
    input: &[O::V],
    out: &mut [O::V],
    trace: &mut SiteOutput<'_, O::V>,
    base: usize,
) {
    let t = input.len();
    let mut sum = input[0].clone();
    for x in &input[1..] {
        sum = ops.add(&sum, x);
    }
    // The last element is doubled; the rest pass through.
    for (i, (o, x)) in out.iter_mut().zip(input).enumerate() {
        *o = if i == t - 1 {
            let scaled = double(ops, x);
            ops.add(&scaled, &sum)
        } else {
            ops.add(x, &sum)
        };
    }
    trace.record_slice(base, out);
    trace.record_slice(base + t, input);
    trace.record(base + 2 * t, &sum);
}

/// `InternalMatMulT(t)`: `[out[t]][in[t]][diag[t]]` plus either a nested `InternalMatMul2`/`3` subcomponent, or
/// (for `t >= 4`) the own intermediate `acc` followed by its `Acc(t)` subtree. Writes its outputs
/// into `out`.
fn internal_matmul<F: VmField, O: Ops<F>>(
    ops: &mut O,
    input: &[O::V],
    diag: &[F],
    out: &mut [O::V],
    trace: &mut SiteOutput<'_, O::V>,
    base: usize,
) {
    let t = input.len();
    trace.record_slice(base + t, input);
    record_diag(ops, trace, base + 2 * t, t, diag);
    if let 2..=3 = t {
        internal_matmul_leaf(ops, input, out, trace, base + 3 * t);
    } else {
        let acc_value = acc(ops, input.iter(), trace, base + 3 * t + 1);
        for (o, (x, &d)) in out.iter_mut().zip(input.iter().zip(diag)) {
            let scaled = ops.mul_public(x, d);
            *o = ops.add(&scaled, &acc_value);
        }
        // Own intermediate `acc` precedes the `Acc(t)` subtree.
        trace.record(base + 3 * t, &acc_value);
    }
    trace.record_slice(base, out);
}

/// Records `Sbox_e`'s block: `[out][in][square][pow_4]`.
fn record_sbox_e<V: Clone>(
    output: &mut SiteOutput<'_, V>,
    base: usize,
    input: &V,
    trace: &SboxTrace<V>,
) {
    output.record(base, &trace.out);
    output.record(base + 1, input);
    output.record(base + 2, &trace.square);
    output.record(base + 3, &trace.pow4);
}

/// One site's evolving permutation state and its output sink.
struct Site<'a, V> {
    state: Vec<V>,
    output: SiteOutput<'a, V>,
}

struct WalkState<'ops, 'output, F: VmField, O: Ops<F>> {
    ops: &'ops mut O,
    t: usize,
    layout: Layout,
    sites: Vec<Site<'output, O::V>>,
    // Reused across rounds to avoid per-round allocation. `next`, `sbox_out` and `mds_out` are
    // `t`-wide (`mds_out` empty for `t <= 4`) and fully overwritten by each site's round.
    linear: Vec<O::V>,
    sboxes: Vec<SboxTrace<O::V>>,
    /// The round's matrix-layer output; swapped with the site's `state` once the round is recorded.
    next: Vec<O::V>,
    sbox_out: Vec<O::V>,
    /// `ExternalMatMulT`'s `ExternalMatMul4` outputs.
    mds_out: Vec<O::V>,
}

impl<'ops, 'output, F: VmField, O: Ops<F>> WalkState<'ops, 'output, F, O> {
    fn new(
        ops: &'ops mut O,
        t: usize,
        states: &[O::V],
        outputs: Vec<SiteOutput<'output, O::V>>,
    ) -> Self {
        let layout = Layout::new(t);
        // Not a debug assert: the `zip` below would silently drop sites past the last output.
        assert_eq!(outputs.len(), states.len() / t, "one SiteOutput per site");

        // Witness values are recorded directly into each site's output; no round or subcomponent
        // trace blocks are materialized.
        let mut mds_out = vec![O::V::default(); if t > 4 { t } else { 0 }];
        let sites: Vec<_> = states
            .chunks_exact(t)
            .zip(outputs)
            .map(|(input, mut output)| {
                let mut state = vec![O::V::default(); t];
                external_matmul(
                    ops,
                    input,
                    &mut state,
                    &mut mds_out,
                    &mut output,
                    layout.initial_matmul,
                );
                output.record_slice(layout.permutation_in, input);
                output.record_slice(layout.states, &state);
                Site { state, output }
            })
            .collect();

        Self {
            ops,
            t,
            layout,
            linear: Vec::with_capacity(sites.len() * t),
            sboxes: Vec::with_capacity(sites.len() * t),
            sites,
            next: vec![O::V::default(); t],
            sbox_out: vec![O::V::default(); t],
            mds_out,
        }
    }

    // A full round, for every site at once: add RC, one s-box layer, external matrix.
    fn full_round(
        &mut self,
        round_rc: &[F],
        layout_round: usize,
        state_row: usize,
    ) -> eyre::Result<()> {
        let t = self.t;
        self.linear.clear();
        for site in &self.sites {
            self.linear.extend(
                site.state
                    .iter()
                    .zip(round_rc)
                    .map(|(x, &c)| self.ops.add_public(x, c)),
            );
        }
        self.ops.sbox_layer(&self.linear, &mut self.sboxes)?;

        let base = self.layout.full + layout_round * full_round_signals(t);
        let emm_base = base + 5 * t;
        let sbox_base = emm_base + external_matmul_signals(t);
        let states_base = self.layout.states + state_row * t;
        for ((site, linear), sboxes) in self
            .sites
            .iter_mut()
            .zip(self.linear.chunks_exact(t))
            .zip(self.sboxes.chunks_exact(t))
        {
            for (o, s) in self.sbox_out.iter_mut().zip(sboxes) {
                o.clone_from(&s.out);
            }
            let output = &mut site.output;
            external_matmul(
                self.ops,
                &self.sbox_out,
                &mut self.next,
                &mut self.mds_out,
                output,
                emm_base,
            );

            // [out][in][RC][linear_layer][sbox] + ExternalMatMulT + Sbox
            output.record_slice(base, &self.next);
            output.record_slice(base + t, &site.state);
            for (i, &c) in round_rc.iter().enumerate() {
                record_public(self.ops, output, base + 2 * t + i, c);
            }
            output.record_slice(base + 3 * t, linear);
            output.record_slice(base + 4 * t, &self.sbox_out);
            // Sbox(t)'s own block: [out[t]][in[t]] + t x Sbox_e
            output.record_slice(sbox_base, &self.sbox_out);
            output.record_slice(sbox_base + t, linear);
            for (k, s) in sboxes.iter().enumerate() {
                record_sbox_e(
                    output,
                    sbox_base + 2 * t + k * SBOX_E_SIGNALS,
                    &linear[k],
                    s,
                );
            }

            output.record_slice(states_base, &self.next);
            std::mem::swap(&mut site.state, &mut self.next);
        }
        Ok(())
    }

    // RC and s-box on element 0 only, then the internal matrix.
    fn partial_round(&mut self, round: usize, c: F, diag: &[F]) -> eyre::Result<()> {
        let t = self.t;
        self.linear.clear();
        self.linear.extend(
            self.sites
                .iter()
                .map(|site| self.ops.add_public(&site.state[0], c)),
        );
        self.ops.sbox_layer(&self.linear, &mut self.sboxes)?;

        let base = self.layout.partial + round * partial_round_signals(t);
        let imm_base = base + 3 * t + 3 + SBOX_E_SIGNALS;
        let states_base = self.layout.states + (5 + round) * t;
        for ((site, linear), sbox) in self.sites.iter_mut().zip(&self.linear).zip(&self.sboxes) {
            self.sbox_out[0].clone_from(&sbox.out);
            self.sbox_out[1..].clone_from_slice(&site.state[1..]);
            let output = &mut site.output;
            internal_matmul(
                self.ops,
                &self.sbox_out,
                diag,
                &mut self.next,
                output,
                imm_base,
            );

            // [out][in][RC][diag][linear_layer][sbox] + Sbox_e + InternalMatMulT
            output.record_slice(base, &self.next);
            output.record_slice(base + t, &site.state);
            record_public(self.ops, output, base + 2 * t, c);
            record_diag(self.ops, output, base + 2 * t + 1, t, diag);
            output.record(base + 3 * t + 1, linear);
            output.record(base + 3 * t + 2, &sbox.out);
            record_sbox_e(output, base + 3 * t + 3, linear, sbox);

            output.record_slice(states_base, &self.next);
            std::mem::swap(&mut site.state, &mut self.next);
        }
        Ok(())
    }

    /// `Poseidon2Permutation`'s constant inputs, the same for every site.
    fn record_constants(&mut self, rc: &Poseidon2RoundConstants<F>) {
        let (t, layout) = (self.t, &self.layout);
        for site in &mut self.sites {
            let output = &mut site.output;
            for (start, table) in [
                (layout.rc_full1, rc.full1),
                (layout.rc_partial, rc.partial),
                (layout.rc_full2, rc.full2),
            ] {
                for (i, &c) in table.iter().enumerate() {
                    record_public(self.ops, output, start + i, c);
                }
            }
            record_diag(self.ops, output, layout.diag, t, rc.diag);
        }
    }

    fn finish(mut self) -> eyre::Result<()> {
        // `Poseidon2`'s and `Poseidon2Permutation`'s `out[t]`, known only after the second
        // full-round group.
        for (i, site) in self.sites.iter_mut().enumerate() {
            site.output.record_slice(0, &site.state);
            site.output
                .record_slice(self.layout.permutation_out, &site.state);
            site.output.finish(i)?;
        }
        Ok(())
    }
}

/// Runs the permutation for every site in `states` (each `t` elements, concatenated) in lock-step,
/// so each round's s-boxes across the whole batch are one [`Ops::sbox_layer`] call.
fn walk<F: VmField, O: Ops<F>>(
    ops: &mut O,
    t: usize,
    states: &[O::V],
    rc: &Poseidon2RoundConstants<F>,
    outputs: Vec<SiteOutput<'_, O::V>>,
) -> eyre::Result<()> {
    let pr = partial_rounds(t);
    let mut state = WalkState::new(ops, t, states, outputs);
    state.record_constants(rc);

    for round in 0..4 {
        let round_rc = &rc.full1[round * t..(round + 1) * t];
        state.full_round(round_rc, round, round + 1)?;
    }
    for round in 0..pr {
        state.partial_round(round, rc.partial[round], rc.diag)?;
    }
    for round in 0..4 {
        let round_rc = &rc.full2[round * t..(round + 1) * t];
        state.full_round(round_rc, 4 + round, 5 + pr + round)?;
    }

    state.finish()
}

fn check_width(t: usize, states: usize) -> eyre::Result<usize> {
    eyre::ensure!(
        SUPPORTED_WIDTHS.contains(&t),
        "unsupported Poseidon2 width t={t} - circuits/node_modules/@taceo/circom-lib/circuits/poseidon2.circom only defines \
         {SUPPORTED_WIDTHS:?}"
    );
    eyre::ensure!(
        states != 0 && states.is_multiple_of(t),
        "Poseidon2(t={t}): {states} state elements is not a non-zero multiple of t"
    );
    Ok(states / t)
}

/// A validated CSR request table, with one dense `logical -> position` lookup per distinct sparse
/// row. Codegen builds each site's row from its own liveness, so rows can differ within a batch;
/// tables are keyed by row content, so every site with an identical row shares one table instead of
/// each paying `capacity` entries.
struct RequestPlan<'a> {
    offsets: &'a [u32],
    tables: Vec<Vec<u32>>,
    /// Per site: an index into `tables`, or `None` for a full `0..capacity` row.
    site_tables: Vec<Option<usize>>,
}

impl<'a> RequestPlan<'a> {
    fn new(
        sites: usize,
        capacity: usize,
        requests: &[u32],
        offsets: &'a [u32],
    ) -> eyre::Result<Self> {
        eyre::ensure!(
            offsets.len() == sites + 1,
            "Poseidon2 request offsets has length {}, expected {} for {sites} sites",
            offsets.len(),
            sites + 1
        );
        eyre::ensure!(
            offsets[0] == 0,
            "Poseidon2 request offsets must start at zero"
        );
        eyre::ensure!(
            offsets[sites] as usize == requests.len(),
            "Poseidon2 final request offset is {}, but there are {} requests",
            offsets[sites],
            requests.len()
        );

        let mut tables: Vec<Vec<u32>> = Vec::new();
        let mut site_tables = Vec::with_capacity(sites);
        let mut table_by_row: HashMap<&[u32], usize> = HashMap::new();
        for site in 0..sites {
            let lo = offsets[site] as usize;
            let hi = offsets[site + 1] as usize;
            eyre::ensure!(
                lo <= hi && hi <= requests.len(),
                "Poseidon2 site {site} has invalid request range {lo}..{hi}"
            );
            let site_requests = &requests[lo..hi];
            for pair in site_requests.windows(2) {
                eyre::ensure!(
                    pair[0] < pair[1],
                    "Poseidon2 site {site} result requests must be strictly ascending"
                );
            }
            if let Some(&last) = site_requests.last() {
                eyre::ensure!(
                    (last as usize) < capacity,
                    "Poseidon2 site {site} requested result slot {last}, but capacity is {capacity}"
                );
            }
            // Strictly ascending and below `capacity`, so `capacity` entries is exactly `0..capacity`.
            if site_requests.len() == capacity {
                site_tables.push(None);
                continue;
            }
            let table_index = *table_by_row.entry(site_requests).or_insert_with(|| {
                let mut table = vec![NOT_REQUESTED; capacity];
                for (position, &logical) in (0u32..).zip(site_requests) {
                    table[logical as usize] = position;
                }
                tables.push(table);
                tables.len() - 1
            });
            site_tables.push(Some(table_index));
        }
        Ok(Self {
            offsets,
            tables,
            site_tables,
        })
    }

    /// One [`SiteOutput`] per site, each writing into its own CSR row of `values`.
    fn outputs<'p, V: Clone>(&'p self, mut values: &'p mut [V]) -> Vec<SiteOutput<'p, V>> {
        debug_assert_eq!(
            values.len(),
            *self.offsets.last().expect("offsets has sites + 1 entries") as usize,
            "one value per request"
        );
        self.site_tables
            .iter()
            .zip(self.offsets.windows(2))
            .map(|(table, row)| {
                let (site_values, rest) =
                    std::mem::take(&mut values).split_at_mut((row[1] - row[0]) as usize);
                values = rest;
                SiteOutput::new(table.map(|i| self.tables[i].as_slice()), site_values)
            })
            .collect()
    }
}

/// Computes only the requested logical trace slots for each site. `result_offsets` is a CSR row
/// pointer of length `sites + 1`; each site's request row must be strictly ascending and contain
/// slots in `0..result_slots(t)`. The returned values are site-major in exactly that CSR order.
///
/// All permutation state and s-box layers are still evaluated, because they feed later rounds. The
/// optimization is that witness-dead state copies, round constants, and subcomponent intermediates
/// are never materialized in the returned trace.
///
/// # Errors
///
/// Returns an error if `t` is unsupported, `states.len()` isn't a multiple of `t`, or
/// `result_requests`/`result_offsets` don't form a valid CSR table over `0..result_slots(t)`.
pub(crate) fn plain_trace_requested<F: VmField>(
    t: usize,
    states: &[F],
    result_requests: &[u32],
    result_offsets: &[u32],
) -> eyre::Result<Vec<F>> {
    let sites = check_width(t, states.len())?;
    let plan = RequestPlan::new(sites, result_slots(t), result_requests, result_offsets)?;
    let mut values = vec![F::ZERO; result_requests.len()];
    plain_walk(t, states, plan.outputs(&mut values))?;
    Ok(values)
}

/// Walks every site of `states` (already width-checked) into its `outputs` entry in the plain
/// domain, splitting whole permutations across rayon chunks.
fn plain_walk<F: VmField>(
    t: usize,
    states: &[F],
    outputs: Vec<SiteOutput<'_, F>>,
) -> eyre::Result<()> {
    use eyre::WrapErr;
    use rayon::prelude::*;

    // Parallelize whole permutations across sites; per-round fork/join costs more than the work.
    // The minimum chunk size keeps small batches from splitting into tiny tasks.
    const MIN_SITES_PER_CHUNK: usize = 4;

    let sites = outputs.len();
    let rc = load_round_constants::<F>(t)?;
    let num_chunks = (sites / MIN_SITES_PER_CHUNK)
        .max(1)
        .min(rayon::current_num_threads());
    if num_chunks <= 1 {
        return walk(&mut PlainOps, t, states, rc, outputs);
    }

    let chunk_size = sites.div_ceil(num_chunks);
    let mut chunks = Vec::with_capacity(num_chunks);
    let mut remaining_outputs = outputs.into_iter();
    let mut site_start = 0;
    while site_start < sites {
        let site_end = (site_start + chunk_size).min(sites);
        let chunk_outputs: Vec<_> = remaining_outputs
            .by_ref()
            .take(site_end - site_start)
            .collect();
        chunks.push((
            site_start,
            &states[site_start * t..site_end * t],
            chunk_outputs,
        ));
        site_start = site_end;
    }

    chunks
        .into_par_iter()
        .try_for_each(|(first_site, chunk_states, chunk_outputs)| {
            walk(&mut PlainOps, t, chunk_states, rc, chunk_outputs)
                .wrap_err_with(|| format!("Poseidon2 chunk starting at site {first_site}"))
        })
}

/// The full canonical trace for a batch of sites, split per site into `output` (the permutation's
/// `t` output elements) and `intermediate` (its round trace) - exactly `GadgetSite`'s own
/// outputs/intermediates, and exactly the shape `Vm::run` with attached precomputation expects. A thin,
/// full-CSR-request wrapper over `plain_trace_requested` for a host that wants to precompute a
/// `TACEO_PRECOMPUTATION_Poseidon2` site's trace outside a `Vm::run`. `states` may mix
/// `InputValue::Public` and `InputValue::Secret` - a site's inputs need not all be secret, only
/// at least one of them (see `Program::new`).
///
/// # Errors
///
/// Returns an error if `t` is unsupported or `states.len()` isn't a multiple of `t`.
pub fn plain_trace<F: VmField>(
    t: usize,
    states: &[circom_mpc_program::InputValue<F, F>],
) -> eyre::Result<Vec<crate::SiteTrace<F>>> {
    let states: Vec<F> = states
        .iter()
        .map(|value| match value {
            circom_mpc_program::InputValue::Public(v)
            | circom_mpc_program::InputValue::Secret(v) => *v,
        })
        .collect();
    let sites = check_width(t, states.len())?;
    let mut traces = empty_site_traces(t, sites);
    plain_walk(t, &states, full_outputs(&mut traces))?;
    Ok(traces)
}

/// One default-filled [`crate::SiteTrace`] per site: slots `0..t` are the permutation's outputs
/// (`Layout::states == t`), the remaining `result_slots(t) - t` its intermediates.
fn empty_site_traces<V: Clone + Default>(t: usize, sites: usize) -> Vec<crate::SiteTrace<V>> {
    (0..sites)
        .map(|_| {
            crate::SiteTrace::new(
                vec![V::default(); t],
                vec![V::default(); result_slots(t) - t],
            )
        })
        .collect()
}

/// A full-row [`SiteOutput`] per trace, writing its outputs and intermediates in place - no
/// request table, flat buffer or copy.
fn full_outputs<V: Clone>(traces: &mut [crate::SiteTrace<V>]) -> Vec<SiteOutput<'_, V>> {
    traces
        .iter_mut()
        .map(|trace| SiteOutput::split(None, &mut trace.output, &mut trace.intermediate))
        .collect()
}

// --- rep3 ---

/// Number of fresh masks one Poseidon2 service consumes. There are eight full-round s-box layers
/// of `t` elements and `partial_rounds(t)` one-element partial layers for every site.
///
/// Kept separate from the trace entry points because [`crate::Program`] derives one checked,
/// program-wide preprocessing budget from the *executable* shared-Poseidon instruction
/// occurrences before a run starts.
pub(crate) fn mask_elements(t: usize, sites: usize) -> eyre::Result<usize> {
    eyre::ensure!(
        SUPPORTED_WIDTHS.contains(&t),
        "unsupported Poseidon2 width t={t} - circuits/node_modules/@taceo/circom-lib/circuits/poseidon2.circom only defines \
         {SUPPORTED_WIDTHS:?}"
    );
    let full = t
        .checked_mul(8)
        .ok_or_else(|| eyre::eyre!("Poseidon2(t={t}) full-round mask count overflows"))?;
    let per_site = full
        .checked_add(partial_rounds(t))
        .ok_or_else(|| eyre::eyre!("Poseidon2(t={t}) per-site mask count overflows"))?;
    sites
        .checked_mul(per_site)
        .ok_or_else(|| eyre::eyre!("Poseidon2(t={t}) mask budget overflows for {sites} sites"))
}

/// Derives the number of fresh Poseidon2 masks one execution of `program` needs. The budget is
/// intentionally not serialized: it is a checked function of executable precompute instructions
/// and their version-one batch table. Walking instructions (rather than the side table alone)
/// ignores unreachable entries and counts a deliberately repeated batch reference once per
/// execution.
pub(crate) fn mask_budget<F: VmField>(program: &crate::Program<F>) -> eyre::Result<usize> {
    use circom_mpc_program::{BatchKind, GadgetKind};

    let gadget_batches = program.gadget_batches();
    let mut total = 0usize;
    for (instruction_index, instruction) in program.instructions().iter().enumerate() {
        let circom_mpc_program::Instruction::Gadget(batch_idx) = instruction else {
            continue;
        };
        let batch = gadget_batches.get(batch_idx.index()).ok_or_else(|| {
            eyre::eyre!(
                "instruction {instruction_index} references missing gadget batch {batch_idx}"
            )
        })?;
        let BatchKind::Gadget(GadgetKind::Poseidon2 { t }) = batch.kind else {
            continue;
        };
        if !batch.has_shared_input() {
            continue;
        }
        let batch_masks = mask_elements(t.get(), batch.sites)?;
        total = total.checked_add(batch_masks).ok_or_else(|| {
            eyre::eyre!(
                "program-wide Poseidon2 mask budget overflows at instruction {instruction_index}"
            )
        })?;
    }
    Ok(total)
}

/// The correlated randomness an s-box layer consumes: `r` and its powers `r²..r⁵`, one entry per
/// s-box element across every shared Poseidon2 service in one program execution. The pool is
/// prepared once, then disjoint slices are consumed in instruction order.
pub(crate) struct MaskPool<S> {
    r: Vec<S>,
    r2: Vec<S>,
    r3: Vec<S>,
    r4: Vec<S>,
    r5: Vec<S>,
    /// How many elements of the pool have already been handed to a `sbox_layer` call.
    consumed: usize,
}

/// The pool of the rep3 protocol.
pub(crate) type Rep3Poseidon2Preprocessing<F> =
    MaskPool<mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>>;

/// One s-box layer's slice of a [`MaskPool`].
struct MaskSlices<'a, S> {
    r: &'a [S],
    r2: &'a [S],
    r3: &'a [S],
    r4: &'a [S],
    r5: &'a [S],
}

impl<S> MaskPool<S> {
    /// A pool of the masks `r..r⁵`, all of the same length.
    fn new(r: Vec<S>, r2: Vec<S>, r3: Vec<S>, r4: Vec<S>, r5: Vec<S>) -> Self {
        Self {
            r,
            r2,
            r3,
            r4,
            r5,
            consumed: 0,
        }
    }

    /// A pool without masks, for a program without shared Poseidon2.
    pub(crate) fn empty() -> Self {
        Self::new(Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new())
    }

    fn ensure_available(&self, count: usize) -> eyre::Result<()> {
        let end = self
            .consumed
            .checked_add(count)
            .ok_or_else(|| eyre::eyre!("Poseidon2 mask-pool cursor overflows"))?;
        eyre::ensure!(
            end <= self.r.len(),
            "Poseidon2 mask pool exhausted: {count} elements requested, {} remain",
            self.r.len().saturating_sub(self.consumed)
        );
        Ok(())
    }

    /// Hands out the next `count` masks.
    fn take(&mut self, count: usize) -> eyre::Result<MaskSlices<'_, S>> {
        self.ensure_available(count)?;
        let (start, end) = (self.consumed, self.consumed + count);
        self.consumed = end;
        Ok(MaskSlices {
            r: &self.r[start..end],
            r2: &self.r2[start..end],
            r3: &self.r3[start..end],
            r4: &self.r4[start..end],
            r5: &self.r5[start..end],
        })
    }

    /// Verifies the one-shot driver consumed exactly the executable program's derived budget.
    pub(crate) fn ensure_consumed(&self) -> eyre::Result<()> {
        eyre::ensure!(
            self.consumed == self.r.len(),
            "Poseidon2 mask pool consumption mismatch: consumed {}, prepared {}",
            self.consumed,
            self.r.len()
        );
        Ok(())
    }
}

/// The local half of a masked s-box layer: given the opened `y = x - r` of every element, `x^2`,
/// `x^4` and `x^5` are linear combinations of `y` (public) and the masks, by binomial expansion.
/// Every index is independent, so this is embarrassingly parallel.
fn expand_masked_sbox<F: VmField, L: super::linear::LinearOps<F>>(
    ops: &L,
    y: &[F],
    masks: &MaskSlices<'_, L::Share>,
    out: &mut Vec<SboxTrace<L::Share>>,
) {
    use rayon::prelude::*;

    // `with_min_len` keeps small batches (the common case: `sites * t` is usually a handful of
    // elements) on the calling thread instead of paying rayon's dispatch overhead, matching
    // `mpc-core`'s own `local_mul_vec` threshold.
    (0..y.len())
        .into_par_iter()
        .with_min_len(1024)
        .map(|i| {
            let (y, r, r2, r3, r4, r5) = (
                y[i],
                masks.r[i],
                masks.r2[i],
                masks.r3[i],
                masks.r4[i],
                masks.r5[i],
            );
            let y2 = y * y;
            let y3 = y2 * y;
            let y4 = y3 * y;
            let y5 = y4 * y;
            // The binomial coefficients as doublings and additions, each cheaper than the field
            // multiplication by a constant it replaces.
            let times4 = |v: F| v.double().double();
            let times5 = |v: F| times4(v) + v;

            // x^2 = y^2 + 2yr + r2
            let mut square = ops.mul_public(r, y.double());
            square = ops.add(square, r2);
            square = ops.add_public(square, y2);

            // x^4 = y^4 + 4y^3 r + 6y^2 r2 + 4y r3 + r4
            let mut pow4 = ops.mul_public(r, times4(y3));
            pow4 = ops.add(pow4, ops.mul_public(r2, times4(y2) + y2.double()));
            pow4 = ops.add(pow4, ops.mul_public(r3, times4(y)));
            pow4 = ops.add(pow4, r4);
            pow4 = ops.add_public(pow4, y4);

            // x^5 = y^5 + 5y^4 r + 10y^3 r2 + 10y^2 r3 + 5y r4 + r5
            let mut fifth = ops.mul_public(r, times5(y4));
            fifth = ops.add(fifth, ops.mul_public(r2, times5(y3).double()));
            fifth = ops.add(fifth, ops.mul_public(r3, times5(y2).double()));
            fifth = ops.add(fifth, ops.mul_public(r4, times5(y)));
            fifth = ops.add(fifth, r5);
            fifth = ops.add_public(fifth, y5);

            SboxTrace {
                square,
                pow4,
                out: fifth,
            }
        })
        .collect_into_vec(out);
}

/// Prepares `r, r², r³, r⁴, r⁵` for a complete program execution in exactly three rounds,
/// independent of `total_elements`. A zero budget is represented by empty vectors and performs no
/// network operation.
pub(crate) fn preprocess_rep3<F: VmField, N: mpc_net::Network>(
    total_elements: usize,
    net: &N,
    state: &mut mpc_core::protocols::rep3::Rep3State,
) -> eyre::Result<Rep3Poseidon2Preprocessing<F>> {
    use mpc_core::protocols::rep3::arithmetic;

    if total_elements == 0 {
        return Ok(MaskPool::empty());
    }

    let n = total_elements;
    let combined = n
        .checked_mul(2)
        .ok_or_else(|| eyre::eyre!("Poseidon2 power-preprocessing vector length overflows"))?;
    let r: Vec<_> = (0..n).map(|_| arithmetic::rand(state)).collect();
    let r2 = arithmetic::mul_vec(&r, &r, net, state)?;
    let r4 = arithmetic::mul_vec(&r2, &r2, net, state)?;
    let mut lhs = Vec::with_capacity(combined);
    lhs.extend(r.iter().copied());
    lhs.extend(r.iter().copied());
    let mut rhs = Vec::with_capacity(combined);
    rhs.extend(r2.iter().copied());
    rhs.extend(r4.iter().copied());
    let mut r35 = arithmetic::mul_vec(&lhs, &rhs, net, state)?;
    drop(lhs);
    drop(rhs);
    let r5 = r35.split_off(n);
    let r3 = r35;

    Ok(MaskPool::new(r, r2, r3, r4, r5))
}

/// rep3 backend. The s-box uses the masked-opening trick (see [`Rep3Ops::sbox_layer`]) so a whole
/// layer costs **one** network round instead of the three a naive `x^2, x^4, x^5` chain needs.
struct Rep3Ops<'a, F: VmField, N: mpc_net::Network> {
    net: &'a N,
    state: &'a mut mpc_core::protocols::rep3::Rep3State,
    pool: &'a mut Rep3Poseidon2Preprocessing<F>,
}

impl<N: mpc_net::Network, F: VmField> Ops<F> for Rep3Ops<'_, F, N> {
    type V = mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>;

    fn public(&mut self, c: F) -> Self::V {
        mpc_core::protocols::rep3::arithmetic::promote_to_trivial_share(self.state.id, c)
    }
    fn add(&mut self, a: &Self::V, b: &Self::V) -> Self::V {
        mpc_core::protocols::rep3::arithmetic::add(*a, *b)
    }
    fn add_public(&mut self, a: &Self::V, c: F) -> Self::V {
        mpc_core::protocols::rep3::arithmetic::add_public(*a, c, self.state.id)
    }
    fn mul_public(&mut self, a: &Self::V, c: F) -> Self::V {
        mpc_core::protocols::rep3::arithmetic::mul_public(*a, c)
    }

    /// `x^2`, `x^4` and `x^5` are genuinely sequential as multiplications - from `{x, x^2}` the
    /// second round can only reach degree 4 - so a naive layer is 3 rounds, i.e. `3 * (8 + pr)` for
    /// the whole permutation (192 at t=3).
    ///
    /// Instead, mask and open: with `r` (and `r^2..r^5`, prepared once for the entire run by
    /// [`preprocess_rep3`]), publish `y = x - r` in **one** round; then `x = y + r` makes all
    /// three intermediates local linear combinations by binomial expansion. `y` is public and `r`
    /// uniform and unknown, so nothing about `x` leaks. This is mpc-core's own `sbox_rep3_precomp`
    /// trick, extended to also emit `square` and `pow_4` - which is exactly why it composes with a
    /// *full* trace at no extra round cost (mpc-core only ever needed `x^5`).
    fn sbox_layer(
        &mut self,
        xs: &[Self::V],
        out: &mut Vec<SboxTrace<Self::V>>,
    ) -> eyre::Result<()> {
        use mpc_core::protocols::rep3::arithmetic;

        let masks = self.pool.take(xs.len())?;
        // The one round that scales with the layer.
        let masked: Vec<Self::V> = xs
            .iter()
            .zip(masks.r)
            .map(|(x, r)| arithmetic::sub(*x, *r))
            .collect();
        let y = arithmetic::open_vec(&masked, self.net)?;
        let ops = super::linear::Rep3Linear { id: self.state.id };
        expand_masked_sbox(&ops, &y, &masks, out);
        Ok(())
    }
}

/// Sparse-trace path backed by a caller-owned, program-wide preprocessing pool. It spends only the
/// online `8 + partial_rounds(t)` rounds; preparation is deliberately outside this call. Request
/// sparsity changes only local trace retention, not the pool slice or round count.
pub(crate) fn rep3_trace_requested_preprocessed<F: VmField, N: mpc_net::Network>(
    t: usize,
    states: &[mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>],
    net: &N,
    rep3_state: &mut mpc_core::protocols::rep3::Rep3State,
    preprocessing: &mut Rep3Poseidon2Preprocessing<F>,
    result_requests: &[u32],
    result_offsets: &[u32],
) -> eyre::Result<Vec<mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>>> {
    let sites = check_width(t, states.len())?;
    let plan = RequestPlan::new(sites, result_slots(t), result_requests, result_offsets)?;
    let mut out =
        vec![mpc_core::protocols::rep3::Rep3PrimeFieldShare::default(); result_requests.len()];
    rep3_walk(
        t,
        states,
        net,
        rep3_state,
        preprocessing,
        plan.outputs(&mut out),
    )?;
    Ok(out)
}

/// Walks every site of `states` (already width-checked) into its `outputs` entry in the rep3
/// domain, spending exactly its pool slice.
fn rep3_walk<F: VmField, N: mpc_net::Network>(
    t: usize,
    states: &[mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>],
    net: &N,
    rep3_state: &mut mpc_core::protocols::rep3::Rep3State,
    preprocessing: &mut Rep3Poseidon2Preprocessing<F>,
    outputs: Vec<SiteOutput<'_, mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>>>,
) -> eyre::Result<()> {
    let mut ops = Rep3Ops {
        net,
        state: rep3_state,
        pool: preprocessing,
    };
    walk_spending_pool(&mut ops, |ops| &*ops.pool, t, states, outputs)
}

/// Walks every site of `states` into its `outputs` entry with `ops`, and checks that exactly the
/// masks the sites need were taken from the pool that `pool` selects out of `ops`.
fn walk_spending_pool<F: VmField, O: Ops<F>, S>(
    ops: &mut O,
    pool: impl Fn(&O) -> &MaskPool<S>,
    t: usize,
    states: &[O::V],
    outputs: Vec<SiteOutput<'_, O::V>>,
) -> eyre::Result<()> {
    let required = mask_elements(t, outputs.len())?;
    pool(ops).ensure_available(required)?;
    let consumed_before = pool(ops).consumed;
    let rc = load_round_constants::<F>(t)?;
    walk(ops, t, states, rc, outputs)?;
    let consumed = pool(ops).consumed - consumed_before;
    eyre::ensure!(
        consumed == required,
        "Poseidon2(t={t}) consumed {consumed} masks, expected {required}"
    );
    Ok(())
}

/// A standalone Poseidon2 trace producer, usable outside a `Vm::run` - e.g. to precompute a
/// batch of `TACEO_PRECOMPUTATION_Poseidon2` sites' traces before a proof run, so the proof run can
/// inline them via `Vm::run` with attached precomputation instead of paying their online rounds twice.
/// Round cost is exactly what the same permutations would cost inside the VM: 3 preprocessing
/// rounds (amortized once per `new`) plus `8 + partial_rounds(t)` online rounds per [`Self::trace`]
/// call, independent of how many sites that call covers.
///
/// `mpc_core::gadgets::poseidon2::Poseidon2`'s own
/// `rep3_permutation_in_place_with_precomputation_intermediate` computes the same permutation, but
/// its trace vector is a *different shape* from the one this module (and hence
/// `Vm::run` with attached precomputation) expects - see this module's own
/// `plain_output_matches_mpc_core_poseidon2_output` test. Use this type, not mpc-core's trace
/// directly, to build a host-precomputable [`crate::SiteTrace`].
pub struct Poseidon2Service<F: VmField> {
    t: usize,
    preprocessing: Rep3Poseidon2Preprocessing<F>,
}

impl<F: VmField> Poseidon2Service<F> {
    /// Prepares the correlated randomness for `sites` sites' worth of Poseidon2(t) traces, in
    /// exactly 3 rounds.
    ///
    /// # Errors
    ///
    /// Returns an error if `t` is unsupported or preparing the mask pool fails.
    pub fn new<N: mpc_net::Network>(
        t: usize,
        sites: usize,
        net: &N,
        state: &mut mpc_core::protocols::rep3::Rep3State,
    ) -> eyre::Result<Self> {
        let preprocessing = preprocess_rep3(mask_elements(t, sites)?, net, state)?;
        Ok(Self { t, preprocessing })
    }

    /// Runs the permutation over `states` (`sites * t` values, one length-`t` state per site,
    /// concatenated) and returns each site's full trace. `states` may mix `InputValue::Public` and
    /// `InputValue::Secret` - a public entry is promoted to a trivial share before the permutation
    /// runs, at no network cost. Consumes exactly this call's share of the pool `new` prepared;
    /// calling it for more sites than `new` was sized for fails cleanly rather than running out of
    /// randomness mid-round.
    ///
    /// # Errors
    ///
    /// Returns an error if `t` doesn't match the width `new` was prepared for, `states.len()`
    /// isn't a multiple of `t`, or the pool/network round fails.
    pub fn trace<N: mpc_net::Network>(
        &mut self,
        t: usize,
        states: &[circom_mpc_program::InputValue<
            F,
            mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>,
        >],
        net: &N,
        rep3_state: &mut mpc_core::protocols::rep3::Rep3State,
    ) -> eyre::Result<Vec<crate::SiteTrace<mpc_core::protocols::rep3::Rep3PrimeFieldShare<F>>>>
    {
        eyre::ensure!(
            t == self.t,
            "Poseidon2Service was prepared for t={}, called with t={t}",
            self.t
        );
        let states: Vec<_> = states
            .iter()
            .map(|value| match value {
                circom_mpc_program::InputValue::Public(v) => {
                    mpc_core::protocols::rep3::arithmetic::promote_to_trivial_share(
                        rep3_state.id(),
                        *v,
                    )
                }
                circom_mpc_program::InputValue::Secret(share) => *share,
            })
            .collect();
        let sites = check_width(t, states.len())?;
        let mut traces = empty_site_traces(t, sites);
        rep3_walk(
            t,
            &states,
            net,
            rep3_state,
            &mut self.preprocessing,
            full_outputs(&mut traces),
        )?;
        Ok(traces)
    }

    /// Verifies every prepared mask was actually consumed - a caller that sized `new` for more
    /// sites than it ever called `trace` for has a bug worth surfacing, the same way
    /// `Rep3Driver::finish_run` surfaces it for the VM's own pool.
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

    use super::*;

    /// Wraps a slice of values as `InputValue::Secret` - most of this module's own tests only care
    /// about the all-shared case; the mixed-domain case is covered separately.
    fn as_secret<T: Clone>(values: &[T]) -> Vec<circom_mpc_program::InputValue<Fr, T>> {
        values
            .iter()
            .cloned()
            .map(circom_mpc_program::InputValue::Secret)
            .collect()
    }

    /// A CSR request table asking for every logical slot of every site.
    fn full_csr(t: usize, sites: usize) -> (Vec<u32>, Vec<u32>) {
        let capacity = result_slots(t);
        let capacity_u32 = u32::try_from(capacity).expect("test fixture capacity fits in u32");
        let requests = (0..sites).flat_map(|_| 0..capacity_u32).collect();
        let offsets = (0..=sites)
            .map(|s| u32::try_from(s * capacity).expect("test fixture offset fits in u32"))
            .collect();
        (requests, offsets)
    }

    /// The full plain trace, via the requested path (the only production path).
    fn plain_full(t: usize, states: &[Fr]) -> Vec<Fr> {
        let (requests, offsets) = full_csr(t, states.len() / t);
        plain_trace_requested(t, states, &requests, &offsets)
            .expect("a full CSR over a supported width must always succeed")
    }

    /// One fresh preprocessing pool + one requested trace, the way the rep3 driver runs it.
    fn rep3_requested<N: mpc_net::Network>(
        t: usize,
        shares: &[mpc_core::protocols::rep3::Rep3PrimeFieldShare<Fr>],
        net: &N,
        state: &mut mpc_core::protocols::rep3::Rep3State,
        requests: &[u32],
        offsets: &[u32],
    ) -> eyre::Result<Vec<mpc_core::protocols::rep3::Rep3PrimeFieldShare<Fr>>> {
        let sites = check_width(t, shares.len())?;
        let mut preprocessing = preprocess_rep3(mask_elements(t, sites)?, net, state)?;
        let out = rep3_trace_requested_preprocessed(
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

    /// The emitted length must match what `ir::GadgetKind` promises, for every width - otherwise
    /// `frontend/inline.rs`'s cross-check against the circuit's real signal span would be comparing
    /// against a number this module doesn't honor.
    #[test]
    fn emitted_length_matches_the_declared_result_count() {
        for t in SUPPORTED_WIDTHS {
            let states = vec![Fr::from(1u64); t];
            let got = plain_full(t, &states);
            assert_eq!(
                got.len(),
                circom_mpc_program::GadgetKind::Poseidon2 {
                    t: circom_mpc_program::Poseidon2Width::new(t).expect("supported width")
                }
                .expected_results(),
                "t={t}"
            );
        }
        // The one width verified against circom's own R1CS (see the module doc):
        // `circom --O0` gives `circuits/gadget_poseidon2_test.circom` 2470 wires, the constant
        // one and the wrapper's 6 signals besides.
        assert_eq!(total_signals(3), 2463);
        assert_eq!(result_slots(3), 2460);
    }

    #[test]
    fn batching_is_just_concatenation() {
        let t = 3;
        let a = [Fr::from(1u64), Fr::from(2u64), Fr::from(3u64)];
        let b = [Fr::from(4u64), Fr::from(5u64), Fr::from(6u64)];
        let mut expected = plain_full(t, &a);
        expected.extend(plain_full(t, &b));

        let both: Vec<Fr> = a.iter().chain(&b).copied().collect();
        assert_eq!(plain_full(t, &both), expected);
    }

    #[test]
    fn requested_trace_matches_filtering_full_trace_for_every_width() {
        let sites = 3;
        for t in SUPPORTED_WIDTHS {
            let states: Vec<Fr> = (0..sites * t)
                .map(|i| Fr::from((17 * i + 3) as u64))
                .collect();
            let full = plain_full(t, &states);
            let capacity = result_slots(t);

            let mut requests = Vec::new();
            let mut offsets = vec![0u32];
            // Site 0 requests everything, which checks that every layout path can address every
            // logical slot. Site 1 is genuinely sparse and crosses all major section boundaries.
            requests.extend(
                (0..capacity)
                    .map(|slot| u32::try_from(slot).expect("test fixture slot fits in u32")),
            );
            offsets.push(u32::try_from(requests.len()).expect("test fixture length fits in u32"));
            let layout = Layout::new(t);
            let mut sparse_site = vec![
                0,
                t - 1,
                t,
                layout.initial_matmul.saturating_sub(1),
                layout.initial_matmul,
                layout.full.saturating_sub(1),
                layout.full,
                layout.partial.saturating_sub(1),
                layout.partial,
                capacity - 1,
            ];
            sparse_site.extend((1..capacity).step_by(97));
            sparse_site.sort_unstable();
            sparse_site.dedup();
            requests.extend(
                sparse_site
                    .iter()
                    .map(|&slot| u32::try_from(slot).expect("test fixture slot fits in u32")),
            );
            offsets.push(u32::try_from(requests.len()).expect("test fixture length fits in u32"));
            // Site 2 deliberately requests nothing; it must still ride the same permutation batch.
            offsets.push(u32::try_from(requests.len()).expect("test fixture length fits in u32"));

            let got = plain_trace_requested(t, &states, &requests, &offsets)
                .expect("a well-formed CSR over a supported width must succeed");
            let mut expected = full[..capacity].to_vec();
            expected.extend(sparse_site.iter().map(|&slot| full[capacity + slot]));
            assert_eq!(got, expected, "t={t}");
        }
    }

    /// Rows A, A, B, A: each site must select its own row's slots, including a row that returns
    /// after a different one (and so reuses an earlier, non-adjacent lookup table).
    #[test]
    fn sparse_rows_differing_between_sites_select_their_own_slots() {
        let t = 4;
        let sites = 4;
        let states: Vec<Fr> = (0..sites * t)
            .map(|i| Fr::from((5 * i + 1) as u64))
            .collect();
        let full = plain_full(t, &states);
        let capacity = result_slots(t);
        let row_a: Vec<u32> = (0..capacity)
            .step_by(7)
            .map(|slot| u32::try_from(slot).expect("test fixture slot fits in u32"))
            .collect();
        let row_b: Vec<u32> = (3..capacity)
            .step_by(11)
            .map(|slot| u32::try_from(slot).expect("test fixture slot fits in u32"))
            .collect();
        let rows = [&row_a, &row_a, &row_b, &row_a];

        let mut requests = Vec::new();
        let mut offsets = vec![0u32];
        let mut expected = Vec::new();
        for (site, row) in rows.iter().enumerate() {
            requests.extend_from_slice(row);
            offsets.push(u32::try_from(requests.len()).expect("test fixture length fits in u32"));
            expected.extend(
                row.iter()
                    .map(|&slot| full[site * capacity + slot as usize]),
            );
        }
        let got = plain_trace_requested(t, &states, &requests, &offsets)
            .expect("a well-formed CSR over a supported width must succeed");
        assert_eq!(got, expected);
    }

    /// Alternating sparse rows (A, B, A, B, full, A) must build one table per distinct row, not one
    /// per row change - otherwise memory grows as `sites * capacity` when neighbouring sites'
    /// liveness differs.
    #[test]
    fn request_plan_shares_one_table_per_distinct_sparse_row() {
        let capacity = result_slots(3);
        let capacity_u32 = u32::try_from(capacity).expect("test fixture capacity fits in u32");
        let row_a = [0u32, 5, 9];
        let row_b = [1u32, 5];
        let full: Vec<u32> = (0..capacity_u32).collect();
        let rows: [&[u32]; 6] = [&row_a, &row_b, &row_a, &row_b, &full, &row_a];

        let mut requests = Vec::new();
        let mut offsets = vec![0u32];
        for row in rows {
            requests.extend_from_slice(row);
            offsets.push(u32::try_from(requests.len()).expect("test fixture length fits in u32"));
        }
        let plan = RequestPlan::new(rows.len(), capacity, &requests, &offsets)
            .expect("a well-formed CSR must be accepted");

        assert_eq!(plan.tables.len(), 2, "one table per distinct sparse row");
        assert_eq!(
            plan.site_tables,
            [Some(0), Some(1), Some(0), Some(1), None, Some(0)]
        );
        assert_eq!(plan.tables[0][5], 1);
        assert_eq!(plan.tables[1][5], 1);
        assert_eq!(plan.tables[0][1], NOT_REQUESTED);
    }

    /// A requested slot the walk never recorded must surface from `finish` as an error, not as a
    /// silently zero value.
    #[test]
    fn site_output_rejects_an_unwritten_position() {
        // Sparse row: logical 1 -> position 0, logical 0 and 2 not requested.
        let positions = [NOT_REQUESTED, 0, NOT_REQUESTED];
        let mut values = [Fr::from(0u64); 1];
        let mut sparse = SiteOutput::new(Some(&positions), &mut values);
        assert!(!sparse.wants(0), "logical 0 is not requested");
        sparse.record(2, &Fr::from(1u64));
        let err = sparse.finish(0).expect_err("position 0 was never written");
        assert!(err.to_string().contains("did not emit"), "{err}");
    }

    #[test]
    fn requested_trace_validates_its_csr() {
        let t = 3;
        let states = [Fr::from(1u64), Fr::from(2u64), Fr::from(3u64)];
        let capacity = u32::try_from(result_slots(t)).expect("test fixture capacity fits in u32");

        drop(
            plain_trace_requested(t, &states, &[0], &[0])
                .expect_err("must reject a malformed CSR/width/input"),
        );
        drop(
            plain_trace_requested(t, &states, &[0], &[1, 1])
                .expect_err("must reject a malformed CSR/width/input"),
        );
        drop(
            plain_trace_requested(t, &states, &[0], &[0, 0])
                .expect_err("must reject a malformed CSR/width/input"),
        );
        drop(
            plain_trace_requested(t, &states, &[1, 0], &[0, 2])
                .expect_err("must reject a malformed CSR/width/input"),
        );
        drop(
            plain_trace_requested(t, &states, &[capacity], &[0, 1])
                .expect_err("must reject a malformed CSR/width/input"),
        );

        assert_eq!(
            plain_trace_requested(t, &states, &[], &[0, 0])
                .expect("an empty request list is a valid (trivial) CSR"),
            Vec::<Fr>::new()
        );
    }

    #[test]
    fn rejects_unsupported_width_and_ragged_input() {
        drop(
            plain_trace_requested(5, &[Fr::from(0u64); 5], &[], &[0])
                .expect_err("must reject a malformed CSR/width/input"),
        );
        drop(
            // A multiple of 4 that would fit the generic `ExternalMatMulT` path, but that
            // `poseidon2.circom` does not define.
            plain_trace_requested(20, &[Fr::from(0u64); 20], &[], &[0])
                .expect_err("must reject a malformed CSR/width/input"),
        );
        drop(
            plain_trace_requested::<Fr>(3, &[], &[], &[0])
                .expect_err("must reject a malformed CSR/width/input"),
        );
        drop(
            plain_trace_requested(3, &[Fr::from(0u64); 4], &[], &[0])
                .expect_err("must reject a malformed CSR/width/input"),
        );
    }

    /// Each field's tables (from `taceo-poseidon2`) are those of `@taceo/circom-lib`.
    #[test]
    fn tables_match_the_circom_source() {
        tables_match::<Fr>("bn254");
        tables_match::<ark_bls12_381::Fr>("bls12_381");
    }

    fn tables_match<F: VmField>(field: &str) {
        let file = format!("poseidon2_constants_{field}.circom");
        let src = std::fs::read_to_string(format!(
            "{}/../../circuits/node_modules/@taceo/circom-lib/circuits/{file}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("the constants circuit must be readable");
        for t in SUPPORTED_WIDTHS {
            let rc = load_round_constants::<F>(t).expect("t is one of the supported widths");
            assert_eq!(rc.full1.len(), 4 * t, "t={t} rc_full1");
            assert_eq!(rc.full2.len(), 4 * t, "t={t} rc_full2");
            assert_eq!(rc.partial.len(), partial_rounds(t), "t={t} rc_partial");
            assert_eq!(
                rc.diag.len(),
                if t >= 4 { t } else { 0 },
                "t={t} diag (widths 2 and 3 have no diagonal)"
            );
            // Every constant this module holds must literally appear in the circuit file.
            for c in rc
                .full1
                .iter()
                .chain(rc.full2)
                .chain(rc.partial)
                .chain(rc.diag)
            {
                let hex = format!("{:064x}", Into::<num_bigint::BigUint>::into(*c));
                assert!(
                    src.contains(&hex),
                    "constant 0x{hex} (t={t}) is not present in {file}"
                );
            }
        }
    }

    #[test]
    fn rep3_agrees_with_plain_across_widths_and_sites() {
        use crate::gadgets::test_support::run3;

        // Two sites per width, so this covers batching as well as the arithmetic.
        for t in SUPPORTED_WIDTHS {
            let states: Vec<Fr> = (0..2 * t).map(|i| Fr::from(i as u64 + 1)).collect();
            let expected = plain_full(t, &states);
            let (requests, offsets) = full_csr(t, 2);
            let got = run3(&states, |net, state, shares| {
                rep3_requested(t, shares, net, state, &requests, &offsets)
            });
            assert_eq!(got, expected, "t={t}");
        }
    }

    #[test]
    fn rep3_requested_trace_matches_plain_filter() {
        use crate::gadgets::test_support::run3;

        let t = 4;
        let sites = 2;
        let states: Vec<Fr> = (0..sites * t).map(|i| Fr::from(i as u64 + 11)).collect();
        let capacity = result_slots(t);
        let requests: Vec<u32> = [0, 3, 4, capacity / 2, capacity - 1, 1, 97, capacity - 2]
            .into_iter()
            .map(|slot| u32::try_from(slot).expect("test fixture slot fits in u32"))
            .collect();
        let offsets = [0, 5, 8];
        let expected = plain_trace_requested(t, &states, &requests, &offsets)
            .expect("a well-formed CSR over a supported width must succeed");
        let got = run3(&states, |net, state, shares| {
            rep3_requested(t, shares, net, state, &requests, &offsets)
        });
        assert_eq!(got, expected);
    }

    /// Exercises both internal entry points against their plain twins for every supported width.
    /// The two calls deliberately share one exactly-sized pool: checking the cursor after each call
    /// and exact exhaustion at the end pins the disjoint, consecutive slice contract.
    #[test]
    fn preprocessed_full_and_sparse_traces_share_disjoint_pool_slices_across_widths() {
        use crate::gadgets::test_support::run3;

        let sites = 2;
        for t in SUPPORTED_WIDTHS {
            let states: Vec<Fr> = (0..sites * t)
                .map(|i| Fr::from((13 * i + 5) as u64))
                .collect();
            let capacity = result_slots(t);
            let requests: Vec<u32> = [0, t - 1, t, capacity / 2, capacity - 1, 1, 97, capacity - 2]
                .into_iter()
                .map(|slot| u32::try_from(slot).expect("test fixture slot fits in u32"))
                .collect();
            let offsets = [0, 5, 8];

            let (full_requests, full_offsets) = full_csr(t, sites);
            let mut expected = plain_full(t, &states);
            expected.extend(
                plain_trace_requested(t, &states, &requests, &offsets)
                    .expect("a well-formed CSR over a supported width must succeed"),
            );

            let per_call = mask_elements(t, sites).expect("t is one of the supported widths");
            let total = per_call
                .checked_mul(2)
                .expect("test-sized mask counts do not overflow");
            let got = run3(&states, |net, state, shares| {
                let mut preprocessing = preprocess_rep3(total, net, state)?;
                eyre::ensure!(
                    preprocessing.consumed == 0,
                    "fresh preprocessing pool must start unused"
                );

                let mut result = rep3_trace_requested_preprocessed(
                    t,
                    shares,
                    net,
                    state,
                    &mut preprocessing,
                    &full_requests,
                    &full_offsets,
                )?;
                eyre::ensure!(
                    preprocessing.consumed == per_call,
                    "first Poseidon2 call consumed {} masks, expected {per_call}",
                    preprocessing.consumed
                );

                result.extend(rep3_trace_requested_preprocessed(
                    t,
                    shares,
                    net,
                    state,
                    &mut preprocessing,
                    &requests,
                    &offsets,
                )?);
                eyre::ensure!(
                    preprocessing.consumed == total,
                    "second Poseidon2 call ended at mask {}, expected {total}",
                    preprocessing.consumed
                );
                preprocessing.ensure_consumed()?;
                Ok(result)
            });
            assert_eq!(got, expected, "t={t}");
        }
    }

    #[test]
    fn preprocessing_costs_three_rounds_and_zero_budget_costs_none() {
        use mpc_core::protocols::rep3::conversion::A2BType;

        use crate::gadgets::test_support::run3_counted_with_a2b;

        let values = [Fr::from(1u64)];
        let budget = mask_elements(8, 3).expect("t=8 is a supported width");
        let (_, rounds) =
            run3_counted_with_a2b(&values, A2BType::default(), |net, state, _shares| {
                let preprocessing = preprocess_rep3::<Fr, _>(budget, net, state)?;
                eyre::ensure!(preprocessing.r.len() == budget);
                eyre::ensure!(preprocessing.consumed == 0);
                Ok(Vec::new())
            });
        assert_eq!(rounds.by_party, [3, 3, 3]);

        let (_, zero_rounds) =
            run3_counted_with_a2b(&values, A2BType::default(), |net, state, _shares| {
                let preprocessing = preprocess_rep3::<Fr, _>(0, net, state)?;
                preprocessing.ensure_consumed()?;
                Ok(Vec::new())
            });
        assert_eq!(zero_rounds.by_party, [0, 0, 0]);
    }

    /// Preparation is reset out of the counter before each internal call. Full and sparse traces
    /// therefore pin the online cost alone: one opening for every full or partial s-box layer.
    #[test]
    fn preprocessed_full_and_sparse_online_costs_eight_plus_partial_rounds() {
        use mpc_core::protocols::rep3::conversion::A2BType;

        use crate::gadgets::test_support::run3_counted_with_a2b;

        for t in SUPPORTED_WIDTHS {
            let states: Vec<Fr> = (0..t).map(|i| Fr::from(i as u64 + 19)).collect();
            let budget = mask_elements(t, 1).expect("t is one of the supported widths");
            let expected_online = 8 + partial_rounds(t);
            let expected_full = plain_full(t, &states);
            let (full_requests, full_offsets) = full_csr(t, 1);

            let (full, full_rounds) =
                run3_counted_with_a2b(&states, A2BType::default(), |net, state, shares| {
                    let mut preprocessing = preprocess_rep3(budget, net, state)?;
                    net.reset();
                    let result = rep3_trace_requested_preprocessed(
                        t,
                        shares,
                        net,
                        state,
                        &mut preprocessing,
                        &full_requests,
                        &full_offsets,
                    )?;
                    preprocessing.ensure_consumed()?;
                    Ok(result)
                });
            assert_eq!(full, expected_full, "full t={t}");
            assert_eq!(full_rounds.by_party, [expected_online; 3], "full t={t}");

            let capacity = result_slots(t);
            let requests: Vec<u32> = [0, t - 1, t, capacity / 2, capacity - 1]
                .into_iter()
                .map(|slot| u32::try_from(slot).expect("test fixture slot fits in u32"))
                .collect();
            let offsets = [
                0,
                u32::try_from(requests.len()).expect("test fixture length fits in u32"),
            ];
            let expected_sparse = plain_trace_requested(t, &states, &requests, &offsets)
                .expect("a well-formed CSR over a supported width must succeed");
            let (sparse, sparse_rounds) =
                run3_counted_with_a2b(&states, A2BType::default(), |net, state, shares| {
                    let mut preprocessing = preprocess_rep3(budget, net, state)?;
                    net.reset();
                    let result = rep3_trace_requested_preprocessed(
                        t,
                        shares,
                        net,
                        state,
                        &mut preprocessing,
                        &requests,
                        &offsets,
                    )?;
                    preprocessing.ensure_consumed()?;
                    Ok(result)
                });
            assert_eq!(sparse, expected_sparse, "sparse t={t}");
            assert_eq!(sparse_rounds.by_party, [expected_online; 3], "sparse t={t}");
        }
    }

    /// Preprocessing plus online: `3 + 8 + partial_rounds(t)`, the same for every site count and
    /// request sparsity.
    #[test]
    fn rep3_costs_three_plus_eight_plus_partial_rounds_independent_of_sites() {
        use crate::gadgets::test_support::run3_counted;

        for t in SUPPORTED_WIDTHS {
            let expected_rounds = 3 + 8 + partial_rounds(t);
            for sites in [1, 3] {
                let states: Vec<Fr> = (0..sites * t).map(|i| Fr::from(i as u64 + 1)).collect();
                let (requests, offsets) = full_csr(t, sites);
                let (_, rounds) = run3_counted(&states, |net, state, shares| {
                    rep3_requested(t, shares, net, state, &requests, &offsets)
                });
                assert_eq!(rounds, expected_rounds, "t={t} sites={sites}");
            }
        }

        let t = 4;
        let sites = 3;
        let capacity = u32::try_from(result_slots(t)).expect("test fixture capacity fits in u32");
        let requests = [0, capacity - 1, 1, capacity - 2];
        let offsets = [0, 2, 2, 4];
        let states: Vec<Fr> = (0..sites * t).map(|i| Fr::from(i as u64 + 1)).collect();
        let (_, sparse_rounds) = run3_counted(&states, |net, state, shares| {
            rep3_requested(t, shares, net, state, &requests, &offsets)
        });
        assert_eq!(sparse_rounds, 3 + 8 + partial_rounds(t));
    }

    /// [`plain_trace`] splits the same flat trace [`plain_full`] uses into `output`/`intermediate`
    /// at exactly `t` - the layout `Vm::run` with attached precomputation expects.
    #[test]
    fn plain_trace_splits_output_and_intermediate_at_t() {
        for t in SUPPORTED_WIDTHS {
            let states: Vec<Fr> = (0..2 * t).map(|i| Fr::from(i as u64 + 1)).collect();
            let flat = plain_full(t, &states);
            let traces =
                plain_trace(t, &as_secret(&states)).expect("t is one of the supported widths");
            assert_eq!(traces.len(), 2, "t={t}");
            let capacity = result_slots(t);
            for (site, trace) in traces.iter().enumerate() {
                assert_eq!(
                    trace.output,
                    flat[site * capacity..site * capacity + t],
                    "t={t} site={site}"
                );
                assert_eq!(
                    trace.intermediate,
                    flat[site * capacity + t..(site + 1) * capacity],
                    "t={t} site={site}"
                );
            }
        }
    }

    /// [`Poseidon2Service`] must agree with the plain driver and consume exactly the masks it
    /// prepared - the standalone entry point a host uses to precompute a `TACEO_PRECOMPUTATION_Poseidon2`
    /// site's trace outside a `Vm::run`.
    #[test]
    fn poseidon2_service_matches_plain_and_consumes_its_pool() {
        use crate::gadgets::test_support::run3;

        for t in SUPPORTED_WIDTHS {
            let sites = 2;
            let states: Vec<Fr> = (0..sites * t).map(|i| Fr::from(i as u64 + 3)).collect();
            let expected =
                plain_trace(t, &as_secret(&states)).expect("t is one of the supported widths");
            let got = run3(&states, |net, state, shares| {
                let mut service = Poseidon2Service::new(t, sites, net, state)?;
                let traces = service.trace(t, &as_secret(shares), net, state)?;
                service.finish()?;
                Ok(traces
                    .into_iter()
                    .flat_map(|trace| trace.output.into_iter().chain(trace.intermediate))
                    .collect())
            });
            let got: Vec<crate::SiteTrace<Fr>> = got
                .chunks_exact(result_slots(t))
                .map(|chunk| crate::SiteTrace::new(chunk[..t].to_vec(), chunk[t..].to_vec()))
                .collect();
            assert_eq!(
                got.iter()
                    .map(|s| (&s.output, &s.intermediate))
                    .collect::<Vec<_>>(),
                expected
                    .iter()
                    .map(|s| (&s.output, &s.intermediate))
                    .collect::<Vec<_>>(),
                "t={t}"
            );
        }
    }

    /// `mpc_core::gadgets::poseidon2::Poseidon2` and this module compute the same permutation, so
    /// their final states must agree - but their *intermediate trace* vectors are not the same
    /// shape (e.g. 2019 values at t=3 there vs this module's 2032, which is
    /// `GadgetKind::Poseidon2 { t: 3 }.expected_results() - 3`, cross-checked against the real
    /// circuit's signal layout in `frontend/inline.rs`). A caller building [`crate::SiteTrace`]
    /// from mpc-core's own gadget therefore cannot use its trace vector as-is; only the
    /// permutation output is a drop-in match.
    #[test]
    fn plain_output_matches_mpc_core_poseidon2_output() {
        use mpc_core::gadgets::poseidon2::{CircomTracePlainHasher, Poseidon2};

        fn check<const T: usize>() {
            let state: [Fr; T] = std::array::from_fn(|i| Fr::from(i as u64 + 7));
            let (mpc_core_out, _mpc_core_trace) = Poseidon2::<Fr, T, 5>::default()
                .plain_permutation_intermediate(state)
                .expect("mpc-core's plain permutation does not fail");
            let ours = &plain_trace(T, &as_secret(&state)).expect("T is a supported width")[0];
            assert_eq!(ours.output, mpc_core_out.to_vec(), "t={T}");
        }
        // `CircomTracePlainHasher` is only implemented for these widths.
        check::<2>();
        check::<3>();
        check::<4>();
        check::<16>();
    }
}
