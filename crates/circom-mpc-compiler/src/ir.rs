//! The single value-graph IR shared by every stage of the compiler.
//!
//! A [`Graph`] is a flat, topologically ordered list of [`Node`]s. There is no separate "wire"
//! address space: a node's position in the graph *is* the identifier of the single value it
//! produces (its [`ValueId`]).

use ark_ff::PrimeField;
pub(crate) use circom_mpc_program::GadgetKind;

/// Identifies a node in a [`Graph`] and, equivalently, the single value it produces.
///
/// `ValueId(i)` always refers to `graph.nodes[i]`. There is no separate wire allocator: a value's
/// identity *is* its producer's position in the flat node list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct ValueId(u32);

impl ValueId {
    pub(crate) fn new(index: usize) -> Self {
        Self(u32::try_from(index).expect("graph has more than u32::MAX nodes"))
    }

    pub(crate) fn index(self) -> usize {
        self.0 as usize
    }
}

/// A global circuit signal index (i.e. an index into circom's own flat signal numbering, after
/// any per-instance offset has already been resolved).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct SignalIdx(pub(crate) u32);

impl SignalIdx {
    pub(crate) fn new(index: usize) -> Self {
        Self(u32::try_from(index).expect("signal index does not fit into u32"))
    }

    pub(crate) fn index(self) -> usize {
        self.0 as usize
    }
}

/// Identifies one entry in [`Graph::gadget_sites`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct GadgetId(u32);

impl GadgetId {
    pub(crate) fn new(index: usize) -> Self {
        Self(u32::try_from(index).expect("more gadget sites than fit into u32"))
    }

    pub(crate) fn index(self) -> usize {
        self.0 as usize
    }
}

/// Identifies one batched rep3 network round (currently always a reshare).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct RoundId(u32);

impl RoundId {
    pub(crate) fn new(index: usize) -> Self {
        Self(u32::try_from(index).expect("more rounds than fit into u32"))
    }

    pub(crate) fn index(self) -> usize {
        self.0 as usize
    }
}

/// One recognized-gadget component instance: the shape the runtime must supply a trace for.
#[derive(Debug, Clone)]
pub(crate) struct GadgetSite {
    /// Which gadget this site runs, and (for the parameterized ones) its width.
    pub(crate) kind: GadgetKind,
    /// Whether this site is wrapped in `TACEO_PRECOMPUTATION_Poseidon2`: its trace comes from the
    /// host, not from `vm::gadgets`. Only ever true for a [`GadgetKind::Poseidon2`] kind -
    /// `frontend::build` rejects any other combination.
    pub(crate) precomputed: bool,
}

/// One operation of the value graph. Every variant produces exactly one value.
///
/// Deliberately narrow: only the linear/multiplicative core (`Add`/`Sub`/`Mul`) is a runtime op.
/// Everything else circom can express (`/`, `\`, `**`, shifts, bitwise ops, comparisons, ...) is
/// either rejected outright or, where all its operands are compile-time constants, folded away
/// before it ever reaches this enum (`frontend::fold`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Op<F> {
    /// Reads a circuit input signal.
    Input(SignalIdx),
    /// A field constant.
    Constant(F),
    /// `a + b`.
    Add,
    /// `a - b`.
    Sub,
    /// `a * b`.
    Mul,
    /// Invokes a gadget site (see [`GadgetSite`]) - a std-lib gadget (`Num2Bits`,
    /// `IsZero`, `AliasCheck`, or an unwrapped `Poseidon2`) serviced by `vm::gadgets` rather than
    /// compiled. Arity equals the wrapped component's input count. This node's own value is never
    /// read directly, only through [`Op::GadgetResult`] nodes that reference it.
    Gadget(GadgetId),
    /// Reads one result slot of the [`Op::Gadget`] node that is this node's sole input. Slot
    /// `0..num_outputs` are the wrapped component's outputs; `num_outputs..` are its subtree's
    /// intermediate signals, in flat circuit order.
    GadgetResult(u32),
    /// The free, local half of a secret x secret multiplication: `a*b + mask`, computed without a
    /// message (rep3's `local_mul_vec`). Not a valid share on its own - only a rep3 additive-3
    /// sharing (still sound to add and scale) until reshared via the [`Op::Round`] it feeds.
    MulLocal,
    /// One batched network round: one input per [`Op::MulLocal`] value being reshared together.
    /// This node's own value is never read directly, only through the [`Op::RoundResult`] nodes
    /// that reference it.
    Round(RoundId),
    /// Reads one slot of the [`Op::Round`] node that is this node's sole input - the reshared
    /// (`Shared`-domain) result of that slot's local product.
    RoundResult(u32),
}

impl<F: PrimeField> Op<F> {
    /// The number of operands this op reads, where that is context-free. `None` for
    /// [`Op::Gadget`] (arity is its wrapped component's input count) and [`Op::Round`] (arity is
    /// the number of values reshared together).
    pub(crate) fn fixed_arity(&self) -> Option<usize> {
        match self {
            Op::Input(_) | Op::Constant(_) => Some(0),
            Op::Add | Op::Sub | Op::Mul | Op::MulLocal => Some(2),
            Op::GadgetResult(_) | Op::RoundResult(_) => Some(1),
            Op::Gadget(_) | Op::Round(_) => None,
        }
    }

    /// Whether this op is free of side effects a rewrite pass must preserve exactly once each -
    /// `false` for the gadget ops, since merging or duplicating a site would change how
    /// many traces the runtime has to supply, and
    /// `false` for the MPC round ops for the same reason: `Op::MulLocal` consumes a fresh mask per
    /// evaluation, so merging two occurrences would desync a round's slot count from what the
    /// runtime's `local_mul_vec`/`reshare_vec` calls actually produce. Everything else is pure
    /// arithmetic or a plain read, safe to deduplicate or reorder freely.
    pub(crate) fn is_pure(&self) -> bool {
        !matches!(
            self,
            Op::Gadget(_) | Op::GadgetResult(_) | Op::MulLocal | Op::Round(_) | Op::RoundResult(_)
        )
    }
}

/// A single node in the graph. `inputs` references other nodes by [`ValueId`]; every reference
/// must point strictly earlier in the graph, as enforced by graph verification.
#[derive(Debug, Clone)]
pub(crate) struct Node<F> {
    /// The operation this node performs.
    pub(crate) op: Op<F>,
    /// The values this node reads, each a [`ValueId`] pointing strictly earlier in the graph.
    pub(crate) inputs: Vec<ValueId>,
}

impl<F: PrimeField> Node<F> {
    pub(crate) fn new(op: Op<F>, inputs: Vec<ValueId>) -> Self {
        if let Some(arity) = op.fixed_arity() {
            debug_assert_eq!(
                inputs.len(),
                arity,
                "node input count does not match op arity"
            );
        }
        Self { op, inputs }
    }
}

/// What a [`Graph::rewrite`] callback decides to do with one original node, in original graph
/// order.
pub(crate) enum RewriteAction<F> {
    /// Emit the node unchanged (its `inputs`, as seen by the callback, are already remapped to
    /// their new ids).
    Keep,
    /// This value is an alias for an already-emitted value; no node is pushed for it. `target`
    /// must be a value already emitted earlier in this rewrite (i.e. a "new-space" [`ValueId`] -
    /// the same space the callback's `inputs` and `already_emitted` are in).
    ReplaceWith(ValueId),
    /// Emit a different node in its place. `node.inputs` must reference only already-emitted
    /// (new-space) values.
    Emit(Node<F>),
    /// Emit several nodes in its place; the *last* one is this original node's value (what later
    /// references to it resolve to). Each node's `inputs` may reference any already-emitted value,
    /// including the earlier nodes in this same `Vec` (they are pushed in order, so they are
    /// "already emitted" from the next one's point of view). Used by passes that expand one node
    /// into a small fixed-shape group - e.g. `passes::mpc::mul_split` splitting a secret `Mul` into
    /// its local part, a singleton round, and that round's result.
    EmitMany(Vec<Node<F>>),
}

/// A list of circuit inputs: (name, witness offset, size).
pub type InputList = Vec<(String, usize, usize)>;

/// The compiled, flattened circuit: one value graph plus the metadata needed to feed it inputs
/// and read back a witness.
#[derive(Clone)]
pub struct Graph<F> {
    nodes: Vec<Node<F>>,
    /// Circuit-level sinks: which signal each output value is written to. Every subcomponent's
    /// input and output signal is also recorded here (not just main's declared outputs), because
    /// circom's witness vector addresses every signal in the circuit, not only main's I/O.
    outputs: Vec<(SignalIdx, ValueId)>,
    /// Every gadget site encountered while inlining - a std-lib gadget matched by name, an
    /// unwrapped `Poseidon2` if enabled, or a `TACEO_PRECOMPUTATION_Poseidon2` site - in the order
    /// encountered, which *is* the trace order the runtime must supply results in.
    gadget_sites: Vec<GadgetSite>,
    /// How many batched MPC network rounds the graph has - one per [`RoundId`]. Zero until
    /// `passes::mpc` lowers the graph.
    num_rounds: usize,
    /// One entry per final witness position, giving the circuit signal index that lands there.
    pub(crate) signal_to_witness: Vec<usize>,
    /// The circuit's declared inputs, in declaration order.
    input_list: InputList,
    /// Names of the circuit's SNARK-public inputs.
    public_inputs: Vec<String>,
    /// Input names every MPC party holds in cleartext, even though they are not SNARK-public. A
    /// genuine declassification, supplied by `CompilerConfig::mpc_public_inputs` - never inferred.
    /// Kept separate from `public_inputs`, which remains the correct source for the SNARK
    /// statement split (see `vm::witness`).
    pub(crate) mpc_public_inputs: Vec<String>,
    /// The circuit's total input count.
    num_inputs: usize,
    /// The circuit's total output count.
    num_outputs: usize,
    /// The circuit's total signal count (circom's own flat signal numbering).
    num_signals: usize,
}

/// The pieces a fresh, not-yet-lowered [`Graph`] is built from. Defaults to an empty graph, so
/// call sites only set the fields they care about.
#[derive(Default)]
pub(crate) struct GraphParts<F> {
    pub(crate) nodes: Vec<Node<F>>,
    pub(crate) outputs: Vec<(SignalIdx, ValueId)>,
    pub(crate) gadget_sites: Vec<GadgetSite>,
    pub(crate) signal_to_witness: Vec<usize>,
    pub(crate) input_list: InputList,
    pub(crate) public_inputs: Vec<String>,
    pub(crate) mpc_public_inputs: Vec<String>,
    pub(crate) num_inputs: usize,
    pub(crate) num_outputs: usize,
    pub(crate) num_signals: usize,
}

impl<F: PrimeField> From<GraphParts<F>> for Graph<F> {
    fn from(parts: GraphParts<F>) -> Self {
        let GraphParts {
            nodes,
            outputs,
            gadget_sites,
            signal_to_witness,
            input_list,
            public_inputs,
            num_inputs,
            num_outputs,
            num_signals,
            mpc_public_inputs,
        } = parts;
        Self {
            nodes,
            outputs,
            gadget_sites,
            num_rounds: 0,
            signal_to_witness,
            input_list,
            public_inputs,
            mpc_public_inputs,
            num_inputs,
            num_outputs,
            num_signals,
        }
    }
}

impl<F: PrimeField> Graph<F> {
    /// Builds a fresh, not-yet-lowered (no rounds) graph - the frontend's output, and what
    /// pass-level unit tests build by hand to exercise a single pass in isolation.
    pub(crate) fn from_parts(parts: GraphParts<F>) -> Self {
        Self::from(parts)
    }

    pub(crate) fn len(&self) -> usize {
        self.nodes.len()
    }

    pub(crate) fn nodes(&self) -> &[Node<F>] {
        &self.nodes
    }

    /// Every gadget site in this graph, in inlining order - the order the runtime must
    /// supply traces in.
    pub(crate) fn gadget_sites(&self) -> &[GadgetSite] {
        &self.gadget_sites
    }

    /// The circuit's declared inputs, in declaration order.
    #[must_use]
    pub fn input_list(&self) -> &InputList {
        &self.input_list
    }

    /// Names of the circuit's SNARK-public inputs.
    #[must_use]
    pub fn public_inputs(&self) -> &[String] {
        &self.public_inputs
    }

    /// The circuit's total input count.
    #[must_use]
    pub fn num_inputs(&self) -> usize {
        self.num_inputs
    }

    /// The circuit's total output count.
    #[must_use]
    pub fn num_outputs(&self) -> usize {
        self.num_outputs
    }

    /// The circuit's total signal count (circom's own flat signal numbering).
    #[must_use]
    pub fn num_signals(&self) -> usize {
        self.num_signals
    }

    pub(crate) fn outputs(&self) -> &[(SignalIdx, ValueId)] {
        &self.outputs
    }

    /// Drops every `outputs` entry `keep` rejects, preserving the relative order of the rest -
    /// several entries can name the same signal and the witness projection is last-write-wins, so
    /// reordering could change which value ends up in a shared signal slot. Returns whether
    /// anything was dropped.
    pub(crate) fn retain_outputs(
        &mut self,
        mut keep: impl FnMut(SignalIdx, ValueId) -> bool,
    ) -> bool {
        let before = self.outputs.len();
        self.outputs.retain(|&(signal, value)| keep(signal, value));
        self.outputs.len() != before
    }

    /// How many batched MPC network rounds the graph has. Zero before `passes::mpc` runs.
    pub(crate) fn num_rounds(&self) -> usize {
        self.num_rounds
    }

    /// Records the round count, replacing whatever was there (`mul_split` counts one round per
    /// product, `round_schedule` replaces that with the batched count).
    pub(crate) fn set_num_rounds(&mut self, num_rounds: usize) {
        self.num_rounds = num_rounds;
    }

    /// How many values each [`Op::Round`] node reshares, in graph order - what the MPC lowering
    /// tests assert on.
    #[cfg(test)]
    pub(crate) fn round_slots(&self) -> Vec<usize> {
        self.nodes
            .iter()
            .filter(|node| matches!(node.op, Op::Round(_)))
            .map(|node| node.inputs.len())
            .collect()
    }

    /// Replaces the whole node list at once, remapping `outputs` through `remap` (`None` for a
    /// node an output still depends on is a caller bug, and panics loudly). For passes whose
    /// transformation isn't a node-for-node substitution and so cannot use [`Graph::rewrite`]
    /// (`round_schedule` merges nodes, which changes arity).
    pub(crate) fn rebuild_nodes(&mut self, nodes: Vec<Node<F>>, remap: &[Option<ValueId>]) {
        self.nodes = nodes;
        for (_, value) in &mut self.outputs {
            *value =
                remap[value.index()].expect("rebuild_nodes dropped a node an output depends on");
        }
    }

    /// Marks every node reachable from `outputs`, drops the rest, and compacts `ValueId`s so the
    /// graph is dense again. Returns the old-to-new id mapping (`None` for dropped nodes).
    pub(crate) fn gc(&mut self) -> Vec<Option<ValueId>> {
        let mut keep = vec![false; self.nodes.len()];
        for &(_, root) in &self.outputs {
            keep[root.index()] = true;
        }
        // Every gadget site must survive gc even if none of its results end up read (a
        // site whose results are all witness-dead has zero references at this point). Codegen
        // resolves each site's destination slots from the fixed, in-order `gadget_sites`
        // table, so silently dropping a "dead" site would desynchronize every later same-kind
        // site's slot range.
        for (i, node) in self.nodes.iter().enumerate() {
            if matches!(node.op, Op::Gadget(_)) {
                keep[i] = true;
            }
        }
        // single reverse sweep: since inputs only ever point strictly earlier, marking in
        // reverse order sees every use of a node before deciding whether to keep it.
        for i in (0..self.nodes.len()).rev() {
            if keep[i] {
                for input in &self.nodes[i].inputs {
                    keep[input.index()] = true;
                }
            }
        }

        let mut remap = vec![None; self.nodes.len()];
        let mut new_nodes = Vec::with_capacity(self.nodes.len());
        for (i, node) in self.nodes.iter().enumerate() {
            if keep[i] {
                remap[i] = Some(ValueId::new(new_nodes.len()));
                new_nodes.push(node.clone());
            }
        }
        for node in &mut new_nodes {
            for input in &mut node.inputs {
                *input = remap[input.index()].expect("gc kept a node whose input was dropped");
            }
        }
        for (_, value) in &mut self.outputs {
            *value = remap[value.index()].expect("gc dropped a node an output depends on");
        }

        tracing::debug!(
            "gc: {} nodes -> {} nodes ({} removed)",
            self.nodes.len(),
            new_nodes.len(),
            self.nodes.len() - new_nodes.len()
        );
        self.nodes = new_nodes;
        remap
    }

    /// Rewrites the graph node-by-node, in original order, driving each pass's transformation
    /// without it having to hand-roll `ValueId` remapping (easy to get wrong: `ValueId` doubles as
    /// a node's position, so deleting or replacing any node shifts every later reference).
    ///
    /// `f` is called once per original node, in order, with: the node's original id, the node
    /// itself with `inputs` already translated to their *new* ids, and every node already emitted
    /// so far (also in new-id space, so `f` can inspect an input's producer - e.g. "is this input
    /// a constant?" - by indexing `already_emitted` with an entry from `inputs`). It returns what
    /// to emit; see [`RewriteAction`]. A `ReplaceWith`/`Emit` referencing anything other than an
    /// already-emitted value is a bug in the pass, not in this function - topological order makes
    /// that the only value space `f` ever has to work with.
    ///
    /// Returns whether the graph actually changed (a node was aliased or replaced, or the node
    /// count changed because some input became dead) - passes use this as their `Pass::run`
    /// return value.
    pub(crate) fn rewrite(
        &mut self,
        mut f: impl FnMut(ValueId, &Node<F>, &[Node<F>]) -> RewriteAction<F>,
    ) -> bool {
        let old_len = self.nodes.len();
        let mut remap: Vec<Option<ValueId>> = vec![None; old_len];
        let mut new_nodes = Vec::with_capacity(old_len);
        let mut changed = false;

        for (i, node) in std::mem::take(&mut self.nodes).into_iter().enumerate() {
            let remapped_inputs = node
                .inputs
                .iter()
                .map(|input| remap[input.index()].expect("rewrite visited a node before its input"))
                .collect();
            let remapped_node = Node {
                op: node.op,
                inputs: remapped_inputs,
            };
            match f(ValueId::new(i), &remapped_node, &new_nodes) {
                RewriteAction::Keep => {
                    remap[i] = Some(ValueId::new(new_nodes.len()));
                    new_nodes.push(remapped_node);
                }
                RewriteAction::ReplaceWith(target) => {
                    changed = true;
                    remap[i] = Some(target);
                }
                RewriteAction::Emit(new_node) => {
                    changed = true;
                    remap[i] = Some(ValueId::new(new_nodes.len()));
                    new_nodes.push(new_node);
                }
                RewriteAction::EmitMany(group) => {
                    changed = true;
                    assert!(!group.is_empty(), "EmitMany must emit at least one node");
                    for node in group {
                        new_nodes.push(node);
                    }
                    remap[i] = Some(ValueId::new(new_nodes.len() - 1));
                }
            }
        }
        changed |= new_nodes.len() != old_len;

        for (_, value) in &mut self.outputs {
            *value = remap[value.index()].expect("rewrite dropped a node an output depends on");
        }
        self.nodes = new_nodes;
        changed
    }
}

impl<F: PrimeField> std::fmt::Debug for Graph<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "=== graph ({} nodes) ===", self.nodes.len())?;
        for (idx, node) in self.nodes.iter().enumerate() {
            writeln!(f, "{idx:0>4}: {node:?}")?;
        }
        writeln!(f, "=== outputs ===")?;
        for (signal, value) in &self.outputs {
            writeln!(f, "signal {} <- value {}", signal.index(), value.index())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;

    use super::*;

    // x0 = Input(0); x1 = Constant(2); x2 = Add(x0, x1); x3 = Mul(x0, x1) [dead: no output uses it]
    // output signal 0 <- x2
    fn sample_graph() -> Graph<Fr> {
        let nodes = vec![
            Node::new(Op::Input(SignalIdx::new(0)), vec![]),
            Node::new(Op::Constant(Fr::from(2u64)), vec![]),
            Node::new(Op::Add, vec![ValueId::new(0), ValueId::new(1)]),
            Node::new(Op::Mul, vec![ValueId::new(0), ValueId::new(1)]),
        ];
        let outputs = vec![(SignalIdx::new(0), ValueId::new(2))];
        Graph::from_parts(GraphParts {
            nodes,
            outputs,
            signal_to_witness: vec![0, 1],
            num_inputs: 1,
            num_outputs: 1,
            num_signals: 2,
            ..Default::default()
        })
    }

    #[test]
    fn gc_drops_unreachable_nodes_and_compacts_ids() {
        let mut graph = sample_graph();
        assert_eq!(graph.len(), 4);
        let remap = graph.gc();
        // the Mul node (index 3) is unreachable from the single output and must be dropped
        assert_eq!(graph.len(), 3);
        assert_eq!(remap[3], None);
        assert!(remap[0].is_some());
        assert!(remap[1].is_some());
        assert!(remap[2].is_some());
        // the output must still resolve to a valid, in-range node after compaction
        let (_, out_value) = graph.outputs()[0];
        assert!(out_value.index() < graph.len());
        assert!(matches!(graph.nodes()[out_value.index()].op, Op::Add));
    }
}
