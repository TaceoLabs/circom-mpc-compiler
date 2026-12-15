//! Reorders the graph by `(network_level, full_level)` so independent same-depth public gadget
//! sites become adjacent and `gadget_schedule` merges them into one batch. `network_levels` keeps
//! public chains at one level, so two independent public chains are otherwise indistinguishable
//! from one long chain.
//!
//! Runs after `round_schedule`: each `Round` and its `RoundResult` block move as one unit,
//! preserving the adjacency codegen relies on. Sorting on the pair keeps every stage-s shared site
//! ahead of every stage-s+1 node, so shared batches never split.

use std::ops::Range;

use ark_ff::PrimeField;

use super::{domain::compute_domains, level};
use crate::ir::{Graph, Node, Op, RoundId, ValueId};

pub(crate) fn run<F: PrimeField>(graph: &mut Graph<F>) -> bool {
    let nodes = graph.nodes();
    if nodes.is_empty() {
        return false;
    }

    let net = level::network_levels(graph, &compute_domains(graph));
    let full = level::full_levels(graph);

    // A `Round` and its `RoundResult` block form one unit.
    let mut units: Vec<Range<usize>> = Vec::new();
    let mut i = 0;
    while i < nodes.len() {
        let len = match &nodes[i].op {
            Op::Round(_) => {
                let slots = nodes[i].inputs.len();
                debug_assert!(
                    i + slots < nodes.len()
                        && (0..slots).all(|k| matches!(
                            nodes[i + 1 + k].op,
                            Op::RoundResult(slot) if slot as usize == k
                        )),
                    "wide_schedule: Round at {i} not followed by its RoundResult block"
                );
                1 + slots
            }
            Op::RoundResult(_) => unreachable!("consumed with its Round"),
            _ => 1,
        };
        units.push(i..i + len);
        i += len;
    }

    let key = |unit: &Range<usize>| (net[unit.start], full[unit.start]);
    if units.is_sorted_by_key(key) {
        return false;
    }
    units.sort_by_key(key);

    let old_len = nodes.len();
    let mut remap: Vec<Option<ValueId>> = vec![None; old_len];
    let mut new_nodes: Vec<Node<F>> = Vec::with_capacity(old_len);

    for unit in units {
        if let Op::Round(round_id) = &nodes[unit.start].op {
            emit_round_unit(nodes, unit, *round_id, &mut remap, &mut new_nodes);
            continue;
        }
        for idx in unit {
            let node = &nodes[idx];
            let remapped_inputs = node
                .inputs
                .iter()
                .map(|v| remap[v.index()].expect("wide_schedule: input not yet placed"))
                .collect();
            remap[idx] = Some(ValueId::new(new_nodes.len()));
            new_nodes.push(Node::new(node.op.clone(), remapped_inputs));
        }
    }

    graph.rebuild_nodes(new_nodes, &remap);
    true
}

/// Emits a `Round` and its `RoundResult` block with the round's slots re-ordered to follow the
/// new position of their `MulLocal` operands.
///
/// The sort above moves `MulLocal` nodes individually, so two operands of one round can swap
/// places. Codegen emits `MulLocal` instructions in node order and the round's operand table in
/// slot order, and the VM requires the two to agree, so the slots must follow the operands. Every
/// `RoundResult` keeps its own consumers: only its slot number changes.
fn emit_round_unit<F: PrimeField>(
    nodes: &[Node<F>],
    unit: Range<usize>,
    round_id: RoundId,
    remap: &mut [Option<ValueId>],
    new_nodes: &mut Vec<Node<F>>,
) {
    let round_idx = unit.start;
    let inputs: Vec<ValueId> = nodes[round_idx]
        .inputs
        .iter()
        .map(|v| remap[v.index()].expect("wide_schedule: round operand not yet placed"))
        .collect();
    debug_assert_eq!(
        inputs.len() + 1,
        unit.len(),
        "wide_schedule: a Round unit is the Round plus one RoundResult per slot"
    );
    // `order[new_slot] = old_slot`, sorted by where each operand now sits.
    let mut order: Vec<usize> = (0..inputs.len()).collect();
    order.sort_by_key(|&k| inputs[k]);

    let round_new_id = ValueId::new(new_nodes.len());
    remap[round_idx] = Some(round_new_id);
    new_nodes.push(Node::new(
        Op::Round(round_id),
        order.iter().map(|&k| inputs[k]).collect(),
    ));
    for (new_slot, &old_slot) in order.iter().enumerate() {
        let slot = u32::try_from(new_slot).expect("round has more than u32::MAX slots");
        remap[round_idx + 1 + old_slot] = Some(ValueId::new(new_nodes.len()));
        new_nodes.push(Node::new(Op::RoundResult(slot), vec![round_new_id]));
    }
}

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;

    use super::*;
    use crate::{
        ir::{GadgetId, GadgetKind, GadgetSite, GraphParts, RoundId, SignalIdx},
        passes::mpc::{
            domain::{Domain, compute_domains},
            gadget_schedule::{self, ScheduledBatch},
            round_schedule,
        },
    };

    fn site(kind: GadgetKind) -> GadgetSite {
        GadgetSite {
            kind,
            precomputed: false,
        }
    }

    fn graph_of(nodes: Vec<Node<Fr>>, output: ValueId, sites: Vec<GadgetSite>) -> Graph<Fr> {
        Graph::from_parts(GraphParts {
            nodes,
            outputs: vec![(SignalIdx::new(0), output)],
            gadget_sites: sites,
            num_inputs: 0,
            num_outputs: 1,
            num_signals: 1,
            ..Default::default()
        })
    }

    fn batches(graph: &Graph<Fr>, domain: Domain) -> Vec<usize> {
        let domains = compute_domains(graph);
        gadget_schedule::plan_gadget_batches(graph, &domains)
            .iter()
            .filter_map(|plan| match plan {
                ScheduledBatch::Gadget(plan) if plan.domain == domain => Some(plan.sites.len()),
                _ => None,
            })
            .collect()
    }

    /// Two independent public chains emitted depth-first merge level by level.
    #[test]
    fn widens_independent_public_chains() {
        let nodes = vec![
            Node::new(Op::Constant(Fr::from(0u64)), vec![]), // 0: chain A leaf
            Node::new(Op::Gadget(GadgetId::new(0)), vec![ValueId::new(0)]), // 1: A level 1
            Node::new(Op::GadgetResult(0), vec![ValueId::new(1)]), // 2
            Node::new(Op::Gadget(GadgetId::new(1)), vec![ValueId::new(2)]), // 3: A level 2
            Node::new(Op::GadgetResult(0), vec![ValueId::new(3)]), // 4
            Node::new(Op::Constant(Fr::from(1u64)), vec![]), // 5: chain B leaf
            Node::new(Op::Gadget(GadgetId::new(2)), vec![ValueId::new(5)]), // 6: B level 1
            Node::new(Op::GadgetResult(0), vec![ValueId::new(6)]), // 7
            Node::new(Op::Gadget(GadgetId::new(3)), vec![ValueId::new(7)]), // 8: B level 2
            Node::new(Op::GadgetResult(0), vec![ValueId::new(8)]), // 9
            Node::new(Op::Add, vec![ValueId::new(4), ValueId::new(9)]), // 10
        ];
        let sites = vec![site(GadgetKind::IsZero); 4];
        let mut graph = graph_of(nodes, ValueId::new(10), sites);

        assert_eq!(batches(&graph, Domain::Public).len(), 3);
        assert!(run(&mut graph));
        assert_eq!(batches(&graph, Domain::Public), vec![2, 2]);
    }

    #[test]
    fn leaves_a_lone_public_chain_untouched() {
        let nodes = vec![
            Node::new(Op::Constant(Fr::from(0u64)), vec![]), // 0
            Node::new(Op::Gadget(GadgetId::new(0)), vec![ValueId::new(0)]), // 1
            Node::new(Op::GadgetResult(0), vec![ValueId::new(1)]), // 2
            Node::new(Op::Gadget(GadgetId::new(1)), vec![ValueId::new(2)]), // 3
            Node::new(Op::GadgetResult(0), vec![ValueId::new(3)]), // 4
        ];
        let sites = vec![site(GadgetKind::IsZero), site(GadgetKind::IsZero)];
        let mut graph = graph_of(nodes, ValueId::new(4), sites);
        assert!(!run(&mut graph));
    }

    /// Sorting by `full_levels` alone would move X's reader ahead of Y (stage 0, full depth 2)
    /// and split the shared batch.
    #[test]
    fn keeps_same_stage_shared_sites_in_one_batch() {
        let nodes = vec![
            Node::new(Op::Input(SignalIdx::new(1)), vec![]), // 0: secret a
            Node::new(Op::Input(SignalIdx::new(2)), vec![]), // 1: secret b
            Node::new(Op::Constant(Fr::from(0u64)), vec![]), // 2: public c
            Node::new(Op::Gadget(GadgetId::new(0)), vec![ValueId::new(0)]), // 3: X
            Node::new(Op::GadgetResult(0), vec![ValueId::new(3)]), // 4
            Node::new(Op::Add, vec![ValueId::new(4), ValueId::new(4)]), // 5: X's reader
            Node::new(Op::Gadget(GadgetId::new(1)), vec![ValueId::new(2)]), // 6: P1
            Node::new(Op::GadgetResult(0), vec![ValueId::new(6)]), // 7
            Node::new(Op::Gadget(GadgetId::new(2)), vec![ValueId::new(7)]), // 8: P2
            Node::new(Op::GadgetResult(0), vec![ValueId::new(8)]), // 9
            Node::new(Op::Add, vec![ValueId::new(1), ValueId::new(9)]), // 10
            Node::new(Op::Gadget(GadgetId::new(3)), vec![ValueId::new(10)]), // 11: Y
            Node::new(Op::GadgetResult(0), vec![ValueId::new(11)]), // 12
            Node::new(Op::Add, vec![ValueId::new(5), ValueId::new(12)]), // 13
        ];
        let sites = vec![site(GadgetKind::IsZero); 4];
        let mut graph = graph_of(nodes, ValueId::new(13), sites);
        round_schedule::run(&mut graph);

        assert_eq!(batches(&graph, Domain::Shared), vec![2]);
        run(&mut graph);
        assert_eq!(batches(&graph, Domain::Shared), vec![2]);
    }

    /// A `Round` moves together with its `RoundResult`s.
    #[test]
    fn moves_a_round_and_its_results_as_one_block() {
        let nodes = vec![
            Node::new(Op::Input(SignalIdx::new(1)), vec![]), // 0: secret a
            Node::new(Op::Input(SignalIdx::new(2)), vec![]), // 1: secret b
            Node::new(Op::MulLocal, vec![ValueId::new(0), ValueId::new(1)]), // 2
            Node::new(Op::Round(RoundId::new(0)), vec![ValueId::new(2)]), // 3
            Node::new(Op::RoundResult(0), vec![ValueId::new(3)]), // 4
            Node::new(Op::Constant(Fr::from(0u64)), vec![]), // 5: public chain leaf
            Node::new(Op::Gadget(GadgetId::new(0)), vec![ValueId::new(5)]), // 6
            Node::new(Op::GadgetResult(0), vec![ValueId::new(6)]), // 7
            Node::new(Op::Gadget(GadgetId::new(1)), vec![ValueId::new(7)]), // 8
            Node::new(Op::GadgetResult(0), vec![ValueId::new(8)]), // 9
            Node::new(Op::Add, vec![ValueId::new(4), ValueId::new(9)]), // 10
        ];
        let sites = vec![site(GadgetKind::IsZero), site(GadgetKind::IsZero)];
        let mut graph = graph_of(nodes, ValueId::new(10), sites);
        round_schedule::run(&mut graph);
        run(&mut graph);

        let round = graph
            .nodes()
            .iter()
            .position(|n| matches!(n.op, Op::Round(_)))
            .expect("Round must survive reordering");
        assert!(matches!(graph.nodes()[round + 1].op, Op::RoundResult(0)));
    }

    /// A public gadget result feeding one of two same-round secret products gives
    /// that product a higher `full_level`, so the sort moves the other product's `MulLocal`
    /// ahead of it. The round's slots must follow, and each result must keep its consumer.
    #[test]
    fn round_slots_follow_reordered_mul_locals() {
        let nodes = vec![
            Node::new(Op::Input(SignalIdx::new(2)), vec![]), // 0: secret a
            Node::new(Op::Input(SignalIdx::new(3)), vec![]), // 1: secret b
            Node::new(Op::Input(SignalIdx::new(4)), vec![]), // 2: secret c
            Node::new(Op::Input(SignalIdx::new(5)), vec![]), // 3: secret d
            Node::new(Op::Constant(Fr::from(0u64)), vec![]), // 4: public p
            Node::new(Op::Gadget(GadgetId::new(0)), vec![ValueId::new(4)]), // 5: IsZero(p)
            Node::new(Op::GadgetResult(0), vec![ValueId::new(5)]), // 6: z
            Node::new(Op::Add, vec![ValueId::new(0), ValueId::new(6)]), // 7: a + z
            Node::new(Op::Mul, vec![ValueId::new(7), ValueId::new(1)]), // 8: late = (a + z) * b
            Node::new(Op::Mul, vec![ValueId::new(2), ValueId::new(3)]), // 9: early = c * d
        ];
        let mut graph = Graph::from_parts(GraphParts {
            nodes,
            outputs: vec![
                (SignalIdx::new(0), ValueId::new(8)),
                (SignalIdx::new(1), ValueId::new(9)),
            ],
            gadget_sites: vec![site(GadgetKind::IsZero)],
            num_inputs: 4,
            num_outputs: 2,
            num_signals: 6,
            ..Default::default()
        });
        super::super::mul_split::run(&mut graph);
        round_schedule::run(&mut graph);
        assert!(run(&mut graph), "the fixture must actually be reordered");

        let nodes = graph.nodes();
        let round = nodes
            .iter()
            .position(|n| matches!(n.op, Op::Round(_)))
            .expect("one round");
        assert_eq!(graph.round_slots(), vec![2]);

        // The slots list the MulLocal operands in node (= emission) order.
        let operands = &nodes[round].inputs;
        assert!(operands.windows(2).all(|w| w[0] < w[1]), "{operands:?}");
        let mul_locals: Vec<ValueId> = (0..nodes.len())
            .filter(|&i| matches!(nodes[i].op, Op::MulLocal))
            .map(ValueId::new)
            .collect();
        assert_eq!(operands, &mul_locals);

        // Each output still reads the result slot of its own product.
        for (signal, value) in graph.outputs() {
            let Op::RoundResult(k) = nodes[value.index()].op else {
                panic!("output {signal:?} is not a round result");
            };
            let mul_local = &nodes[operands[k as usize].index()];
            let reads_public_sum = mul_local
                .inputs
                .iter()
                .any(|v| matches!(nodes[v.index()].op, Op::Add));
            assert_eq!(
                reads_public_sum,
                signal.index() == 0,
                "output {signal:?} reads the wrong product"
            );
        }
    }
}
