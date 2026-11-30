//! Security-audit PoCs and differential tests for the MPC pipeline.
//!
//! Every test compiles a circuit at O0, O1 and O2 and compares three witnesses:
//!
//! * the plain driver (`Vm::plain`),
//! * real 3-party rep3 over the in-process `local` network,
//! * circom's own wasm witness generator, when `AUDIT_REFWIT` points at
//!   `scripts/audit-refwit.sh` (see that script for its prerequisites).
//!
//! Without `AUDIT_REFWIT` the circom comparison is skipped and only plain-vs-rep3 plus the
//! hard-coded expectations run.
//!
//! The `f01_`, `f02_`, `f03_` tests, `edge_loop_folds` and `fuzz_random_circuits` reproduce audit
//! findings: they FAIL while the corresponding bug exists and are meant to become regression tests
//! once it is fixed.
//!
//! Knobs:
//!
//! * `AUDIT_REFWIT`       path to `scripts/audit-refwit.sh`
//! * `AUDIT_FUZZ_CASES`   number of random circuits (default 40)
//! * `AUDIT_FUZZ_SEED`    fuzzer seed (default 1000)
//! * `AUDIT_FILE`         circuit for `repro_from_file`
//! * `AUDIT_INPUT`        circom-style `input.json` for `repro_from_file` (default: all ones)
//! * `AUDIT_DUMP`         print the witnesses in `repro_from_file`

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    process::Command,
    str::FromStr,
};

use ark_bn254::{Bn254, Fr};
use ark_ff::{AdditiveGroup, BigInteger, Field, PrimeField};
use circom_mpc_compiler::{CompilerConfig, OptLevel};
use circom_mpc_compiler_tests::fixtures::rep3::{run_witness, share_inputs};
use circom_mpc_vm::{Program, Vm, counting_net::CountingNet};
use mpc_core::protocols::rep3::{Rep3State, conversion::A2BType};
use mpc_net::{Network, local::LocalNetwork};

mod common;

use common::libs_path;

const OPT_LEVELS: [OptLevel; 3] = [OptLevel::O0, OptLevel::O1, OptLevel::O2];

/// Named circuit inputs, circom `input.json` style: signal name to its flattened values.
type Named = Vec<(String, Vec<Fr>)>;

// ---------------------------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------------------------

/// Per-process scratch directory for generated circuits and reference artifacts.
fn workdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("audit_poc_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_circuit(name: &str, src: &str) -> PathBuf {
    let path = workdir().join(format!("{name}.circom"));
    std::fs::write(&path, src).unwrap();
    path
}

fn compile_at(path: &Path, opt_level: OptLevel, mpc_public: &[&str]) -> Result<Program, String> {
    let mut config = CompilerConfig::default();
    config.link_library.push(libs_path());
    config.opt_level = opt_level;
    config.mpc_public_inputs = mpc_public.iter().map(|s| (*s).to_owned()).collect();
    circom_mpc_compiler::compile(path.to_path_buf(), &config).map_err(|e| format!("{e:#}"))
}

/// Decimal string to field element; a leading `-` negates.
fn fr(s: &str) -> Fr {
    common::read_field_element(s)
}

fn dec(v: &Fr) -> String {
    v.into_bigint().to_string()
}

fn pow2(k: u64) -> Fr {
    Fr::from(2u64).pow([k])
}

fn named(pairs: &[(&str, Vec<Fr>)]) -> Named {
    pairs
        .iter()
        .map(|(n, v)| ((*n).to_owned(), v.clone()))
        .collect()
}

/// Lays `inputs` out in the program's flat input order.
fn flatten(program: &Program, inputs: &Named) -> Vec<Fr> {
    let mut flat = vec![Fr::ZERO; program.num_inputs()];
    let mut seen = 0;
    for signal in program.input_signals() {
        let (_, values) = inputs
            .iter()
            .find(|(n, _)| *n == signal.name)
            .unwrap_or_else(|| panic!("no value for input signal `{}`", signal.name));
        assert_eq!(values.len(), signal.size, "size of `{}`", signal.name);
        flat[signal.offset..signal.offset + signal.size].copy_from_slice(values);
        seen += 1;
    }
    assert_eq!(seen, inputs.len(), "inputs name a signal the circuit lacks");
    flat
}

fn input_json(inputs: &Named) -> String {
    let map: BTreeMap<&str, Vec<String>> = inputs
        .iter()
        .map(|(n, v)| (n.as_str(), v.iter().map(dec).collect()))
        .collect();
    serde_json::to_string(&map).unwrap()
}

fn run_plain(program: &Program, values: &[Fr]) -> Result<Vec<Fr>, String> {
    let inputs = program
        .classify_inputs(values, |v| v)
        .map_err(|e| format!("{e:#}"))?;
    Vm::plain(program)
        .run(&inputs)
        .map(circom_mpc_vm::Witness::into_full)
        .map_err(|e| format!("{e:#}"))
}

/// Real 3-party rep3; a panicking party (the fixture unwraps) is reported as an error.
fn run_rep3(program: &Program, values: &[Fr]) -> Result<Vec<Fr>, String> {
    catch_unwind(AssertUnwindSafe(|| run_witness(program, values))).map_err(|panic| {
        panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_else(|| "rep3 run panicked".to_owned())
    })
}

/// What circom's own witness generator says about one input.
enum Reference {
    /// `AUDIT_REFWIT` is not set.
    Unavailable,
    /// circom refused the circuit or its witness generator aborted (failed `assert`/`===`).
    Rejected(String),
    /// circom's witness.
    Witness(Vec<Fr>),
}

fn reference(circuit: &Path, inputs: &Named, r1cs_out: Option<&Path>) -> Reference {
    let Ok(script) = std::env::var("AUDIT_REFWIT") else {
        return Reference::Unavailable;
    };
    let stem = circuit.file_stem().unwrap().to_string_lossy().into_owned();
    let input_path = workdir().join(format!("{stem}.input.json"));
    let wtns_path = workdir().join(format!("{stem}.wtns"));
    std::fs::write(&input_path, input_json(inputs)).unwrap();
    let mut command = Command::new(&script);
    command.arg(circuit).arg(&input_path).arg(&wtns_path);
    if let Some(r1cs) = r1cs_out {
        command.arg(r1cs);
    }
    let output = command
        .output()
        .unwrap_or_else(|e| panic!("running AUDIT_REFWIT={script}: {e}"));
    if !output.status.success() {
        return Reference::Rejected(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    Reference::Witness(parse_wtns(&std::fs::read(&wtns_path).unwrap()))
}

/// Parses snarkjs/circom's binary `.wtns` format.
fn parse_wtns(bytes: &[u8]) -> Vec<Fr> {
    let u32_at = |pos: usize| u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    let u64_at = |pos: usize| {
        usize::try_from(u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap())).unwrap()
    };
    assert_eq!(&bytes[..4], b"wtns", "not a wtns file");
    let mut pos = 12;
    let mut field_bytes = 0;
    let mut witness = Vec::new();
    while pos < bytes.len() {
        let id = u32_at(pos);
        let size = u64_at(pos + 4);
        pos += 12;
        match id {
            1 => field_bytes = u32_at(pos),
            2 => {
                witness = bytes[pos..pos + size]
                    .chunks(field_bytes)
                    .map(Fr::from_le_bytes_mod_order)
                    .collect();
            }
            _ => {}
        }
        pos += size;
    }
    witness
}

fn first_difference(a: &[Fr], b: &[Fr]) -> String {
    if a.len() != b.len() {
        return format!("lengths differ: {} vs {}", a.len(), b.len());
    }
    a.iter()
        .zip(b)
        .enumerate()
        .find(|(_, (x, y))| x != y)
        .map_or_else(
            || "identical".to_owned(),
            |(i, (x, y))| format!("index {i}: {} vs {}", dec(x), dec(y)),
        )
}

/// The result of a differential run over one circuit.
#[derive(Default)]
struct Outcome {
    /// Any disagreement or failure in this compiler's pipeline.
    mismatches: Vec<String>,
    /// Cases circom's witness generator refused. Not a mismatch by itself.
    circom_rejected: Vec<String>,
    /// Whether the circom reference was consulted at all.
    had_reference: bool,
}

impl Outcome {
    fn assert_clean(&self, what: &str) {
        assert!(
            self.mismatches.is_empty(),
            "{what}: {} mismatch(es):\n{}",
            self.mismatches.len(),
            self.mismatches.join("\n")
        );
    }
}

/// Compiles `src` at every opt level and, for every case, compares plain, rep3 and circom.
fn differential(name: &str, src: &str, cases: &[(String, Named)]) -> Outcome {
    let path = write_circuit(name, src);
    let mut outcome = Outcome::default();

    let programs: Vec<(OptLevel, Program)> = OPT_LEVELS
        .into_iter()
        .filter_map(|opt| match compile_at(&path, opt, &[]) {
            Ok(program) => Some((opt, program)),
            Err(e) => {
                outcome
                    .mismatches
                    .push(format!("{name} {opt:?}: does not compile: {e}"));
                None
            }
        })
        .collect();

    for (label, inputs) in cases {
        let expected = match reference(&path, inputs, None) {
            Reference::Unavailable => None,
            Reference::Rejected(why) => {
                outcome.had_reference = true;
                let why = why.lines().last().unwrap_or_default().to_owned();
                outcome
                    .circom_rejected
                    .push(format!("{name}/{label}: {why}"));
                None
            }
            Reference::Witness(w) => {
                outcome.had_reference = true;
                Some(w)
            }
        };

        for (opt, program) in &programs {
            let tag = format!("{name}/{label} {opt:?}");
            let values = flatten(program, inputs);
            let plain = match run_plain(program, &values) {
                Ok(w) => w,
                Err(e) => {
                    outcome
                        .mismatches
                        .push(format!("{tag}: compiled program is rejected by the VM: {e}"));
                    continue;
                }
            };
            match run_rep3(program, &values) {
                Ok(rep3) if rep3 == plain => {}
                Ok(rep3) => outcome.mismatches.push(format!(
                    "{tag}: plain vs rep3: {}",
                    first_difference(&plain, &rep3)
                )),
                Err(e) => outcome.mismatches.push(format!("{tag}: rep3 run failed: {e}")),
            }
            if let Some(expected) = &expected
                && *expected != plain
            {
                outcome.mismatches.push(format!(
                    "{tag}: circom vs plain: {}",
                    first_difference(expected, &plain)
                ));
            }
        }
    }
    outcome
}

fn note_reference(outcome: &Outcome, test: &str) {
    if !outcome.had_reference {
        eprintln!("{test}: AUDIT_REFWIT not set, circom comparison skipped");
    }
}

/// The low 254 bits of `v`, least significant first.
fn bits254(v: &Fr) -> Vec<Fr> {
    bits_of_bigint(&v.into_bigint())
}

fn bits_of_bigint(v: &<Fr as PrimeField>::BigInt) -> Vec<Fr> {
    v.to_bits_le()
        .into_iter()
        .take(254)
        .map(|b| Fr::from(u64::from(b)))
        .collect()
}

const HEADER: &str = r#"pragma circom 2.2.2;
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/aliascheck.circom";
include "@taceo/circom-lib/circuits/poseidon2.circom";
"#;

// ---------------------------------------------------------------------------------------------
// Privacy: the message pattern must not depend on secret values
// ---------------------------------------------------------------------------------------------

/// Per party: network rounds and `(peer, (bytes sent, bytes received))` per link.
type Traffic = Vec<(usize, Vec<(usize, (usize, usize))>)>;

fn run_counted(program: &Program, values: &[Fr]) -> Traffic {
    let shares = share_inputs(program, values);
    let networks: Vec<_> = LocalNetwork::new(3)
        .into_iter()
        .map(CountingNet::new)
        .collect();
    std::thread::scope(|scope| {
        networks
            .into_iter()
            .enumerate()
            .map(|(party, net)| {
                let shares = &shares;
                scope.spawn(move || {
                    let mut state = Rep3State::new(&net, A2BType::default()).unwrap();
                    let vm = Vm::rep3(program, &net, &mut state).unwrap();
                    let mut next = 0;
                    let inputs = program
                        .classify_inputs(values, |_| {
                            let share = shares[next][party];
                            next += 1;
                            share
                        })
                        .unwrap();
                    vm.run(&inputs).unwrap();
                    (net.rounds(), net.get_connection_stats().iter().collect())
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect()
    })
}

/// Rounds and bytes per link are a function of the program alone: three very different secret
/// input sets, three runs each, must produce identical traffic for every party.
#[test]
fn comm_pattern_independent_of_secrets() {
    let src = format!(
        "{HEADER}
template Main() {{
    signal input a;
    signal input b;
    signal input c;
    signal output out[6];
    signal z <== IsZero()(a);
    signal bits[254] <== Num2Bits(254)(b);
    AliasCheck()(bits);
    signal small[8] <== Num2Bits(8)(c);
    signal m <== a * b;
    signal m2 <== m * z;
    signal h[3] <== Poseidon2(3)([a, b, m2]);
    out[0] <== z;
    out[1] <== bits[0];
    out[2] <== small[7];
    out[3] <== m2;
    out[4] <== h[0];
    out[5] <== bits[253];
}}
component main = Main();
"
    );
    let path = write_circuit("comm_pattern", &src);
    let input_sets = [
        [Fr::ZERO, Fr::ZERO, Fr::ZERO],
        [Fr::ONE, -Fr::ONE, Fr::from(255u64)],
        [
            fr("1234567890123456789012345678901234567890"),
            pow2(253) + Fr::from(12345u64),
            Fr::from(17u64),
        ],
    ];
    for opt in OPT_LEVELS {
        let program = compile_at(&path, opt, &[]).unwrap();
        let mut baseline: Option<Traffic> = None;
        for (set, [a, b, c]) in input_sets.iter().enumerate() {
            let inputs = named(&[("a", vec![*a]), ("b", vec![*b]), ("c", vec![*c])]);
            let values = flatten(&program, &inputs);
            for repeat in 0..3 {
                let traffic = run_counted(&program, &values);
                match &baseline {
                    None => baseline = Some(traffic),
                    Some(expected) => assert_eq!(
                        &traffic, expected,
                        "{opt:?}: traffic differs for input set {set}, repeat {repeat}"
                    ),
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Gadget edge cases
// ---------------------------------------------------------------------------------------------

#[test]
fn edge_iszero_num2bits254() {
    let src = format!(
        "{HEADER}
template Main() {{
    signal input x;
    signal output z;
    signal output bits[254];
    z <== IsZero()(x);
    bits <== Num2Bits(254)(x);
}}
component main = Main();
"
    );
    let half = (-Fr::ONE) / Fr::from(2u64);
    let values = [
        ("0", Fr::ZERO),
        ("1", Fr::ONE),
        ("2", Fr::from(2u64)),
        ("p-1", -Fr::ONE),
        ("p-2", -Fr::from(2u64)),
        ("(p-1)/2", half),
        ("(p+1)/2", half + Fr::ONE),
        ("2^253", pow2(253)),
        ("2^253-1", pow2(253) - Fr::ONE),
        ("2^253+1", pow2(253) + Fr::ONE),
        ("2^128", pow2(128)),
        ("2^128-1", pow2(128) - Fr::ONE),
        ("2^64", pow2(64)),
        ("2^252", pow2(252)),
    ];
    let cases: Vec<_> = values
        .iter()
        .map(|(label, v)| ((*label).to_owned(), named(&[("x", vec![*v])])))
        .collect();
    let outcome = differential("edge_iszero_num2bits254", &src, &cases);
    note_reference(&outcome, "edge_iszero_num2bits254");
    assert!(
        outcome.circom_rejected.is_empty(),
        "{:?}",
        outcome.circom_rejected
    );
    outcome.assert_clean("edge_iszero_num2bits254");
}

/// Canonical bit strings agree with circom. For the bits of p, p+1 and 2^254-1 circom's witness
/// generator aborts on AliasCheck's constraint, while this pipeline produces a witness without any
/// error (documented in the README: constraints are not checked during witness extension). Plain
/// and rep3 must still agree with each other.
#[test]
fn edge_aliascheck() {
    let src = format!(
        "{HEADER}
template Main() {{
    signal input in[254];
    signal output o;
    AliasCheck()(in);
    o <== in[0] * in[1];
}}
component main = Main();
"
    );
    let modulus = Fr::MODULUS;
    let mut modulus_plus_one = modulus;
    modulus_plus_one.add_with_carry(&<Fr as PrimeField>::BigInt::from(1u64));
    let mut non_boolean = vec![Fr::ZERO; 254];
    non_boolean[0] = Fr::from(2u64);

    let accepted = [
        ("bits(0)", bits254(&Fr::ZERO)),
        ("bits(1)", bits254(&Fr::ONE)),
        ("bits(p-1)", bits254(&-Fr::ONE)),
        ("bits(p-2)", bits254(&-Fr::from(2u64))),
        ("non-boolean", non_boolean),
    ];
    let aliased = [
        ("bits(p)", bits_of_bigint(&modulus)),
        ("bits(p+1)", bits_of_bigint(&modulus_plus_one)),
        ("bits(2^254-1)", vec![Fr::ONE; 254]),
    ];
    let cases: Vec<_> = accepted
        .iter()
        .chain(&aliased)
        .map(|(label, bits)| ((*label).to_owned(), named(&[("in", bits.clone())])))
        .collect();
    let outcome = differential("edge_aliascheck", &src, &cases);
    note_reference(&outcome, "edge_aliascheck");
    outcome.assert_clean("edge_aliascheck");
    if outcome.had_reference {
        assert_eq!(
            outcome.circom_rejected.len(),
            aliased.len(),
            "circom must reject exactly the aliased encodings: {:?}",
            outcome.circom_rejected
        );
    }
}

/// As `edge_aliascheck`, for Num2Bits(8): in-range values agree with circom, out-of-range values
/// make circom abort while plain and rep3 silently agree on a (constraint-violating) witness.
#[test]
fn edge_num2bits_small_out_of_range() {
    let src = format!(
        "{HEADER}
template Main() {{
    signal input x;
    signal output bits[8];
    bits <== Num2Bits(8)(x);
}}
component main = Main();
"
    );
    let in_range = [("0", Fr::ZERO), ("1", Fr::ONE), ("255", Fr::from(255u64))];
    let out_of_range = [
        ("256", Fr::from(256u64)),
        ("2^253", pow2(253)),
        ("p-1", -Fr::ONE),
    ];
    let cases: Vec<_> = in_range
        .iter()
        .chain(&out_of_range)
        .map(|(label, v)| ((*label).to_owned(), named(&[("x", vec![*v])])))
        .collect();
    let outcome = differential("edge_num2bits_small", &src, &cases);
    note_reference(&outcome, "edge_num2bits_small_out_of_range");
    outcome.assert_clean("edge_num2bits_small_out_of_range");
    if outcome.had_reference {
        assert_eq!(
            outcome.circom_rejected.len(),
            out_of_range.len(),
            "circom must reject exactly the out-of-range values: {:?}",
            outcome.circom_rejected
        );
    }
}

/// Structural variety: nested subcomponents, loops, an unused input, a constant output, the widest
/// Poseidon2, IsEqual, and a public/secret mix.
#[test]
fn edge_structure() {
    let circuits = [
        (
            "structure_nested",
            format!(
                "{HEADER}
template Sq() {{
    signal input in;
    signal output out;
    out <== in * in;
}}
template Chain(n) {{
    signal input in;
    signal output out;
    component sq[n];
    signal acc[n + 1];
    acc[0] <== in;
    for (var i = 0; i < n; i++) {{
        sq[i] = Sq();
        sq[i].in <== acc[i] + i;
        acc[i + 1] <== sq[i].out;
    }}
    out <== acc[n];
}}
template Main() {{
    signal input a;
    signal input b;
    signal input unused;
    signal output o[3];
    signal x <== Chain(3)(a);
    signal y <== Chain(3)(b);
    o[0] <== x * y;
    o[1] <== 42;
    o[2] <== IsEqual()([x, y]);
}}
component main = Main();
"
            ),
            vec![
                named(&[("a", vec![fr("3")]), ("b", vec![fr("3")]), ("unused", vec![fr("9")])]),
                named(&[("a", vec![fr("0")]), ("b", vec![fr("-1")]), ("unused", vec![fr("0")])]),
            ],
        ),
        (
            "structure_poseidon8",
            format!(
                "{HEADER}
template Main() {{
    signal input in[8];
    signal output out[8];
    out <== Poseidon2(8)(in);
}}
component main = Main();
"
            ),
            vec![
                named(&[("in", (0..8u64).map(Fr::from).collect())]),
                named(&[("in", vec![-Fr::ONE; 8])]),
            ],
        ),
        (
            "structure_mixed_domains",
            format!(
                "{HEADER}
template Main() {{
    signal input p;
    signal input s[3];
    signal output o[4];
    signal zp <== IsZero()(p);
    signal zs <== IsZero()(s[0]);
    signal h[2] <== Poseidon2(2)([p, s[1]]);
    signal pb[8] <== Num2Bits(8)(p);
    signal acc[4];
    acc[0] <== 1;
    for (var i = 0; i < 3; i++) {{
        acc[i + 1] <== acc[i] * (s[i] + p);
    }}
    o[0] <== acc[3];
    o[1] <== zp + zs;
    o[2] <== h[0] * zs;
    o[3] <== h[1] + pb[7];
}}
component main {{public [p]}} = Main();
"
            ),
            vec![
                named(&[("p", vec![fr("0")]), ("s", vec![fr("0"), fr("1"), fr("2")])]),
                named(&[("p", vec![fr("200")]), ("s", vec![fr("-1"), fr("-2"), fr("7")])]),
            ],
        ),
    ];
    for (name, src, inputs) in circuits {
        let cases: Vec<_> = inputs
            .into_iter()
            .enumerate()
            .map(|(i, n)| (format!("input{i}"), n))
            .collect();
        let outcome = differential(name, &src, &cases);
        note_reference(&outcome, name);
        assert!(
            outcome.circom_rejected.is_empty(),
            "{:?}",
            outcome.circom_rejected
        );
        outcome.assert_clean(name);
    }
}

// ---------------------------------------------------------------------------------------------
// `mpc_public_inputs`
// ---------------------------------------------------------------------------------------------

/// Declassifying an input for the MPC parties must change neither the witness nor the SNARK
/// public/secret split, only the round count. An unknown name is silently ignored (audit F-05).
#[test]
fn edge_mpc_public_input() {
    let src = format!(
        "{HEADER}
template Main() {{
    signal input p;
    signal input s;
    signal input t;
    signal output o;
    signal st <== s * t;
    o <== st * (p + s);
}}
component main {{public [p]}} = Main();
"
    );
    let path = write_circuit("edge_mpc_public_input", &src);
    let inputs = named(&[("p", vec![fr("5")]), ("s", vec![fr("7")]), ("t", vec![fr("-3")])]);

    for opt in OPT_LEVELS {
        let baseline = compile_at(&path, opt, &[]).unwrap();
        let values = flatten(&baseline, &inputs);
        let expected = run_plain(&baseline, &values).unwrap();
        let baseline_rounds = baseline.statistics().multiplication_rounds;
        assert!(baseline_rounds > 0, "{opt:?}: fixture must need a round");

        let configs: [(&[&str], Option<usize>); 4] = [
            (&["s"], None),
            (&["s", "t"], Some(0)),
            (&["p"], Some(baseline_rounds)),
            (&["nonexistent"], Some(baseline_rounds)),
        ];
        for (mpc_public, rounds) in configs {
            let program = compile_at(&path, opt, mpc_public).unwrap();
            let tag = format!("{opt:?} mpc_public_inputs={mpc_public:?}");
            assert_eq!(
                program.num_public_witness(),
                baseline.num_public_witness(),
                "{tag}: the SNARK public split must not move"
            );
            let values = flatten(&program, &inputs);
            assert_eq!(run_plain(&program, &values).unwrap(), expected, "{tag}: plain");
            assert_eq!(run_rep3(&program, &values).unwrap(), expected, "{tag}: rep3");
            if let Some(rounds) = rounds {
                assert_eq!(
                    program.statistics().multiplication_rounds,
                    rounds,
                    "{tag}: multiplication rounds"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Constant folding
// ---------------------------------------------------------------------------------------------

fn const_circuit(expressions: &[&str]) -> String {
    let mut body = String::new();
    for (k, expression) in expressions.iter().enumerate() {
        writeln!(body, "    var c{k} = {expression};\n    o[{k}] <== x * c{k};").unwrap();
    }
    format!(
        "pragma circom 2.2.2;
template Main() {{
    signal input x;
    signal output o[{}];
{body}}}
component main = Main();
",
        expressions.len()
    )
}

/// Constant expressions circom folds by itself: the frontend must pass them through unchanged.
#[test]
fn const_ops_match_circom() {
    // `1 << (p-1)/2` and `1 << (p+1)/2` are left out: circom itself rejects them.
    let expressions = [
        "7 \\ 2",
        "(0 - 7) \\ 2",
        "5 ** 3",
        "2 ** 253",
        "2 ** 254",
        "1 << 253",
        "1 << 254",
        "3 << 253",
        "(0 - 1) >> 1",
        "(0 - 1) >> 253",
        "1 << (0 - 1)",
        "8 >> (0 - 1)",
        "7 & 12",
        "7 | 8",
        "7 ^ 2",
        "(0 - 1) & 255",
        "(0 - 1) | 1",
        "(0 - 1) ^ 1",
        "3 < 5",
        "(0 - 1) < 1",
        "5 >= 5",
        "(0 - 2) <= (0 - 1)",
        "1 / 3",
        "0 - 1",
    ];
    let src = const_circuit(&expressions);
    let cases = [
        ("x=1".to_owned(), named(&[("x", vec![Fr::ONE])])),
        ("x=p-1".to_owned(), named(&[("x", vec![-Fr::ONE])])),
    ];
    let outcome = differential("const_ops", &src, &cases);
    note_reference(&outcome, "const_ops_match_circom");
    assert!(
        outcome.circom_rejected.is_empty(),
        "{:?}",
        outcome.circom_rejected
    );
    outcome.assert_clean("const_ops_match_circom");
}

fn loop_circuit(lo: u32, n: u32, expression: &str) -> String {
    format!(
        "pragma circom 2.2.2;
template Main() {{
    signal input x;
    signal output o[{n}];
    for (var i = {lo}; i < {hi}; i++) {{
        var a = {expression};
        o[i - {lo}] <== x * a;
    }}
}}
component main = Main();
",
        hi = lo + n
    )
}

fn condition_circuit(lo: u32, n: u32, condition: &str) -> String {
    format!(
        "pragma circom 2.2.2;
template Main() {{
    signal input x;
    signal output o[{n}];
    for (var i = {lo}; i < {hi}; i++) {{
        if ({condition}) {{
            o[i - {lo}] <== x * 2;
        }} else {{
            o[i - {lo}] <== x * 3;
        }}
    }}
}}
component main = Main();
",
        hi = lo + n
    )
}

/// Expressions that depend on a loop variable are folded by this compiler's own
/// `frontend/fold.rs` rather than by circom. Every operator must agree with circom.
///
/// Reproduces audit F-02: fails for `shl_overflow`, `shl_neg` and `shr_neg` while `<<`/`>>`
/// folding differs from circom. Needs `AUDIT_REFWIT`.
#[test]
fn edge_loop_folds() {
    let folds = [
        ("shl_small", 0, 5, "3 << i"),
        ("shl_overflow", 250, 6, "3 << i"),
        ("shl_ge254", 254, 3, "1 << i"),
        ("shl_neg", 1, 3, "8 << (0 - i)"),
        ("shr", 0, 5, "1000 >> i"),
        ("shr_neg", 1, 3, "8 >> (0 - i)"),
        ("and", 0, 5, "(i * 7) & 12"),
        ("or", 0, 5, "(i * 7) | 12"),
        ("xor", 0, 5, "(i * 7) ^ 12"),
        ("intdiv", 1, 5, "100 \\ i"),
        ("pow", 0, 5, "3 ** i"),
        ("pow_neg", 1, 3, "2 ** (0 - i)"),
        ("div", 1, 5, "1 / i"),
        // Comparisons are only folded in conditions; circom compares signed representatives.
        ("if_lt", 0, 5, "i < 2"),
        ("if_ge", 0, 5, "i >= 3"),
        ("if_eq", 0, 5, "i == 2"),
        ("if_ne", 0, 5, "i != 2"),
        ("if_lt_signed", 0, 5, "(0 - i) < i"),
        ("if_ge_signed", 0, 5, "i - 2 >= 0"),
        ("if_le_signed", 0, 5, "(0 - i) <= (0 - 2)"),
        ("if_gt_product", 0, 5, "i * 7 > 20"),
    ];
    let cases = [("x=1".to_owned(), named(&[("x", vec![Fr::ONE])]))];
    let mut mismatches = Vec::new();
    let mut had_reference = false;
    for (name, lo, n, expression) in folds {
        let src = if name.starts_with("if_") {
            condition_circuit(lo, n, expression)
        } else {
            loop_circuit(lo, n, expression)
        };
        let outcome = differential(&format!("fold_{name}"), &src, &cases);
        had_reference |= outcome.had_reference;
        mismatches.extend(outcome.circom_rejected.iter().map(|r| format!("circom rejected {r}")));
        mismatches.extend(outcome.mismatches);
    }
    if !had_reference {
        eprintln!("edge_loop_folds: AUDIT_REFWIT not set, circom comparison skipped");
    }
    assert!(
        mismatches.is_empty(),
        "{} mismatch(es):\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}

// ---------------------------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------------------------

/// Audit F-01: `passes/mpc/wide_schedule.rs` sorts the `MulLocal` nodes of one round by
/// `(network_level, full_level)` without reordering the round's operand list, so a valid circuit
/// compiles into a program the VM rejects ("MulLocal instructions do not match the following
/// round's operand table").
///
/// Trigger: two secret x secret multiplications share a round, and the one written first also
/// depends on a public-domain gadget result, which raises its `full_level`.
#[test]
fn f01_wide_schedule_round_operand_order() {
    let src = format!(
        "{HEADER}
template Main() {{
    signal input p;
    signal input a;
    signal input b;
    signal input c;
    signal input d;
    signal output o[2];
    signal z <== IsZero()(p);
    signal late <== (a + z) * b;
    signal early <== c * d;
    o[0] <== late;
    o[1] <== early;
}}
component main {{public [p]}} = Main();
"
    );
    let cases = [
        (
            "p=0".to_owned(),
            named(&[
                ("p", vec![fr("0")]),
                ("a", vec![fr("3")]),
                ("b", vec![fr("5")]),
                ("c", vec![fr("7")]),
                ("d", vec![fr("11")]),
            ]),
        ),
        (
            "p=9".to_owned(),
            named(&[
                ("p", vec![fr("9")]),
                ("a", vec![fr("-1")]),
                ("b", vec![fr("2")]),
                ("c", vec![fr("0")]),
                ("d", vec![fr("-4")]),
            ]),
        ),
    ];
    let outcome = differential("f01_wide_schedule", &src, &cases);
    note_reference(&outcome, "f01_wide_schedule_round_operand_order");
    outcome.assert_clean("f01_wide_schedule_round_operand_order");
}

/// Audit F-02: `frontend/fold.rs` folds `<<` as `a * 2^k mod p`, without circom's 254-bit mask
/// (and without circom's direction flip for shifts above p/2, see `edge_loop_folds`).
///
/// With x = 1 circom gives `o = [2^252, 2^253, 0, 0]`; this compiler gives `2^254 mod p` and
/// `2^255 mod p` for the last two, on both drivers and without any error. The witness violates
/// the circuit's R1CS, which is checked here when `AUDIT_REFWIT` is available.
#[test]
fn f02_shift_fold_violates_r1cs() {
    let src = "pragma circom 2.2.2;
template Main() {
    signal input x;
    signal output o[4];
    for (var i = 252; i < 256; i++) {
        var a = 1 << i;
        o[i - 252] <== x * a;
    }
}
component main = Main();
";
    let path = write_circuit("f02_shl", src);
    let inputs = named(&[("x", vec![Fr::ONE])]);
    let expected_outputs = [pow2(252), pow2(253), Fr::ZERO, Fr::ZERO];

    let r1cs_path = workdir().join("f02_shl.r1cs");
    let r1cs = match reference(&path, &inputs, Some(&r1cs_path)) {
        Reference::Unavailable => {
            eprintln!("f02_shift_fold_violates_r1cs: AUDIT_REFWIT not set, R1CS check skipped");
            None
        }
        Reference::Rejected(why) => panic!("circom rejected the F-02 circuit: {why}"),
        Reference::Witness(witness) => {
            assert_eq!(&witness[1..5], &expected_outputs, "circom's own outputs");
            let file = std::fs::File::open(&r1cs_path).unwrap();
            Some(circom_types::R1CS::<Bn254>::from_reader(file).unwrap())
        }
    };

    let mut failures = Vec::new();
    for opt in OPT_LEVELS {
        let program = compile_at(&path, opt, &[]).unwrap();
        let values = flatten(&program, &inputs);
        let plain = run_plain(&program, &values).unwrap();
        let rep3 = run_rep3(&program, &values).unwrap();
        if plain != rep3 {
            failures.push(format!(
                "{opt:?}: plain vs rep3: {}",
                first_difference(&plain, &rep3)
            ));
        }
        if plain[1..5] != expected_outputs {
            failures.push(format!(
                "{opt:?}: outputs {:?}, circom gives {:?}",
                plain[1..5].iter().map(dec).collect::<Vec<_>>(),
                expected_outputs.iter().map(dec).collect::<Vec<_>>()
            ));
        }
        if let Some(r1cs) = &r1cs {
            let eval = |row: &[(usize, Fr)]| -> Fr { row.iter().map(|(w, c)| plain[*w] * c).sum() };
            let violated: Vec<usize> = r1cs
                .constraints
                .iter()
                .enumerate()
                .filter(|(_, (a, b, c))| eval(a) * eval(b) != eval(c))
                .map(|(row, _)| row)
                .collect();
            if !violated.is_empty() {
                failures.push(format!(
                    "{opt:?}: witness violates R1CS rows {violated:?} of {}",
                    r1cs.constraints.len()
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Audit F-03: `frontend/build.rs` recognizes gadgets by template name and I/O arity only. A user
/// template that happens to be called `Num2Bits` but decomposes MSB-first is silently replaced by
/// the built-in LSB-first gadget.
///
/// With a = 1 circom gives `o = [0, 0, 0, 1]`; this compiler gives `[1, 0, 0, 0]`.
#[test]
fn f03_gadget_matched_by_name_only() {
    let src = "pragma circom 2.2.2;
template Num2Bits(n) {
    signal input in;
    signal output out[n];
    var lc = 0;
    for (var i = 0; i < n; i++) {
        out[i] <-- (in >> (n - 1 - i)) & 1;
        out[i] * (out[i] - 1) === 0;
        lc += out[i] * (1 << (n - 1 - i));
    }
    lc === in;
}
template Main() {
    signal input a;
    signal output o[4];
    o <== Num2Bits(4)(a);
}
component main = Main();
";
    let cases = [
        ("a=1".to_owned(), named(&[("a", vec![fr("1")])])),
        ("a=6".to_owned(), named(&[("a", vec![fr("6")])])),
    ];
    let outcome = differential("f03_num2bits_msb_first", src, &cases);
    note_reference(&outcome, "f03_gadget_matched_by_name_only");

    let mut failures = outcome.mismatches;
    let path = write_circuit("f03_num2bits_msb_first", src);
    let expected = [Fr::ZERO, Fr::ZERO, Fr::ZERO, Fr::ONE];
    for opt in OPT_LEVELS {
        let program = compile_at(&path, opt, &[]).unwrap();
        let plain = run_plain(&program, &[Fr::ONE]).unwrap();
        if plain[1..5] != expected {
            failures.push(format!(
                "{opt:?}: a=1 gives o = {:?}, the circuit's own Num2Bits gives [0, 0, 0, 1]",
                plain[1..5].iter().map(dec).collect::<Vec<_>>()
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// ---------------------------------------------------------------------------------------------
// Fuzzer
// ---------------------------------------------------------------------------------------------

/// splitmix64: deterministic and dependency-free, so a seed reproduces a circuit exactly.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }

    fn pick<'a>(&mut self, items: &'a [String]) -> &'a str {
        &items[self.below(items.len())]
    }

    /// A field element biased towards edge values.
    fn field(&mut self) -> Fr {
        match self.below(10) {
            0 => Fr::ZERO,
            1 => Fr::ONE,
            2 => -Fr::ONE,
            3 => Fr::from(self.next() % 256),
            4 => pow2(self.next() % 254),
            5 => -Fr::from(self.next() % 256),
            _ => {
                let mut bytes = [0u8; 32];
                for chunk in bytes.chunks_mut(8) {
                    chunk.copy_from_slice(&self.next().to_le_bytes());
                }
                Fr::from_le_bytes_mod_order(&bytes)
            }
        }
    }

    /// A constant for use in circuit source.
    fn constant(&mut self) -> String {
        match self.below(6) {
            0 => "0".to_owned(),
            1 => "1".to_owned(),
            2 => dec(&-Fr::ONE),
            3 => dec(&self.field()),
            _ => (self.next() % 1000).to_string(),
        }
    }
}

/// A random straight-line circuit over public and secret inputs: linear combinations,
/// multiplications, and IsZero / IsEqual / Num2Bits(254) / Poseidon2 gadget sites, each fed by
/// arbitrary earlier signals. Returns the source and the input signal names.
fn gen_circuit(rng: &mut Rng) -> (String, Vec<String>) {
    let publics: Vec<String> = (0..rng.below(3)).map(|i| format!("p{i}")).collect();
    let secrets: Vec<String> = (0..1 + rng.below(4)).map(|i| format!("s{i}")).collect();
    let inputs: Vec<String> = publics.iter().chain(&secrets).cloned().collect();

    let mut signals = inputs.clone();
    let mut body = String::new();
    for k in 0..3 + rng.below(10) {
        let x = rng.pick(&signals).to_owned();
        let y = rng.pick(&signals).to_owned();
        let z = rng.pick(&signals).to_owned();
        match rng.below(12) {
            0 | 1 => {
                let (c1, c2, c3) = (rng.constant(), rng.constant(), rng.constant());
                writeln!(body, "    signal t{k} <== {c1} * {x} + {c2} * {y} + {c3};").unwrap();
                signals.push(format!("t{k}"));
            }
            2..=5 => {
                writeln!(body, "    signal t{k} <== {x} * {y};").unwrap();
                signals.push(format!("t{k}"));
            }
            6 => {
                let c = rng.constant();
                writeln!(body, "    signal t{k} <== ({x} + {c}) * ({y} - {z});").unwrap();
                signals.push(format!("t{k}"));
            }
            7 | 8 => {
                writeln!(body, "    signal t{k} <== IsZero()({x});").unwrap();
                signals.push(format!("t{k}"));
            }
            9 => {
                writeln!(body, "    signal t{k} <== IsEqual()([{x}, {y}]);").unwrap();
                signals.push(format!("t{k}"));
            }
            10 => {
                let (i, j) = (rng.below(254), rng.below(254));
                writeln!(body, "    signal b{k}[254] <== Num2Bits(254)({x});").unwrap();
                writeln!(body, "    signal t{k} <== b{k}[{i}] + 2 * b{k}[{j}];").unwrap();
                signals.push(format!("t{k}"));
                signals.push(format!("b{k}[{i}]"));
            }
            _ => {
                let t = 2 + rng.below(3);
                let args = [x, y, z, rng.pick(&signals).to_owned()][..t].join(", ");
                writeln!(body, "    signal h{k}[{t}] <== Poseidon2({t})([{args}]);").unwrap();
                signals.push(format!("h{k}[0]"));
                signals.push(format!("h{k}[{}]", t - 1));
            }
        }
    }

    let outputs = 1 + rng.below(3);
    for i in 0..outputs {
        let source = if i == 0 {
            signals.last().unwrap().clone()
        } else {
            rng.pick(&signals).to_owned()
        };
        writeln!(body, "    out[{i}] <== {source};").unwrap();
    }

    let declarations: String = inputs
        .iter()
        .map(|name| format!("    signal input {name};\n"))
        .collect();
    let main = if publics.is_empty() {
        "component main = Main();".to_owned()
    } else {
        format!("component main {{public [{}]}} = Main();", publics.join(", "))
    };
    let src = format!(
        "{HEADER}
template Main() {{
{declarations}    signal output out[{outputs}];
{body}}}
{main}
"
    );
    (src, inputs)
}

/// Random circuits, two random input sets each, through the full differential.
///
/// Fails while audit F-01 exists: some generated circuits hit it (1 of 40 at the default seed).
#[test]
fn fuzz_random_circuits() {
    let env = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .map_or(default, |v| v.parse().unwrap_or_else(|_| panic!("{name} must be a number")))
    };
    let cases = env("AUDIT_FUZZ_CASES", 40);
    let seed = env("AUDIT_FUZZ_SEED", 1000);

    let mut mismatches = Vec::new();
    let mut failing_circuits = 0;
    let mut had_reference = false;
    for case in 0..cases {
        let mut rng = Rng(seed.wrapping_add(case));
        let (src, inputs) = gen_circuit(&mut rng);
        let name = format!("fuzz_{seed}_{case}");
        let input_sets: Vec<_> = (0..2)
            .map(|i| {
                let values: Named = inputs
                    .iter()
                    .map(|n| (n.clone(), vec![rng.field()]))
                    .collect();
                (format!("input{i}"), values)
            })
            .collect();
        let outcome = differential(&name, &src, &input_sets);
        had_reference |= outcome.had_reference;
        let rejected = outcome
            .circom_rejected
            .iter()
            .map(|r| format!("circom rejected a generated circuit: {r}"));
        let found: Vec<String> = rejected.chain(outcome.mismatches.iter().cloned()).collect();
        if !found.is_empty() {
            failing_circuits += 1;
            mismatches.extend(found);
        }
    }
    if !had_reference {
        eprintln!("fuzz_random_circuits: AUDIT_REFWIT not set, circom comparison skipped");
    }
    assert!(
        mismatches.is_empty(),
        "{failing_circuits} of {cases} circuits fail (sources in {}):\n{}",
        workdir().display(),
        mismatches.join("\n")
    );
}

// ---------------------------------------------------------------------------------------------
// Ad-hoc reproduction
// ---------------------------------------------------------------------------------------------

/// Runs the differential on a circuit of your choice: `AUDIT_FILE=<circuit.circom>`, optionally
/// `AUDIT_INPUT=<input.json>` (default: every input is 1) and `AUDIT_DUMP=1` to print witnesses.
#[test]
fn repro_from_file() {
    let Ok(file) = std::env::var("AUDIT_FILE") else {
        return;
    };
    let src = std::fs::read_to_string(&file).unwrap();
    let path = write_circuit("repro", &src);
    let probe = OPT_LEVELS
        .into_iter()
        .find_map(|opt| compile_at(&path, opt, &[]).ok())
        .expect("the circuit compiles at no opt level");

    let inputs: Named = match std::env::var("AUDIT_INPUT") {
        Ok(input) => {
            let json: BTreeMap<String, serde_json::Value> =
                serde_json::from_str(&std::fs::read_to_string(input).unwrap()).unwrap();
            let scalar = |v: &serde_json::Value| match v {
                serde_json::Value::String(s) => fr(s),
                other => Fr::from_str(&other.to_string()).unwrap(),
            };
            fn leaves(v: &serde_json::Value, out: &mut Vec<serde_json::Value>) {
                match v {
                    serde_json::Value::Array(items) => items.iter().for_each(|i| leaves(i, out)),
                    other => out.push(other.clone()),
                }
            }
            json.iter()
                .map(|(name, value)| {
                    let mut flat = Vec::new();
                    leaves(value, &mut flat);
                    (name.clone(), flat.iter().map(scalar).collect())
                })
                .collect()
        }
        Err(_) => probe
            .input_signals()
            .iter()
            .map(|s| (s.name.clone(), vec![Fr::ONE; s.size]))
            .collect(),
    };

    if std::env::var("AUDIT_DUMP").is_ok() {
        fn show(w: &[Fr]) -> String {
            w.iter().map(dec).collect::<Vec<_>>().join(", ")
        }
        for opt in OPT_LEVELS {
            match compile_at(&path, opt, &[]) {
                Ok(program) => match run_plain(&program, &flatten(&program, &inputs)) {
                    Ok(w) => eprintln!("{opt:?} plain:  [{}]", show(&w)),
                    Err(e) => eprintln!("{opt:?} plain:  error: {e}"),
                },
                Err(e) => eprintln!("{opt:?}: does not compile: {e}"),
            }
        }
        match reference(&path, &inputs, None) {
            Reference::Witness(w) => eprintln!("circom:    [{}]", show(&w)),
            Reference::Rejected(why) => eprintln!("circom:    rejected: {why}"),
            Reference::Unavailable => eprintln!("circom:    AUDIT_REFWIT not set"),
        }
    }

    let outcome = differential("repro", &src, &[("input".to_owned(), inputs)]);
    note_reference(&outcome, "repro_from_file");
    for rejected in &outcome.circom_rejected {
        eprintln!("circom rejected {rejected}");
    }
    outcome.assert_clean("repro_from_file");
}
