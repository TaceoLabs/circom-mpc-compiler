# Security audit: MPC parts of circom-mpc-compiler

I found no privacy leak under the semi-honest model, but three correctness bugs, all reproduced: one makes a class of valid circuits unrunnable, and two silently produce a witness that differs from circom's.

The PoCs are in `crates/circom-mpc-compiler-tests/tests/audit_poc.rs`; the circom reference-witness script is `scripts/audit-refwit.sh`. The PoC suite was rewritten after the original was lost, so a few counts below differ from the first run and are marked.

## Reproduced findings

### F-01: Wide scheduler reorders multiplications without reordering the round's operand table
- **Severity: Medium.** Valid circuits compile and then fail on every run. It fails closed: no wrong witness and no leak, and the error does not depend on inputs.
- **Location:** `crates/circom-mpc-compiler/src/passes/mpc/wide_schedule.rs:48-52`; emission in `codegen.rs:571-599`; rejection in `crates/circom-mpc-vm/src/vm.rs:288-294`.
- **Root cause:** Units are stable-sorted by `(network_level, full_level)`, so `MulLocal` nodes belonging to one round can be reordered individually. The round's input list is not reordered with them. Codegen emits `MulLocal`s in node order and the operand table in round-input order, and the VM rejects the mismatch.
- **Scenario:** A public-domain gadget result (Num2Bits, IsZero or Poseidon2 on public inputs) feeds one of two or more secret×secret multiplications in the same round. Compilation succeeds at O0, O1 and O2. Every plain and rep3 run then aborts with "MulLocal instructions do not match the following round's operand table". `Program::new` validation does not catch it.
- **Frequency:** 8 of 40 random fuzz circuits hit it with the original generator; 1 of 40 (seed 1000) with the rewritten one in this repository.
- **Suggested fix:** Reorder the round's inputs and result slots together with the sort, or give all operands of a round a common sort key. Add a compile-time assertion that `MulLocal` order equals the operand table, plus a regression test. A seven-line version of the common-key fix (below) made the fuzzer pass 250 of 250 cases originally and 150 of 150 with the rewritten suite.

  ```rust
  // wide_schedule.rs, replacing `let full = level::full_levels(graph);`
  let mut full = level::full_levels(graph);
  for node in nodes {
      if matches!(node.op, Op::Round(_)) {
          let m = node.inputs.iter().map(|v| full[v.index()]).max().unwrap_or(0);
          for v in &node.inputs { full[v.index()] = m; }
      }
  }
  ```
- **PoC:** `f01_wide_schedule_round_operand_order`.

### F-02: Compile-time folding of `<<` and `>>` differs from circom
- **Severity: Medium.** It silently produces a wrong witness with no error at witness extension. The witness violates the circuit's R1CS, so I expect the proof to be invalid rather than a forged statement — the R1CS violation was checked, proof verification of this case was not run. The trigger is narrow.
- **Location:** `crates/circom-mpc-compiler/src/frontend/fold.rs:43-66`, called from `frontend/build.rs:616-632` and `:747`.
- **Root cause:** Two differences from circom's semantics:
  - `<<` is computed as `a·2^k mod p`, without circom's 254-bit mask.
  - Neither `<<` nor `>>` implements circom's direction flip for shifts with `k > p/2` ("negative" shifts).
- **Reach:** Only expressions circom did not fold itself get here, for example ones that depend on a loop variable.
- **Scenario:** `for i in 252..256 { var a = 1 << i; o[k] <== x * a; }` with x = 1.
  - Plain and rep3 agree on `2^254 mod p` and `2^255 mod p` for the last two outputs; circom gives 0.
  - Two of three R1CS rows are violated.
  - `8 << (0-i)` and `8 >> (0-i)` are also wrong: ours gives 8, 4, 2 and 0, 0, 0; circom gives 4, 2, 1 and 16, 32, 64.
- **Suggested fix:** Port circom_algebra's `shift_l` and `shift_r` exactly: mask with `2^254−1`, flip direction for `k > p/2`, and error when `k` does not fit. Add differential tests against circom.
- **PoC:** `f02_shift_fold_violates_r1cs` and `edge_loop_folds`. The other folded operators tested (and, or, xor, integer division, pow, div, comparisons) agree with circom.

### F-03: Gadgets are recognised by template name and arity only
- **Severity: Low.** The wrong witness is silent, but it needs a circuit that reuses a reserved name with a different body. That is plausible with another Poseidon2 library or a custom Num2Bits, and the circuit is trusted in this threat model.
- **Location:** `crates/circom-mpc-compiler/src/frontend/build.rs:380-412`.
- **Root cause:** Any template named `Num2Bits`, `IsZero`, `Poseidon2` or `AliasCheck` with matching I/O arity is replaced by the built-in gadget. Its body is ignored.
- **Scenario:** A user `Num2Bits(4)` with MSB-first output and input 1 gives `[1,0,0,0]`; circom gives `[0,0,0,1]`. This happens at all optimisation levels with no warning.
- **Suggested fix:** Match on a fingerprint of the template body or its library origin, or require explicit opt-in. At minimum, emit a warning or a manifest of substituted templates.
- **PoC:** `f03_gadget_matched_by_name_only`.

### F-04: Constraints are not checked during witness extension (documented)
- **Severity: Info.** The README already lists this as not implemented; I confirmed the behaviour.
- **Location:** README "Security model"; no check exists in the VM.
- **Scenario:** `assert`, `===`, Num2Bits range and AliasCheck violations are not detected. For AliasCheck on the bits of p, p+1 or 2^254−1, and for out-of-range Num2Bits inputs, circom's witness generator aborts. Plain and rep3 both produce a witness silently and agree with each other.
- **Consequence:** Bad inputs are only caught at proof verification, if at all.
- **PoC:** `edge_aliascheck`, `edge_num2bits_small_out_of_range`.

### F-05: `--mpc-public-input` names are not validated
- **Severity: Info.** It fails safe: an unknown name leaves the signal secret.
- **Location:** `crates/circom-mpc-compiler/src/passes/mpc/domain.rs:69-87`.
- **Scenario:** A typo such as `["nonexistent"]` is silently ignored, so the user gets none of the round savings they expected and no message.
- **Suggested fix:** Reject or warn on names that match no input.
- **PoC:** `edge_mpc_public_input`.

## Suspected findings (by inspection, not reproduced)

| ID | Severity | Location | Issue |
|---|---|---|---|
| S-01 | Low | `domain.rs:69-87`, VM input loading | Each party supplies its own cleartext value for an MPC-public input. Nothing checks that the three parties agree, so a configuration mistake could give an inconsistent sharing and a wrong witness. Suggested fix: hash-compare public inputs across parties at start. |
| S-02 | Info | `gadgets/iszero.rs:112` | The fused IsZeroReveal opens `x·mask`. If the mask is 0 (probability 2^-254) it reports "zero" wrongly. The code documents this. |
| S-03 | Info | `gadgets/iszero.rs:73` | `inv_vec` aborts if its random mask is 0 (probability 2^-254). This is independent of the secret. |
| S-04 | Info | `frontend/build.rs:518` | `get_constant_value` uses unchecked `usize` arithmetic. Overflow panics in debug builds and wraps in release. |
| S-05 | Info | `crates/circom-mpc-program/src/inputs.rs:71` | `flatten_named` panics on overlapping signal names instead of returning an error. |
| S-06 | Info | `codegen.rs:910` | Unbound witness signals default to `WitnessSource::Zero`. A compiler bug that drops a binding would give a silent zero, not an error. |

## Where secrets are opened

These are all the opening points in the VM crate. I found no undeclared opening.

| Location | What is opened | Assessment |
|---|---|---|
| `vm.rs:351` (`finish_witness`) | Public witness prefix: 1, main outputs, public inputs | By design. All main outputs are public, as in circom. |
| `vm.rs:482` | `TACEO_REVEAL` gadget | Explicit declassification written in the circuit. |
| `vm.rs:507-527` → `gadgets/iszero.rs:112` | `x·mask` in fused IsZeroReveal | Reveals only whether x = 0, which is the declared reveal. |
| `gadgets/iszero.rs:73` | `(x + is_zero)·r` | Uniformly masked; the masked value is never 0. |
| `gadgets/poseidon2.rs:1158` | `x − r` | `r` comes from a one-shot pool with a monotonic consumption counter (`:1009-1092`). |
| `driver/rep3.rs:59-60` | The `open` implementation itself | Only called from the sites above. |

The VM and program crates do not log, trace or Debug-print values, and error messages carry no witness values.

## Areas reviewed with no findings

- **Message pattern:** Per-party round counts and per-link byte counts were identical across three different secret input sets, three repeats each. The circuit covered IsZero, Num2Bits(254), Num2Bits(8), AliasCheck, multiplications and Poseidon2(3).
- **Public/secret propagation:** The witness and `num_public_witness` are unchanged by `--mpc-public-input`; only the round count drops.
- **Add/Sub/Mul lowering and scheduling:** With the F-01 fix applied, 250 random circuits (150 with the rewritten suite) agree across circom, plain and rep3. Multiplication uses zero-share masking and resharing.
- **Gadget edge cases:** IsZero, Num2Bits(254), AliasCheck and Poseidon2 (t = 2, 3, 4, 8) agree with circom at O0, O1 and O2. Values tested include 0, 1, 2, p−1, p−2, (p−1)/2, 2^253 and 2^128.
- **Randomness:** The RNG is `ChaCha12Rng::from_entropy`. I found no reuse of the Poseidon2 mask pool.
- **Field handling:** `Fr` deserialisation is canonical, and constant operators other than shifts match circom.
- **Hand-off to co-groth16:** `tests/proving.rs` passes 13 of 13 (prove and verify for 12 circuits).
- **Tooling:** `cargo clippy` is clean for the workspace. `cargo test --workspace` passes except for my four PoC tests that assert the bugs; `fuzz_random_circuits` also fails on unmodified sources because of F-01.

## Assumptions

- The three parties are semi-honest and do not collude, with a trusted circuit and Program, as you specified.
- `mpc-core`, `mpc-net` and `co-groth16` at co-snarks rev `ea19700` are correct and private.
- circom at rev `ad44e91` is the reference for witness values.

## Not verified

- The internals of `mpc-core` and `co-groth16` (a2b, bit injection, `is_zero_many`, Yao). I only audited the call sites.
- The TCP, QUIC and TLS network backends. All rep3 runs used the in-process `local` backend.
- `serialize.rs` was only grepped, not read line by line.
- S-01 (inconsistent public inputs across parties) and the 2^-254 events were not reproduced.
- The fuzzer generates straight-line circuits only. Loops, subcomponents and gadgets were covered by hand-written cases.
- The F-01 fix is a tested sketch, not a reviewed patch, and has been reverted.

## Running the PoCs

Prerequisites: the pinned circom, `node`, and `pnpm -C circuits install` for the circom libraries.

```bash
AUDIT_REFWIT=$PWD/scripts/audit-refwit.sh CIRCOM=/path/to/circom cargo test --release -p circom-mpc-compiler-tests --test audit_poc
```

Knobs: `AUDIT_FUZZ_CASES` (default 40), `AUDIT_FUZZ_SEED` (default 1000), and `AUDIT_FILE` + `AUDIT_INPUT` for `repro_from_file`.

On unmodified sources, `f01_…`, `f02_…`, `f03_…`, `edge_loop_folds` and `fuzz_random_circuits` fail by design; the other eight pass. Without `AUDIT_REFWIT` the circom comparisons are skipped, so `edge_loop_folds` passes and F-02's R1CS check does not run.
