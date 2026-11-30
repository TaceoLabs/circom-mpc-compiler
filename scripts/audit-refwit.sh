#!/usr/bin/env bash
# Reference witness generator for `crates/circom-mpc-compiler-tests/tests/audit_poc.rs`.
#
# Compiles a circuit with upstream circom and runs circom's own wasm witness generator on one
# input, so the audit tests can compare this compiler's witness against circom's.
#
# Usage:
#   scripts/audit-refwit.sh <circuit.circom> <input.json> <out.wtns> [<out.r1cs>]
#
# Exits non-zero (with circom's message on stderr) when circom rejects the circuit or its witness
# generator aborts, e.g. on a failed `assert` or `===`.
#
# Prerequisites: the pinned circom (see scripts/gen-proving-artifacts.sh) and `node`.
#   CIRCOM  path to the circom binary              (default: circom on PATH)
#   LIBS    circom include directory               (default: <repo>/circuits/node_modules)
#
# Point the tests at it with:
#   AUDIT_REFWIT=$PWD/scripts/audit-refwit.sh cargo test -p circom-mpc-compiler-tests --test audit_poc

set -euo pipefail

if [[ $# -lt 3 ]]; then
    echo "usage: $0 <circuit.circom> <input.json> <out.wtns> [<out.r1cs>]" >&2
    exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIRCOM="${CIRCOM:-circom}"
LIBS="${LIBS:-$ROOT/circuits/node_modules}"
CIRCUIT="$1"
INPUT="$2"
OUT_WTNS="$3"
OUT_R1CS="${4:-}"

NAME="$(basename "$CIRCUIT" .circom)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/audit-refwit.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

"$CIRCOM" "$CIRCUIT" -l "$LIBS" --wasm --r1cs --O2 -o "$WORK" >"$WORK/circom.log" 2>&1 || {
    cat "$WORK/circom.log" >&2
    exit 1
}
node "$WORK/${NAME}_js/generate_witness.js" "$WORK/${NAME}_js/$NAME.wasm" "$INPUT" "$WORK/out.wtns" \
    >"$WORK/witness.log" 2>&1 || {
    cat "$WORK/witness.log" >&2
    exit 1
}
cp "$WORK/out.wtns" "$OUT_WTNS"
if [[ -n "$OUT_R1CS" ]]; then
    cp "$WORK/$NAME.r1cs" "$OUT_R1CS"
fi
