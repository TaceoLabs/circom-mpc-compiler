#!/usr/bin/env bash
# Generates the local zkeys `crates/circom-mpc-compiler-tests/tests/proving.rs` proves and
# verifies against, for each field:
#
#   kats/proving/<name>.zkey                      BN254 groth16 proving key
#   kats/proving/<name>-r1cs-info.txt             snarkjs r1cs info, for eyeballing variable counts
#   kats/proving/bls12_381/<name>.zkey            the same over BLS12-381
#   kats/proving/bls12_381/<name>-r1cs-info.txt
#
# BN254's phase-2-ready power-14 transcript is downloaded (perpetual powers of tau). There is no
# published BLS12-381 equivalent, so its power-14 transcript is a throwaway one generated locally
# with a single random contribution - fine for test keys, never for anything real. Both live in a
# unique temporary directory that is deleted on every exit; they are never cached or committed.
#
# Prerequisites:
#
#   A `circom` built from THIS CRATE'S PINNED UPSTREAM REVISION
#   (`rev = "ad44e915a12bb047b05745c2884aad9cc8326bc6"` in Cargo.toml), not whatever
#   is on PATH. This is the immutable commit for the upstream Circom 2.2.3 release:
#
#     cargo install --git https://github.com/iden3/circom \
#       --rev ad44e915a12bb047b05745c2884aad9cc8326bc6 --locked --bin circom
#
#   then point CIRCOM at the result. `snarkjs` on PATH.
#
# Usage:
#   CIRCOM=/path/to/pinned/circom [FIELDS="bn254 bls12_381"] scripts/gen-proving-artifacts.sh [circuit ...]
#
# Defaults to both fields and every circuit the proving integration test wires up. A circuit with a
# "// Compile with `--prime <prime>`" comment is only generated for that field.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIRCOM="${CIRCOM:-circom}"
read -r -a FIELDS <<< "${FIELDS:-bn254 bls12_381}"

# Every circuit the proving integration test wires up. Each is generated for every selected field
# it compiles over (see `circuit_prime`).
PROVING_CIRCUITS=(
    multiplier3 multiplier16 loop_unrolling dead_code
    multiplier2_public constants_test control_flow
    gadget_num2bits_test gadget_iszero_test
    babycheck_test gadget_poseidon2_test gadget_aliascheck_test
)

# The one `--prime` a circuit is written for, from its "// Compile with `--prime <prime>`" comment,
# or nothing when it compiles over every field.
circuit_prime() {
    sed -n 's|^// Compile with `--prime \([a-z0-9]*\)`.*|\1|p' "$ROOT/circuits/$1.circom" | head -1
}

if ! command -v "$CIRCOM" >/dev/null 2>&1; then
    echo "error: circom not found (CIRCOM=$CIRCOM). See the prerequisites in this script." >&2
    exit 1
fi
SNARKJS="${SNARKJS:-$ROOT/circuits/node_modules/.bin/snarkjs}"
if ! command -v "$SNARKJS" >/dev/null 2>&1; then
    echo "error: snarkjs not found (SNARKJS=$SNARKJS)." >&2
    exit 1
fi

echo "circom: $CIRCOM ($("$CIRCOM" --version 2>&1 | head -1))"
echo "note: this MUST be upstream Circom 2.2.3 at rev ad44e915a12bb047b05745c2884aad9cc8326bc6."

POT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/gen-proving-artifacts.XXXXXX")"
trap 'rm -rf "$POT_DIR"' EXIT

# Writes the field's phase-2-ready power-14 transcript to `$PTAU`.
powers_of_tau() {
    case "$1" in
        bn254)
            echo
            echo "=== bn254: powers of tau (perpetual powers of tau contribution 0080, 2^14) ==="
            PTAU="$POT_DIR/ppot_0080_14.ptau"
            curl --fail --location --retry 3 --output "$PTAU" \
                https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_14.ptau
            ;;
        bls12_381)
            echo
            echo "=== bls12_381: throwaway local powers of tau (2^14, one random contribution) ==="
            PTAU="$POT_DIR/bls12_381_14.ptau"
            "$SNARKJS" powersoftau new bls12381 14 "$POT_DIR/bls12_381_0.ptau"
            "$SNARKJS" powersoftau contribute "$POT_DIR/bls12_381_0.ptau" \
                "$POT_DIR/bls12_381_1.ptau" --name="test only" \
                -e="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
            "$SNARKJS" powersoftau prepare phase2 "$POT_DIR/bls12_381_1.ptau" "$PTAU"
            ;;
    esac
}

for field in "${FIELDS[@]}"; do
    case "$field" in
        bn254)
            OUT="$ROOT/kats/proving"
            PRIME=bn128
            ;;
        bls12_381)
            OUT="$ROOT/kats/proving/bls12_381"
            PRIME=bls12381
            ;;
        *)
            echo "error: unknown field $field (expected bn254 or bls12_381)" >&2
            exit 1
            ;;
    esac

    if [[ $# -gt 0 ]]; then
        SELECTED=("$@")
    else
        SELECTED=("${PROVING_CIRCUITS[@]}")
    fi
    CIRCUITS=()
    for name in "${SELECTED[@]}"; do
        prime="$(circuit_prime "$name")"
        if [[ -n $prime && $prime != "$PRIME" ]]; then
            [[ $# -gt 0 ]] && echo "skipping $name for $field: it is written for --prime $prime"
            continue
        fi
        CIRCUITS+=("$name")
    done
    if [[ ${#CIRCUITS[@]} -eq 0 ]]; then
        continue
    fi

    powers_of_tau "$field"
    mkdir -p "$OUT"
    for name in "${CIRCUITS[@]}"; do
        echo
        echo "=== $field: $name ==="
        "$CIRCOM" "$ROOT/circuits/$name.circom" -l "$ROOT/circuits/node_modules" \
            --prime "$PRIME" --r1cs --O2 -o "$OUT"
        "$SNARKJS" r1cs info "$OUT/$name.r1cs" | tee "$OUT/$name-r1cs-info.txt" >/dev/null

        "$SNARKJS" groth16 setup "$OUT/$name.r1cs" "$PTAU" "$OUT/$name.zkey"
    done
done

echo
echo "done. run: cargo test -p circom-mpc-compiler-tests --test proving"
