pragma circom 2.2.2;

// Compile with `--prime bls12381`. `gadget_poseidon2_test` over BLS12-381: the same inputs,
// outputs and single Poseidon2(3) site, so both draw the same Poseidon2 mask budget.
include "@taceo/circom-lib/circuits/poseidon2.circom";

template Poseidon2Site(T) {
    signal input in[T];
    signal output out[T];

    out <== Poseidon2Bls12381(T)(in);
}

component main = Poseidon2Site(3);
