pragma circom 2.2.2;

include "@taceo/circom-lib/circuits/poseidon2.circom";

// `gadget_poseidon2_test`'s inputs and outputs, but with two chained Poseidon2(3) sites, so it
// draws twice the Poseidon2 masks.
template Poseidon2Twice(T) {
    signal input in[T];
    signal output out[T];

    out <== Poseidon2(T)(Poseidon2(T)(in));
}

component main = Poseidon2Twice(3);
