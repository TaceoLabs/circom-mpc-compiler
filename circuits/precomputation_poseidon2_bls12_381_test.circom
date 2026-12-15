pragma circom 2.2.2;

// Compile with `--prime bls12381`.
include "@taceo/circom-lib/circuits/precomputations.circom";

component main = TACEO_PRECOMPUTATION_Poseidon2Bls12381(3);
