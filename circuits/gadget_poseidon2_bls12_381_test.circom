pragma circom 2.2.2;

// Compile with `--prime bls12381`.
include "@taceo/circom-lib/circuits/poseidon2.circom";

// Permutes `in[offset..offset + t]` into `out[offset..offset + t]` with one Poseidon2(t) site.
template Site(n, t, offset) {
    signal input in[n];
    signal output out[t];

    component p = Poseidon2Bls12381(t);
    for (var i = 0; i < t; i++) {
        p.in[i] <== in[offset + i];
    }
    out <== p.out;
}

// One Poseidon2Bls12381 site per supported width (2, 3, 4, 8, 12, 16), each permuting its own
// consecutive slice of `in` into the same slice of `out`.
template Poseidon2Sites() {
    signal input in[45];
    signal output out[45];

    signal out2[2] <== Site(45, 2, 0)(in);
    signal out3[3] <== Site(45, 3, 2)(in);
    signal out4[4] <== Site(45, 4, 5)(in);
    signal out8[8] <== Site(45, 8, 9)(in);
    signal out12[12] <== Site(45, 12, 17)(in);
    signal out16[16] <== Site(45, 16, 29)(in);
    for (var i = 0; i < 2; i++) { out[i] <== out2[i]; }
    for (var i = 0; i < 3; i++) { out[2 + i] <== out3[i]; }
    for (var i = 0; i < 4; i++) { out[5 + i] <== out4[i]; }
    for (var i = 0; i < 8; i++) { out[9 + i] <== out8[i]; }
    for (var i = 0; i < 12; i++) { out[17 + i] <== out12[i]; }
    for (var i = 0; i < 16; i++) { out[29 + i] <== out16[i]; }
}

component main = Poseidon2Sites();
