pragma circom 2.2.2;

// A template named `Poseidon2` whose signal layout differs from `@taceo/circom-lib` 0.10.0's - as
// with an older library version. The compiler still matches it by name, so it must reject the
// layout with a compile error rather than build a gadget site with the wrong number of result
// slots.
template Poseidon2(t) {
    signal input in[t];
    signal output out[t];
    out <== in;
}

template Main() {
    signal input a[3];
    signal output o[3];
    o <== Poseidon2(3)(a);
}

component main = Main();
