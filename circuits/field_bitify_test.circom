pragma circom 2.2.2;

// Compile with `--prime bls12381`: `@taceo/circom-lib`'s field-generic replacements for
// circomlib's `Num2Bits_strict` and `Sign`, which assume BN254's 254 bits.
include "@taceo/circom-lib/circuits/field_bitify.circom";

template FieldBitify() {
    signal input in;
    signal output bits[255];
    signal output sign;

    bits <== FieldNum2Bits_strict()(in);
    sign <== FieldSign()(bits);
}

component main = FieldBitify();
