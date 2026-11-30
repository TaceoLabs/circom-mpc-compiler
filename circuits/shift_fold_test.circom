pragma circom 2.2.2;

// Audit F-02 regression: shifts whose amount depends on a loop variable are folded by this
// compiler, not by circom, and must follow circom's semantics: `<<` keeps only the low 254 bits,
// shifting by 254 or more gives 0, and a negative amount (above p/2) reverses the direction.
template ShiftFold() {
    signal input x;
    signal output shl_high[4];
    signal output shl_neg[3];
    signal output shr_neg[3];
    signal output shl_wrap[3];

    for (var i = 252; i < 256; i++) {
        shl_high[i - 252] <== x * (1 << i);
    }
    for (var i = 1; i < 4; i++) {
        shl_neg[i - 1] <== x * (8 << (0 - i));
        shr_neg[i - 1] <== x * (8 >> (0 - i));
    }
    for (var i = 1; i < 4; i++) {
        shl_wrap[i - 1] <== x * ((0 - i) << 1);
    }
}

component main = ShiftFold();
