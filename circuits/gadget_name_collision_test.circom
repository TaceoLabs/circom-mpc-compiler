pragma circom 2.2.2;

// Audit F-03: a user template that reuses a gadget name for a different body (here an MSB-first
// Num2Bits). The compiler still replaces it by the built-in LSB-first gadget - gadgets are matched
// by name, see the README - but reports the substitution with a warning, because the template is
// not defined in circomlib's `bitify.circom`.
template Num2Bits(n) {
    signal input in;
    signal output out[n];
    var lc = 0;
    for (var i = 0; i < n; i++) {
        out[i] <-- (in >> (n - 1 - i)) & 1;
        out[i] * (out[i] - 1) === 0;
        lc += out[i] * (1 << (n - 1 - i));
    }
    lc === in;
}

template Main() {
    signal input a;
    signal output o[4];
    o <== Num2Bits(4)(a);
}

component main = Main();
