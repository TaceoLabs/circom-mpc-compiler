pragma circom 2.2.2;

include "circomlib/circuits/comparators.circom";

// Audit F-01 regression: `late` depends on a public gadget result, `early` does not, and both
// products share one reshare round. `wide_schedule` moves `early`'s MulLocal ahead of `late`'s;
// the round's operand table must move with it or the VM rejects the program on every run.
//
// The trigger depends on node order, which depends on template naming: keep the main template
// called `Main`, otherwise the fixture no longer reproduces the bug on unfixed sources.
template Main() {
    signal input p;
    signal input a;
    signal input b;
    signal input c;
    signal input d;
    signal output o[2];

    signal z <== IsZero()(p);
    signal late <== (a + z) * b;
    signal early <== c * d;
    o[0] <== late;
    o[1] <== early;
}

component main {public [p]} = Main();
