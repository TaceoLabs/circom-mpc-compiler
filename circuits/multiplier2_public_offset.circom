pragma circom 2.1.8;

// Same inputs and domains as multiplier2_public, different program: the consistency-check tests
// give it to one party to simulate a party that loaded the wrong program.
template Multiplier2Offset() {
    signal input a;
    signal input b;
    signal output c;
    c <== a*b + 1;
}

component main {public [a]} = Multiplier2Offset();
