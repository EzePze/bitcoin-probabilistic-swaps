pragma circom 2.0.2;

include "ecdsa.circom";
include "sha256/sha256.circom";

template HtlcDlogLinkV1(n, k) {
    signal input w[k];
    signal input x[k];
    signal input y[k];
    signal input h[k];

    var secp_order[4] = [
        13822214165235122497,
        13451932020343611451,
        18446744073709551614,
        18446744073709551615
    ];

    var zero[4] = [0, 0, 0, 0];

    component nonzero = BigLessThan(n, k);
    component below_order = BigLessThan(n, k);

    for (var i = 0; i < k; i++) {
        nonzero.a[i] <== zero[i];
        nonzero.b[i] <== w[i];
        below_order.a[i] <== w[i];
        below_order.b[i] <== secp_order[i];
    }

    nonzero.out === 1;
    below_order.out === 1;

    component pub = ECDSAPrivToPub(n, k);
    for (var i = 0; i < k; i++) {
        pub.privkey[i] <== w[i];
    }
    for (var i = 0; i < k; i++) {
        pub.pubkey[0][i] === x[i];
        pub.pubkey[1][i] === y[i];
    }

    component w_bits[k];
    for (var i = 0; i < k; i++) {
        w_bits[i] = Num2Bits(n);
        w_bits[i].in <== w[i];
    }

    component sha = Sha256(256);
    for (var i = 0; i < 256; i++) {
        var limb = 3 - (i \ 64);
        var bit = 63 - (i % 64);
        sha.in[i] <== w_bits[limb].out[bit];
    }

    component h_bits[k];
    for (var i = 0; i < k; i++) {
        h_bits[i] = Num2Bits(n);
        h_bits[i].in <== h[i];
    }

    for (var i = 0; i < 256; i++) {
        var limb = 3 - (i \ 64);
        var bit = 63 - (i % 64);
        sha.out[i] === h_bits[limb].out[bit];
    }
}

component main {public [x, y, h]} = HtlcDlogLinkV1(64, 4);
