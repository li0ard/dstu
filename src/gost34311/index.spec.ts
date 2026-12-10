import { describe, test, expect } from "bun:test";
import { gost3431195, gost3431195Hmac } from "./index";
import { hexToBytes } from "@noble/hashes/utils.js";

const performTest = (
    input: Uint8Array,
    expected: Uint8Array<ArrayBuffer>
) => expect(gost3431195(input)).toStrictEqual(expected);

const seq = (n: number) => {
    const b = new Uint8Array(n);
    for(let i = 0; i < n; i++) b[i] = i & 0xFF;
    return b;
}

describe("[CORE] GOST 34.311-95", () => {
    test("#1", () => performTest(
        new Uint8Array(256).fill(0xff),
        hexToBytes(`8df69d0619119294accb7bb73fad2daf46383058aba12b3e718cb27dc14ae94d`)
    ));

    // From Bouncy Castle #2 - #7
    test("#2", () => performTest(
        Uint8Array.of(),
        hexToBytes(`5df74e647fed52c1e941b26d546b8c689112f207eb8542965fdd9cd3083e5282`)
    ));

    test("#3", () => performTest(
        seq(31),
        hexToBytes(`695e4c73aa9d4884c3b9c74c8b77d0239e84e8bce0a9117ee6368144cf388cf9`)
    ));

    test("#4", () => performTest(
        seq(32),
        hexToBytes(`811cb06a8ee423182d9cc9d281f783908f4cfbaf47a68be8415d3499674a3063`)
    ));

    test("#5", () => performTest(
        seq(33),
        hexToBytes(`1b2968cb9d37a2108fec6ac9f8feba278dac9cd2a11e6a4746a5b2c076714f69`)
    ));

    test("#6", () => performTest(
        seq(64),
        hexToBytes(`c03ee3bc611ae3acb822664325b3ec6e6278ddc93c9bcd7e757813d0e31fe281`)
    ));

    test("#7", () => performTest(
        seq(1000),
        hexToBytes(`306e602094d5685caf0e0802fbcf27213f96df6816da615c572b47544b9f1394`)
    ));
});

describe("[HMAC] GOST 34.311-95", () => {
    test("#1", () => expect(gost3431195Hmac(
        hexToBytes("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"),
        hexToBytes("8888888899999999AAAAAAAABBBBBBBBCCCCCCCCDDDDDDDDEEEEEEEEFFFFFFFF"),
    )).toStrictEqual(hexToBytes("679142781455AC14C7EA384D6F81D967B7AFFBCF39EB9F9E2B2569D43C7AD8B7")));
});