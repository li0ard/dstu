import { abytes, anumber, type TArg, type TRet } from "@noble/hashes/utils.js";
import type { Cipher, GMACMode } from "../types.js";
import { gf2mMultiply } from "../gf/index.js";
import { assertKalyna } from "./_guard.js";

const xorLen = (buf: Uint8Array, offset: number, bytes: number) => {
    let v = bytes * 8;
    for (let i = 0; i < 8; i++) {
        buf[offset + i] ^= v % 256;
        v = Math.floor(v / 256);
    }
}

/** Galois Message Authentication Code (GMAC) mode */
export const gmac = (cipher: Cipher, q = 16): GMACMode => {
    assertKalyna(cipher);
    anumber(q, "q");
    const hblock = cipher.blockSize >> 1;
    const H = cipher.encrypt(new Uint8Array(cipher.blockSize));

    return Object.freeze({
        compute: (msg: TArg<Uint8Array>, aad: TArg<Uint8Array> = new Uint8Array()): TRet<Uint8Array> => {
            abytes(msg, undefined, "msg");
            abytes(aad, undefined, "aad");

            const B = new Uint8Array(cipher.blockSize);
            const updateMac = (input: TArg<Uint8Array>) => {
                for (let i = 0; i < input.length; i += cipher.blockSize) {
                    const n = Math.min(cipher.blockSize, input.length - i);
                    for (let j = 0; j < n; j++) B[j] ^= input[i + j];
                    if (n < cipher.blockSize) B[n] ^= 0x80;
                    B.set(gf2mMultiply(cipher.blockSize, B, H));
                }
            }
            updateMac(aad);
            updateMac(msg);

            xorLen(B, 0, aad.length);
            xorLen(B, hblock, msg.length);

            return cipher.encrypt(B).slice(0, q);
        }
    });
}