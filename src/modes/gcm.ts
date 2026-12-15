import { abytes, anumber, concatBytes } from "@noble/hashes/utils.js";
import { gmac } from "./gmac.js";
import type { AEADMode, Cipher } from "../types.js";
import { xorBytes } from "../utils.js";
import { assertKalyna } from "./_guard.js";
import { equalBytes } from "@noble/curves/utils.js";

// CTR for GCM and CCM
export const half_ctr = (cipher: Cipher, iv: Uint8Array) => {
    abytes(iv, cipher.blockSize, "iv");
    return Object.freeze({
        crypt: (msg: Uint8Array): Uint8Array<ArrayBuffer> => {
            abytes(msg, undefined, "msg");
            const buf = cipher.encrypt(iv),
                output = new Uint8Array(msg.length),
                half_len_word = cipher.blockSize >> 1;
        
            for (let i = 0; i < msg.length; i += cipher.blockSize) {
                for (let j = 0; j < half_len_word; j++) {
                    if (++buf[j] !== 0) break;
                }
                const ct = xorBytes(cipher.encrypt(buf), msg.subarray(i, i + cipher.blockSize));
                output.set(ct, i);
            }

            return output;
        }
    });
}

/** Galois counter (GCM) mode (AEAD) */
export const gcm = (cipher: Cipher, iv: Uint8Array, q = 16): AEADMode => {
    assertKalyna(cipher);
    abytes(iv, cipher.blockSize, "iv");
    anumber(q, "q");

    const mode = half_ctr(cipher, iv);

    return Object.freeze({
        seal: (plaintext: Uint8Array, aad?: Uint8Array): Uint8Array<ArrayBuffer> => {
            abytes(plaintext, undefined, "plaintext");
            if(aad) abytes(aad, undefined, "aad");
            const enc = mode.crypt(plaintext);
            return concatBytes(enc, gmac(cipher, q).compute(enc, aad));
        },
        open: (ciphertext: Uint8Array, aad?: Uint8Array): Uint8Array<ArrayBuffer> => {
            abytes(ciphertext, undefined, "ciphertext");
            if(aad) abytes(aad, undefined, "aad");
            const enc = ciphertext.subarray(0, -q);
            const hC = gmac(cipher, q).compute(enc, aad);
            if(!equalBytes(ciphertext.subarray(-q), hC))
                throw new Error("Invalid MAC");

            return mode.crypt(enc);
        }
    });
}