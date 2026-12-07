import { abytes } from "@noble/hashes/utils.js";
import type { Cipher, StreamMode } from "../types.js";
import { xorBytes } from "../utils.js";
import { assertKalyna } from "./_guard.js";

/** Output Feedback (OFB) mode */
export const ofb = (cipher: Cipher, iv: Uint8Array): StreamMode => {
    assertKalyna(cipher);
    abytes(iv, cipher.blockSize, "iv");

    return Object.freeze({
        crypt: (msg: Uint8Array): Uint8Array<ArrayBuffer> => {
            abytes(msg, undefined, "msg");
            let buf = iv;
            const output = new Uint8Array(msg.length);
            for (let i = 0; i < msg.length; i += cipher.blockSize) {
                const enc = cipher.encrypt(buf);
                output.set(xorBytes(enc, msg.subarray(i, i + cipher.blockSize)), i);
                buf = enc;
            }

            return output;
        }
    });
}