import { abytes, createView } from "@noble/hashes/utils.js";
import { xorBytes } from "../utils.js";
import type { Cipher, StreamMode } from "../types.js";
import { isKalyna } from "./_guard.js";

const C1 = 0x01010104, C2 = 0x01010101;

/** Counter (CTR) mode */
export const ctr = (cipher: Cipher, iv: Uint8Array): StreamMode => {
    abytes(iv, cipher.blockSize, "iv");

    const incrementCounter = (ctr: Uint8Array) => {
        abytes(ctr);
        if(isKalyna(cipher)) {
            let j = 0;
            while (j < ctr.length) if (++ctr[j++] !== 0) break;
        } else {
            const view = createView(ctr);
            view.setUint32(0, (view.getUint32(0, true) + C2) >>> 0, true);
            let s2 = view.getUint32(4, true) + C1;
            if (s2 >= 0xFFFFFFFF) s2 -= 0xFFFFFFFF;
            view.setUint32(4, s2 >>> 0, true);
        }
    }

    return Object.freeze({
        crypt: (msg: Uint8Array): Uint8Array<ArrayBuffer> => {
            abytes(msg, undefined, "msg");
            const buf = cipher.encrypt(iv),
                output = new Uint8Array(msg.length);
            for (let i = 0; i < msg.length; i += cipher.blockSize) {
                incrementCounter(buf);
                const ct = xorBytes(cipher.encrypt(buf), msg.subarray(i, i + cipher.blockSize));
                output.set(ct, i);
            }

            return output;
        }
    });
}