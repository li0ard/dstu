import { anumber, type TArg, type TRet, abytes } from "@noble/hashes/utils.js";
import type { Cipher, MACMode } from "../types.js";
import { pad } from "../padding.js";
import { xorBytes, xorBytesInPlace } from "../utils.js";
import { keySequences } from "../dstu9311/const.js";
import type { Dstu9311 } from "../dstu9311/index.js";
import { isKalyna } from "./_guard.js";

export const cmac = (cipher: Cipher, q = 16): MACMode => {
    anumber(q, "q");
    if(isKalyna(cipher)) return Object.freeze({
        compute: (msg: TArg<Uint8Array>): TRet<Uint8Array> => {
            abytes(msg, undefined, "msg");
            let data = msg;
            const zeroBlock = new Uint8Array(cipher.blockSize);
            if(data.length % cipher.blockSize !== 0) {
                data = pad(data, cipher.blockSize);
                zeroBlock[0] = 1;
            }

            const Kd = cipher.encrypt(zeroBlock);
            const c = new Uint8Array(cipher.blockSize);
            const numBlocks = data.length / cipher.blockSize;
            for (let i = 0; i < numBlocks - 1; i++) {
                const blockStart = i * cipher.blockSize;        
                c.set(cipher.encrypt(xorBytes(c, data.subarray(blockStart, blockStart + cipher.blockSize))));
            }

            const lastBlockStart = (numBlocks - 1) * cipher.blockSize;
            c.set(cipher.encrypt(xorBytes(xorBytes(c, data.subarray(lastBlockStart, lastBlockStart + cipher.blockSize)), Kd)));

            return c.slice(0, q);
        }
    });
    else return Object.freeze({
        compute: (msg: TArg<Uint8Array>): TRet<Uint8Array> => {
            abytes(msg, undefined, "msg");
            
            const feedback = new Uint8Array(cipher.blockSize),
                block = new Uint8Array(cipher.blockSize),
                half = cipher.blockSize / 2;
            
            const step = () => {
                const out = (cipher as Dstu9311).proceedBlock(block, keySequences.MAC);
                feedback.set(out.subarray(half));
                feedback.set(out.subarray(0, half), half);
            }

            const tailOffset = msg.length - (msg.length % cipher.blockSize);
            for (let i = 0; i < tailOffset; i += cipher.blockSize) {
                block.set(feedback);
                xorBytesInPlace(block, msg, i);
                step();
            }

            if (msg.length % cipher.blockSize !== 0 || msg.length === 0) {
                block.set(feedback);
                xorBytesInPlace(block.subarray(0, msg.length - tailOffset), msg, tailOffset);
                step();
            }

            return feedback.slice(0, q);
        }
    });
}