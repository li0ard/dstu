import type { FHash } from "@noble/curves/utils.js";
import type { BlockMode, Cipher } from "../types.js";
import { abytesAligned } from "../utils.js";

/** Electronic Codebook (ECB) mode */
export const ecb = (cipher: Cipher): BlockMode => {
    const encrypter = cipher.encrypt.bind(cipher);
    const decrypter = cipher.decrypt.bind(cipher);

    const core = (crypter: FHash, data: Uint8Array): Uint8Array<ArrayBuffer> => {
        abytesAligned(data, cipher.blockSize, "data");
        const output = new Uint8Array(data.length);
        for(let i = 0; i < data.length; i += cipher.blockSize)
            output.set(crypter(data.subarray(i, i + cipher.blockSize)), i);

        return output;
    }

    return Object.freeze({
        encrypt: (plaintext: Uint8Array): Uint8Array<ArrayBuffer> => core(encrypter, plaintext),
        decrypt: (ciphertext: Uint8Array): Uint8Array<ArrayBuffer> => core(decrypter, ciphertext),
    });
}