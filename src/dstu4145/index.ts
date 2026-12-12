import { abool, abytes, bytesToNumberBE, concatBytes, numberToBytesBE, randomBytes } from "@noble/curves/utils.js";
import type { ECDSA, KeyPair } from "../types.js";
import { 
    DSTU_163, DSTU_167, DSTU_173, DSTU_179, DSTU_191,
    DSTU_233, DSTU_257, DSTU_307, DSTU_367, DSTU_431,
    type DSTUParameters
} from "./const.js";
import { binaryWeierstrass } from "./ec/index.js";
import { mod } from "@noble/curves/abstract/modular.js";
import { reverseBytes } from "../utils.js";

/** Create DSTU 4145-2002 signer (Big-Endian) */
export const dstu4145 = (parameters: DSTUParameters): ECDSA => {
    const curve = binaryWeierstrass(parameters),
        { Field, Point, ORDER, MASK, lengths } = curve,
        maskBits = (1n << BigInt(MASK)) - 1n,
        cofactor = BigInt(parameters.cofactor),
        tmp = Field.zero();

    const checkSecretKey = (secretKey: Uint8Array): bigint => {
        const d = bytesToNumberBE(secretKey);
        if(d === 0n || d >= ORDER)
            throw new Error("Invalid private key, must be in range 1 < key < order");
        return d;
    }

    const randomScalar = (rand?: Uint8Array): bigint => {
        for(;;) {
            const e = bytesToNumberBE(rand ?? randomBytes(lengths.scalarByteLength)) & maskBits;
            if(e !== 0n) return e;
            if(rand) throw new Error("Invalid custom rand for presign (rand = 0)");
        }
    }

    const prepareHash = (digest: Uint8Array): Uint32Array<ArrayBuffer> => {
        const h = Field.hashToField(digest);
        return Field.isZero(h) ? Field.one() : h;
    }

    const getPublicKey = (secretKey: Uint8Array, isCompressed = true): Uint8Array<ArrayBuffer> => {
        abytes(secretKey, undefined, "secretKey");
        abool(isCompressed, "isCompressed");
        return Point.BASE.mul(checkSecretKey(secretKey)).negate().toBytes(isCompressed);
    }

    const sign = (secretKey: Uint8Array, digest: Uint8Array, rand?: Uint8Array): Uint8Array<ArrayBuffer> => {
        abytes(secretKey, undefined, "secretKey");
        abytes(digest, undefined, "digest");
        if(rand) abytes(rand, undefined, "rand");

        const d = checkSecretKey(secretKey), h = prepareHash(digest);
        for(;;) {
            const e = randomScalar(rand);
            const Fe = Point.BASE.mul(e).x;
            Field.mulTo(tmp, h, Fe);
            const r = Field.toBigInt(tmp) & maskBits;
            const s = mod(e + d * r, ORDER);
            if(Field.isZero(Fe) || r === 0n || s === 0n) {
                if(rand) throw new Error("Invalid custom rand for presign");
                continue;
            }

            return concatBytes(
                numberToBytesBE(s, lengths.scalarByteLength),
                numberToBytesBE(r, lengths.scalarByteLength)
            );
        }
    }

    const verify = (publicKey: Uint8Array, digest: Uint8Array, signature: Uint8Array): boolean => {
        abytes(publicKey, undefined, "publicKey");
        abytes(digest, undefined, "digest");
        abytes(signature, lengths.signatureByteLength, "signature");
        const Q = Point.fromBytes(publicKey);
        const s = bytesToNumberBE(signature.subarray(0, lengths.scalarByteLength)),
            r = bytesToNumberBE(signature.subarray(lengths.scalarByteLength));
        if(s === 0n || s >= ORDER || r === 0n || r >= ORDER)
            return false;

        const R = Point.BASE.mulAdd(s, Q, r);
        Field.mulTo(tmp, prepareHash(digest), R.x);
        const y = Field.toBigInt(tmp) & maskBits;

        return y === r;
    }

    const getSharedSecret = (secretKeyA: Uint8Array, publicKeyB: Uint8Array, withCofactor = true): Uint8Array<ArrayBuffer> => {
        abytes(secretKeyA, undefined, "secretKeyA");
        abytes(publicKeyB, undefined, "publicKeyB");
        abool(withCofactor, "withCofactor");
        const d = checkSecretKey(secretKeyA), Q = Point.fromBytes(publicKeyB);

        let R = Q.mul(d);
        if(withCofactor) R = R.mul(cofactor);
        if(R.isZero())
            throw new Error(`Invalid parameters, shared secret is point at infinity`);

        return Field.toBytes(R.x, lengths.fieldByteLength);
    }

    const keygen = (isCompressed = true): KeyPair => {
        abool(isCompressed, "isCompressed");
        const secretKey = numberToBytesBE(randomScalar(), lengths.scalarByteLength);
        const publicKey = getPublicKey(secretKey, isCompressed);

        return { secretKey, publicKey }
    }

    return Object.freeze({
        getPublicKey,
        getSharedSecret,
        sign,
        verify,
        keygen,
        lengths
    });
}

/** 
 * Create DSTU 4145-2002 signer (Little-Endian)
 * 
 * **NOTE:** Parameters MUST be in Big-Endian
 */
export const dstu4145_le = (parameters: DSTUParameters): ECDSA => {
    const signer = dstu4145(parameters);

    const getPublicKey = (secretKey: Uint8Array, isCompressed = true): Uint8Array<ArrayBuffer> => reverseBytes(
        signer.getPublicKey(reverseBytes(secretKey), isCompressed)
    );

    const sign = (secretKey: Uint8Array, digest: Uint8Array, rand?: Uint8Array): Uint8Array<ArrayBuffer> => reverseBytes(signer.sign(
        reverseBytes(secretKey),
        reverseBytes(digest),
        rand ? reverseBytes(rand) : undefined
    ));

    const verify = (publicKey: Uint8Array, digest: Uint8Array, signature: Uint8Array): boolean => signer.verify(
        reverseBytes(publicKey),
        reverseBytes(digest),
        reverseBytes(signature)
    );

    const getSharedSecret = (secretKeyA: Uint8Array, publicKeyB: Uint8Array, withCofactor = true): Uint8Array<ArrayBuffer> => reverseBytes(signer.getSharedSecret(
        reverseBytes(secretKeyA), reverseBytes(publicKeyB), withCofactor
    ));

    const keygen = (isCompressed = true): KeyPair => {
        const { secretKey, publicKey } = signer.keygen(isCompressed);

        return {
            secretKey: reverseBytes(secretKey),
            publicKey: reverseBytes(publicKey)
        }
    }

    return Object.freeze({
        getPublicKey,
        getSharedSecret,
        sign,
        verify,
        keygen,
        lengths: signer.lengths
    });
}

export { expandPoint } from "./ec/expand.js";

/** DSTU 4145-2002 163 bit curve */
export const dstu163: ECDSA = /* @__PURE__ */ dstu4145(DSTU_163);
/** DSTU 4145-2002 167 bit curve */
export const dstu167: ECDSA = /* @__PURE__ */ dstu4145(DSTU_167);
/** DSTU 4145-2002 173 bit curve */
export const dstu173: ECDSA = /* @__PURE__ */ dstu4145(DSTU_173);
/** DSTU 4145-2002 179 bit curve */
export const dstu179: ECDSA = /* @__PURE__ */ dstu4145(DSTU_179);
/** DSTU 4145-2002 191 bit curve */
export const dstu191: ECDSA = /* @__PURE__ */ dstu4145(DSTU_191);
/** DSTU 4145-2002 233 bit curve */
export const dstu233: ECDSA = /* @__PURE__ */ dstu4145(DSTU_233);
/** DSTU 4145-2002 257 bit curve */
export const dstu257: ECDSA = /* @__PURE__ */ dstu4145(DSTU_257);
/** DSTU 4145-2002 257 bit curve (LE) */
export const dstu257_le: ECDSA = /* @__PURE__ */ dstu4145_le(DSTU_257);
/** DSTU 4145-2002 307 bit curve */
export const dstu307: ECDSA = /* @__PURE__ */ dstu4145(DSTU_307);
/** DSTU 4145-2002 367 bit curve */
export const dstu367: ECDSA = /* @__PURE__ */ dstu4145(DSTU_367);
/** DSTU 4145-2002 431 bit curve */
export const dstu431: ECDSA = /* @__PURE__ */ dstu4145(DSTU_431);
/** DSTU 4145-2002 431 bit curve (LE) */
export const dstu431_le: ECDSA = /* @__PURE__ */ dstu4145_le(DSTU_431);