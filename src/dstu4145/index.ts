import { abool, abytes, bytesToNumberBE, concatBytes, numberToBytesBE, randomBytes, type TArg, type TRet } from "@noble/curves/utils.js";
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
        cofactor = BigInt(parameters.cofactor);

    const checkSecretKey = (secretKey: TArg<Uint8Array>): bigint => {
        const d = bytesToNumberBE(secretKey);
        if(d === 0n || d >= ORDER)
            throw new Error("Invalid private key, must be in range 1 < key < order");
        return d;
    }

    const randomScalar = (rand?: TArg<Uint8Array>): bigint => {
        for(;;) {
            const e = bytesToNumberBE(rand ?? randomBytes(lengths.scalarByteLength)) & maskBits;
            if(e !== 0n) return e;
            if(rand) throw new Error("Invalid custom rand for presign (rand = 0)");
        }
    }

    const prepareHash = (digest: TArg<Uint8Array>): Uint32Array => {
        const h = Field.hashToField(digest);
        return Field.isZero(h) ? Field.one() : h;
    }

    const getPublicKey = (secretKey: TArg<Uint8Array>, isCompressed = true): TRet<Uint8Array> => {
        abytes(secretKey, undefined, "secretKey");
        abool(isCompressed, "isCompressed");
        return Point.BASE.mul(checkSecretKey(secretKey)).negate().toBytes(isCompressed);
    }

    const sign = (
        secretKey: TArg<Uint8Array>,
        digest: TArg<Uint8Array>,
        rand?: TArg<Uint8Array>
    ): TRet<Uint8Array> => {
        abytes(secretKey, undefined, "secretKey");
        abytes(digest, undefined, "digest");
        if(rand) abytes(rand, undefined, "rand");

        const d = checkSecretKey(secretKey), h = prepareHash(digest);
        for(;;) {
            const e = randomScalar(rand);
            const Fe = Point.BASE.mul(e).x;
            const r = Field.toBigInt(Field.mul(h, Fe)) & maskBits;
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

    const verify = (
        publicKey: TArg<Uint8Array>,
        digest: TArg<Uint8Array>,
        signature: TArg<Uint8Array>
    ): boolean => {
        abytes(publicKey, undefined, "publicKey");
        abytes(digest, undefined, "digest");
        abytes(signature, lengths.signatureByteLength, "signature");
        const Q = Point.fromBytes(publicKey);
        const s = bytesToNumberBE(signature.subarray(0, lengths.scalarByteLength)),
            r = bytesToNumberBE(signature.subarray(lengths.scalarByteLength));
        if(s === 0n || s >= ORDER || r === 0n || r >= ORDER)
            return false;

        const R = Point.BASE.mulAdd(s, Q, r);
        const y = Field.toBigInt(Field.mul(prepareHash(digest), R.x)) & maskBits;

        return y === r;
    }

    const getSharedSecret = (
        secretKeyA: TArg<Uint8Array>,
        publicKeyB: TArg<Uint8Array>,
        withCofactor = true
    ): TRet<Uint8Array> => {
        abytes(secretKeyA, undefined, "secretKeyA");
        abytes(publicKeyB, undefined, "publicKeyB");
        abool(withCofactor, "withCofactor");
        const d = checkSecretKey(secretKeyA), Q = Point.fromBytes(publicKeyB);

        let R = Q.mul(d);
        if(withCofactor) R = R.mul(cofactor);
        if(R.isZero())
            throw new Error(`Invalid parameters, shared secret is point at infinity`);

        return Field.toBytes(R.x, lengths.fieldByteLength) as TRet<Uint8Array>;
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

    const getPublicKey = (secretKey: TArg<Uint8Array>, isCompressed = true): TRet<Uint8Array> => reverseBytes(
        signer.getPublicKey(reverseBytes(secretKey), isCompressed)
    );

    const sign = (
        secretKey: TArg<Uint8Array>,
        digest: TArg<Uint8Array>,
        rand?: TArg<Uint8Array>
    ): TRet<Uint8Array> => reverseBytes(signer.sign(
        reverseBytes(secretKey),
        reverseBytes(digest),
        rand ? reverseBytes(rand) : undefined
    ));

    const verify = (
        publicKey: TArg<Uint8Array>,
        digest: TArg<Uint8Array>,
        signature: TArg<Uint8Array>
    ): boolean => signer.verify(
        reverseBytes(publicKey),
        reverseBytes(digest),
        reverseBytes(signature)
    );

    const getSharedSecret = (
        secretKeyA: TArg<Uint8Array>,
        publicKeyB: TArg<Uint8Array>,
        withCofactor = true
    ): TRet<Uint8Array> => reverseBytes(signer.getSharedSecret(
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

export * from "./const.js";
export { expandPoint } from "./ec/expand.js";

/** DSTU 4145-2002 163 bit curve */
export const dstu163 = /* @__PURE__ */ dstu4145(DSTU_163);
/** DSTU 4145-2002 167 bit curve */
export const dstu167 = /* @__PURE__ */ dstu4145(DSTU_167);
/** DSTU 4145-2002 173 bit curve */
export const dstu173 = /* @__PURE__ */ dstu4145(DSTU_173);
/** DSTU 4145-2002 179 bit curve */
export const dstu179 = /* @__PURE__ */ dstu4145(DSTU_179);
/** DSTU 4145-2002 191 bit curve */
export const dstu191 = /* @__PURE__ */ dstu4145(DSTU_191);
/** DSTU 4145-2002 233 bit curve */
export const dstu233 = /* @__PURE__ */ dstu4145(DSTU_233);
/** DSTU 4145-2002 257 bit curve */
export const dstu257 = /* @__PURE__ */ dstu4145(DSTU_257);
/** DSTU 4145-2002 257 bit curve (LE) */
export const dstu257_le = /* @__PURE__ */ dstu4145_le(DSTU_257);
/** DSTU 4145-2002 307 bit curve */
export const dstu307 = /* @__PURE__ */ dstu4145(DSTU_307);
/** DSTU 4145-2002 367 bit curve */
export const dstu367 = /* @__PURE__ */ dstu4145(DSTU_367);
/** DSTU 4145-2002 431 bit curve */
export const dstu431 = /* @__PURE__ */ dstu4145(DSTU_431);
/** DSTU 4145-2002 431 bit curve (LE) */
export const dstu431_le = /* @__PURE__ */ dstu4145_le(DSTU_431);