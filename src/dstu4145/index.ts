import { abool, abytes, concatBytes, randomBytes } from "@noble/hashes/utils.js";
import type { ECDSA, KeyPair } from "../types.js";
import { 
    DSTU_163, DSTU_167, DSTU_173, DSTU_179, DSTU_191,
    DSTU_233, DSTU_257, DSTU_307, DSTU_367, DSTU_431,
    type DSTUParameters
} from "./const.js";
import { binaryWeierstrass } from "./ec/index.js";
import { reverseBytes } from "../utils.js";

/** Create DSTU 4145-2002 signer (Big-Endian) */
export const dstu4145 = (parameters: DSTUParameters): ECDSA => {
    const curve = binaryWeierstrass(parameters),
        { Fp, Fn, Point, MASK } = curve,
        cofactor = BigInt(parameters.cofactor),
        tmp = Fp.zero();

    const checkSecretKey = (secretKey: Uint8Array): bigint => {
        const d = Fn.fromBytes(secretKey);
        if(!Fn.isValidNot0(d))
            throw new Error("Invalid private key, must be in range 1 < key < order");
        return d;
    }

    const randomScalar = (rand?: Uint8Array): bigint => {
        for(;;) {
            const e = Fn.fromBytes(rand ?? randomBytes(Fn.BYTES), true) & MASK;
            if(e !== Fn.ZERO) return e;
            if(rand) throw new Error("Invalid custom rand for presign (rand = 0)");
        }
    }

    const prepareHash = (digest: Uint8Array): Uint32Array<ArrayBuffer> => {
        const h = Fp.hashToField(digest);
        return Fp.isZero(h) ? Fp.one() : h;
    }

    const getPublicKey = (secretKey: Uint8Array, isCompressed = true): Uint8Array<ArrayBuffer> => {
        abytes(secretKey, undefined, "secretKey");
        abool(isCompressed, "isCompressed");
        return Point.BASE.multiply(checkSecretKey(secretKey)).negate().toBytes(isCompressed);
    }

    const sign = (secretKey: Uint8Array, digest: Uint8Array, rand?: Uint8Array): Uint8Array<ArrayBuffer> => {
        abytes(secretKey, undefined, "secretKey");
        abytes(digest, undefined, "digest");
        if(rand) abytes(rand, undefined, "rand");

        const d = checkSecretKey(secretKey), h = prepareHash(digest);
        for(;;) {
            const e = randomScalar(rand),
                Fe = Point.BASE.multiply(e).x;
            Fp.mulTo(tmp, h, Fe);
            const r = Fp.toBigInt(tmp) & MASK,
                s = Fn.add(e, Fn.mul(d, r)); 
            if(Fp.isZero(Fe) || Fn.is0(r) || Fn.is0(s)) {
                if(rand) throw new Error("Invalid custom rand for presign");
                continue;
            }

            return concatBytes(
                Fn.toBytes(s),
                Fn.toBytes(r)
            );
        }
    }

    const verify = (publicKey: Uint8Array, digest: Uint8Array, signature: Uint8Array): boolean => {
        abytes(publicKey, undefined, "publicKey");
        abytes(digest, undefined, "digest");
        abytes(signature, Fn.BYTES * 2, "signature");
        const Q = Point.fromBytes(publicKey);
        const s = Fn.fromBytes(signature.subarray(0, Fn.BYTES), true),
            r = Fn.fromBytes(signature.subarray(Fn.BYTES), true);
        if(!Fn.isValidNot0(s) || !Fn.isValidNot0(r))
            return false;

        const R = Point.BASE.mulAdd(s, Q, r);
        Fp.mulTo(tmp, prepareHash(digest), R.x);
        const y = Fp.toBigInt(tmp) & MASK;

        return Fn.eql(y, r);
    }

    const getSharedSecret = (secretKeyA: Uint8Array, publicKeyB: Uint8Array, withCofactor = true): Uint8Array<ArrayBuffer> => {
        abytes(secretKeyA, undefined, "secretKeyA");
        abytes(publicKeyB, undefined, "publicKeyB");
        abool(withCofactor, "withCofactor");
        const d = checkSecretKey(secretKeyA), Q = Point.fromBytes(publicKeyB);

        let R = Q.multiply(d);
        if(withCofactor) R = R.multiply(cofactor);
        if(R.is0())
            throw new Error(`Invalid parameters, shared secret is point at infinity`);

        return Fp.toBytes(R.x);
    }

    const keygen = (isCompressed = true): KeyPair => {
        abool(isCompressed, "isCompressed");
        const secretKey = Fn.toBytes(randomScalar());
        const publicKey = getPublicKey(secretKey, isCompressed);

        return { secretKey, publicKey }
    }

    return Object.freeze({
        getPublicKey,
        getSharedSecret,
        sign,
        verify,
        keygen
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