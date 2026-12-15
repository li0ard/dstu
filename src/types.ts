import type { FHash } from "@noble/curves/utils.js";

/** Cipher core */
export type Cipher = {
    /** Block size */
    readonly blockSize: number;
    /** Key size */
    readonly keySize: number;
    /** Encrypt block */
    encrypt(plaintext: Uint8Array): Uint8Array<ArrayBuffer>;
    /** Decrypt block */
    decrypt(ciphertext: Uint8Array): Uint8Array<ArrayBuffer>;
}

export type StreamCipher = {
    /** Block size */
    readonly blockSize: number;
    /** Key size */
    readonly keySize: number;
    /** Generate keystream word */
    next_stream(): Uint8Array<ArrayBuffer>;
    /** Perform encryption/decryption */
    crypt(msg: Uint8Array): Uint8Array<ArrayBuffer>;
}

/** Block mode for {@link Cipher} */
export type BlockMode = {
    /** Encrypt plaintext */
    encrypt: (plaintext: Uint8Array) => Uint8Array<ArrayBuffer>;
    /** Decrypt ciphertext */
    decrypt: (ciphertext: Uint8Array) => Uint8Array<ArrayBuffer>;
}

/** Stream-like mode for {@link Cipher} */
export type StreamMode = {
    /** Proceed message */
    crypt: FHash;
}

/** MAC mode for {@link Cipher} */
export type MACMode = {
    /** Compute MAC */
    compute: FHash;
}

/** GMAC mode for {@link Cipher} */
export type GMACMode = {
    /** Compute MAC */
    compute: (msg: Uint8Array, aad?: Uint8Array) => Uint8Array<ArrayBuffer>;
}

/** AEAD mode for {@link Cipher} */
export type AEADMode = {
    /** Seal plaintext and AAD */
    seal: (plaintext: Uint8Array, aad?: Uint8Array) => Uint8Array<ArrayBuffer>;
    /** Open ciphertext and AAD */
    open: (ciphertext: Uint8Array, aad?: Uint8Array) => Uint8Array<ArrayBuffer>;
}

/** Key wrap mode for {@link Cipher} */
export type WrapMode = {
    /** Wrap encryption key */
    wrap: (key: Uint8Array) => Uint8Array<ArrayBuffer>;
    /** Unwrap encryption key */
    unwrap: (wrappedKey: Uint8Array) => Uint8Array<ArrayBuffer>;
}

/** Disk encryption mode for {@link Cipher} */
export type DiskMode = {
    /** Encrypt disk sector */
    encrypt: (plaintext: Uint8Array, tweak: Uint8Array) => Uint8Array<ArrayBuffer>;
    /** Decrypt disk sector */
    decrypt: (ciphertext: Uint8Array, tweak: Uint8Array) => Uint8Array<ArrayBuffer>;
}

/** Interface for elliptic-curve point instance */
export interface DSTU4145Point {
    x: Uint32Array;
    y: Uint32Array;

    /**
     * Double the point.
     * @returns Doubled point.
     */
    double(): DSTU4145Point;
    /**
     * Negate the point.
     * @returns Negated point.
     */
    negate(): DSTU4145Point;
    /**
     * Add another point from the same curve.
     * @param other - Point to add.
     * @returns Sum point.
     */
    add(other: DSTU4145Point): DSTU4145Point;

    /**
      * Multiply the point by a scalar
      * @param scalar - Scalar multiplier.
      * @returns Product point.
      */
    multiply(scalar: bigint): DSTU4145Point;

    /**
     * Check whether the point is the point at infinity.
     * @returns Whether the point is zero.
     */
    is0(): boolean;

    /**
     * Encode the point into the curve's canonical byte form.
     * @returns Encoded point bytes.
     */
    toBytes(): Uint8Array<ArrayBuffer>;

    /**
     * Double-scalar multiplication `a⋅this + b⋅other` via Strauss–Shamir.
     * Not constant-time: only for public scalars, e.g. ECDSA verification's `u1⋅G + u2⋅P`.
     * @param a - Scalar for this point.
     * @param other - Second point.
     * @param b - Scalar for the second point.
     * @returns Combined product point.
     */
    mulAdd(a: bigint, other: DSTU4145Point, b: bigint): DSTU4145Point;
}

/** Interface for elliptic-curve point constructor */
export interface DSTU4145PointCons {
    new (X: Uint32Array, Y: Uint32Array): DSTU4145Point;

    /** Canonical subgroup generator. */
    BASE: DSTU4145Point;

    /** Point at infinity. */
    ZERO: DSTU4145Point;

    /**
     * Create one point from affine coordinates.
     * @param x - Affine point X-coordinate.
     * @param y - Affine point Y-coordinate.
     * @returns Point instance.
     */
    fromAffine(x: Uint32Array, y: Uint32Array): DSTU4145Point;

    /**
     * Decode a point from the canonical byte encoding.
     * @param bytes - Encoded point bytes.
     * Implementations MUST treat `bytes` as read-only.
     * @returns Point instance.
     */
    fromBytes(bytes: Uint8Array): DSTU4145Point;
}

/** ECDSA signer */
export type ECDSA = {
    /** Elliptic-curve point constructor */
    Point: DSTU4145PointCons;
    /**
     * Computes public key for a secret key
     * @param isCompressed - Whether to return compact (default), or full key
     * @returns Public key, full when `isCompressed=false`; short when `isCompressed=true`
     */
    getPublicKey: (secretKey: Uint8Array, isCompressed?: boolean) =>Uint8Array<ArrayBuffer>;
    /** 
     * Signs a message hash with a secret key.
     * @param secretKey - Secret key bytes.
     * @param digest - Digest bytes.
     * @param rand - Optional parameter for ephemeral key
     * @returns Encoded signature bytes.
     */
    sign:(secretKey: Uint8Array, digest: Uint8Array, rand?: Uint8Array) => Uint8Array<ArrayBuffer>;
    /**
     * Verifies a signature against message hash and public key.
     * @param publicKey - Public key
     * @param digest - Digest bytes
     * @param signature - Encoded signature bytes.
     * @returns Whether the signature is valid.
     */
    verify: (publicKey: Uint8Array, digest: Uint8Array, signature: Uint8Array) => boolean;
    /**
     * Compute the shared secret point from a secret key and peer public key.
     * @param secretKeyA - Local secret key bytes.
     * @param publicKeyB - Peer public key bytes.
     * @param withCofactor - Whether to multiply result by curve cofactor? (default - `true`).
     * @returns Encoded shared point.
     */
    getSharedSecret: (secretKeyA: Uint8Array, publicKeyB: Uint8Array, withCofactor?: boolean) => Uint8Array<ArrayBuffer>;

    /**
     * Generate a secret/public key pair.
     * @param isCompressed - Whether to return compact (default), or full key
     * @returns Secret/public key pair.
     */
    keygen: (isCompressed?: boolean) => KeyPair;
}

/** Keypair */
export type KeyPair = {
    /** Secret key */
    secretKey: Uint8Array;
    /** Public key */
    publicKey: Uint8Array;
}