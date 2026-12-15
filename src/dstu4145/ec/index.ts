import { concatBytes } from "@noble/hashes/utils.js";
import type { DSTUParameters } from "../const.js";
import { createField } from "../gf2m/index.js";
import { _decompressPoint, hexToBytesUnpadded } from "./expand.js";
import { Field } from "@noble/curves/abstract/modular.js";
import type { DSTU4145Point } from "../../types.js";

export const binaryWeierstrass = (parameters: DSTUParameters) => {
    const Fp = createField(parameters.m, parameters.ks),
        { add, mul, sqr, div, invert, isZero, eq, addTo, mulTo, sqrTo, divTo } = Fp,
        Fn = Field(parameters.order),
        b = Fp.fromBytes(hexToBytesUnpadded(parameters.b)),
        c = Fp.sqrt(b),
        aOne = parameters.a === 1;
    const pointByteLength = Fp.LENGTH * 2;

    const isValidXY = (x: Uint32Array, y: Uint32Array): boolean => {
        const x2 = sqr(x), lhs = add(sqr(y), mul(x, y));
        let rhs = add(mul(x2, x), b);
        if(aOne) rhs = add(rhs, x2);
        return eq(lhs, rhs);
    }

    const t1 = Fp.zero(), t2 = Fp.zero(), t3 = Fp.zero(), t4 = Fp.zero(), t5 = Fp.zero();

    const Madd = (X1: Uint32Array, Z1: Uint32Array, X2: Uint32Array, Z2: Uint32Array, x: Uint32Array) => {
        mulTo(t1, X1, Z2);
        mulTo(t2, Z1, X2);
        mulTo(t3, t1, t2);
        addTo(t1, t1, t2);
        sqrTo(Z1, t1);
        mulTo(X1, Z1, x);
        addTo(X1, X1, t3);
    }

    const Mdouble = (X: Uint32Array, Z: Uint32Array) => {
        sqrTo(t1, X);
        sqrTo(t2, Z);
        mulTo(t3, t2, c);
        sqrTo(t3, t3);
        sqrTo(X, t1);
        addTo(X, X, t3);
        mulTo(Z, t1, t2);
    }

    const ldDouble = (X: Uint32Array, Y: Uint32Array, Z: Uint32Array) => {
        sqrTo(t1, Z);
        sqrTo(t2, X);
        mulTo(Z, t1, t2);
        sqrTo(X, t2);
        sqrTo(t1, t1);
        mulTo(t1, t1, b);
        addTo(X, X, t1);
        sqrTo(t3, Y);
        if(aOne) addTo(t3, t3, Z);
        addTo(t3, t3, t1);
        mulTo(t3, X, t3);
        mulTo(t1, t1, Z);
        addTo(Y, t3, t1);
    }

    const ldAddMixed = (X: Uint32Array, Y: Uint32Array, Z: Uint32Array, x2: Uint32Array, y2: Uint32Array): void => {
        if(isZero(Z)) {
            X.set(x2); Y.set(y2); Z.fill(0); Z[0] = 1;
            return;
        }

        mulTo(t1, Z, x2);
        addTo(t1, t1, X);
        sqrTo(t2, Z);
        mulTo(t3, t2, y2);
        addTo(t3, t3, Y);
        if(isZero(t1)) {
            if(isZero(t3)) ldDouble(X, Y, Z);
            else Z.fill(0);
            return;
        }

        mulTo(t4, Z, t1);
        sqrTo(Z, t4);
        sqrTo(t5, t1);
        addTo(t5, t5, t3);
        mulTo(t2, t4, t5);
        sqrTo(t5, t3);
        addTo(X, t5, t2);
        if(aOne) addTo(X, X, Z);
        mulTo(t5, x2, Z);
        addTo(t5, t5, X);
        mulTo(t2, t3, t4);
        mulTo(t5, t2, t5);
        mulTo(t2, y2, Z);
        addTo(t2, t2, X);
        mulTo(t2, Z, t2);
        addTo(Y, t5, t2);
    }

    class Point implements DSTU4145Point {
        static BASE: Point;
        static ZERO = new Point(Fp.zero(), Fp.zero());

        constructor(readonly x: Uint32Array, readonly y: Uint32Array) {}

        static fromAffine(x: Uint32Array, y: Uint32Array): Point {
            if(isZero(x) && isZero(y)) return Point.ZERO;
            if(!isValidXY(x, y)) throw new Error("Assertion failed: point isn't on curve");
            return new Point(x, y);
        }

        is0(): boolean { return isZero(this.x) && isZero(this.y); }

        negate(): Point { return new Point(this.x, add(this.x, this.y)); }

        add(other: Point): Point {
            if(this.is0()) return other;
            if(other.is0()) return this;

            const x2 = Fp.zero(), y2 = Fp.zero();
            if(!eq(this.x, other.x)) {
                addTo(t1, this.y, other.y);
                addTo(t2, this.x, other.x);
                divTo(t3, t1, t2);
                sqrTo(x2, t3);
                addTo(x2, x2, t3);
                addTo(x2, x2, t2);
            } else {
                if(!eq(this.y, other.y) || isZero(other.x)) return Point.ZERO;
                divTo(t1, other.y, other.x);
                addTo(t3, other.x, t1);
                sqrTo(x2, t3);
                addTo(x2, x2, t3);
            }
            if(aOne) x2[0] ^= 1;

            addTo(t1, other.x, x2);
            mulTo(y2, t3, t1);
            addTo(y2, y2, x2);
            addTo(y2, y2, other.y);
            return new Point(x2, y2);
        }

        double(): Point { return this.add(this); }

        multiply(scalar: bigint): Point {
            if(scalar < 0n) throw new Error("Scalar must be non-negative");
            if(scalar === 0n || isZero(this.x)) return Point.ZERO;

            const X1 = this.x.slice(), Z1 = Fp.one();
            const xSqr = sqr(this.x);
            const X2 = add(sqr(xSqr), b), Z2 = xSqr.slice();

            const bits = scalar.toString(2);
            for(let i = 1; i < bits.length; i++) {
                if(bits.charCodeAt(i) === 49) {
                    Madd(X1, Z1, X2, Z2, this.x);
                    Mdouble(X2, Z2);
                } else {
                    Madd(X2, Z2, X1, Z1, this.x);
                    Mdouble(X1, Z1);
                }
            }

            if(isZero(Z1)) return Point.ZERO;
            if(isZero(Z2)) return this.negate();
            const A = add(mul(this.x, Z1), X1),
                B = add(mul(this.x, Z2), X2),
                C = mul(Z1, Z2),
                D = mul(C, this.x),
                E = invert(mul(D, Z1)),
                F = add(mul(A, B), mul(C, add(xSqr, this.y)));

            return new Point(
                mul(X1, mul(D, E)),
                add(mul(mul(A, F), E), this.y)
            );
        }

        mulAdd(a: bigint, other: Point, b: bigint): Point {
            const ab = a.toString(2), bb = b.toString(2);
            const len = Math.max(ab.length, bb.length);
            const as = ab.padStart(len, "0"), bs = bb.padStart(len, "0");
            const Z = this.add(other);

            const X = Fp.zero(), Y = Fp.zero(), Zr = Fp.zero();
            for(let i = 0; i < len; i++) {
                if(!isZero(Zr)) ldDouble(X, Y, Zr);
                const aBit = as.charCodeAt(i) === 49, bBit = bs.charCodeAt(i) === 49;
                const P = aBit ? (bBit ? Z : this) : bBit ? other : undefined;
                if(P && !P.is0()) ldAddMixed(X, Y, Zr, P.x, P.y);
            }

            if(isZero(Zr)) return Point.ZERO;
            const zi = invert(Zr);
            return new Point(mul(X, zi), mul(Y, sqr(zi)));
        }

        compress(): Uint32Array<ArrayBuffer> {
            const r = this.x.slice();
            r[0] = (r[0] & ~1) | Fp.trace(div(this.y, this.x));
            return r;
        }

        toBytes(isCompressed = false): Uint8Array<ArrayBuffer> {
            if(isCompressed) return Fp.toBytes(this.compress());
            return concatBytes(Fp.toBytes(this.x), Fp.toBytes(this.y));
        }

        static fromBytes(bytes: Uint8Array): Point {
            let p: Point;
            if(bytes.length === pointByteLength) p = Point.fromAffine(
                Fp.fromBytes(bytes.subarray(0, Fp.LENGTH)),
                Fp.fromBytes(bytes.subarray(Fp.LENGTH))
            );
            else if(bytes.length === Fp.LENGTH) {
                const { x, y } = _decompressPoint(Fp, parameters.a, b, bytes);
                p = Point.fromAffine(x, y);
            } else
                throw new Error(`Invalid bytes length. Must be ${pointByteLength} for uncompressed and ${Fp.LENGTH} for compressed`);

            if(p.is0()) throw new Error("Invalid point: point at infinity");
            return p;
        }
    }

    Point.BASE = Point.fromAffine(
        Fp.fromBytes(hexToBytesUnpadded(parameters.Gx)),
        Fp.fromBytes(hexToBytesUnpadded(parameters.Gy))
    );
    Object.freeze(Point.prototype);
    Object.freeze(Point);

    return Object.freeze({
        Fp, Fn, Point,
        MASK: (1n << BigInt(Fn.BITS - 1)) - 1n, parameters
    });
}