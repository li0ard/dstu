import { bytesToNumberBE, concatBytes } from "@noble/curves/utils.js";
import type { DSTUParameters } from "../const.js";
import { createField } from "../gf2m/index.js";
import { _decompressPoint, hexToBytesUnpadded } from "./expand.js";

export const binaryWeierstrass = (parameters: DSTUParameters) => {
    const field = createField(parameters.m, parameters.ks),
        { add, mul, sqr, div, invert, isZero, eq, addTo, mulTo, sqrTo, divTo } = field;

    const order = bytesToNumberBE(hexToBytesUnpadded(parameters.order)),
        b = field.fromBytes(hexToBytesUnpadded(parameters.b)),
        c = field.sqrt(b),
        aOne = parameters.a === 1;
    const orderBits = order.toString(2).length,
        scalarByteLength = Math.ceil(orderBits / 8),
        pointByteLength = field.LENGTH * 2;

    const lengths = Object.freeze({
        fieldByteLength: field.LENGTH,
        pointByteLength,
        scalarByteLength,
        signatureByteLength: scalarByteLength * 2
    });

    const isValidXY = (x: Uint32Array, y: Uint32Array): boolean => {
        const x2 = sqr(x), lhs = add(sqr(y), mul(x, y));
        let rhs = add(mul(x2, x), b);
        if(aOne) rhs = add(rhs, x2);
        return eq(lhs, rhs);
    }

    const t1 = field.zero(), t2 = field.zero(), t3 = field.zero(), t4 = field.zero(), t5 = field.zero();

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

    class Point {
        static BASE: Point;
        static ZERO = new Point(field.zero(), field.zero());

        constructor(readonly x: Uint32Array, readonly y: Uint32Array) {}

        static fromAffine(x: Uint32Array, y: Uint32Array): Point {
            if(isZero(x) && isZero(y)) return Point.ZERO;
            if(!isValidXY(x, y)) throw new Error("Assertion failed: point isn't on curve");
            return new Point(x, y);
        }

        isZero(): boolean { return isZero(this.x) && isZero(this.y); }

        negate(): Point { return new Point(this.x, add(this.x, this.y)); }

        add(p: Point): Point {
            if(this.isZero()) return p;
            if(p.isZero()) return this;

            const x2 = field.zero(), y2 = field.zero();
            if(!eq(this.x, p.x)) {
                addTo(t1, this.y, p.y);
                addTo(t2, this.x, p.x);
                divTo(t3, t1, t2);
                sqrTo(x2, t3);
                addTo(x2, x2, t3);
                addTo(x2, x2, t2);
            } else {
                if(!eq(this.y, p.y) || isZero(p.x)) return Point.ZERO;
                divTo(t1, p.y, p.x);
                addTo(t3, p.x, t1);
                sqrTo(x2, t3);
                addTo(x2, x2, t3);
            }
            if(aOne) x2[0] ^= 1;

            addTo(t1, p.x, x2);
            mulTo(y2, t3, t1);
            addTo(y2, y2, x2);
            addTo(y2, y2, p.y);
            return new Point(x2, y2);
        }

        double(): Point { return this.add(this); }

        mul(f: bigint): Point {
            if(f < 0n) throw new Error("Scalar must be non-negative");
            if(f === 0n || isZero(this.x)) return Point.ZERO;

            const X1 = this.x.slice(), Z1 = field.one();
            const xSqr = sqr(this.x);
            const X2 = add(sqr(xSqr), b), Z2 = xSqr.slice();

            const bits = f.toString(2);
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

        mulAdd(k: bigint, Q: Point, l: bigint): Point {
            const kb = k.toString(2), lb = l.toString(2);
            const len = Math.max(kb.length, lb.length);
            const ks = kb.padStart(len, "0"), ls = lb.padStart(len, "0");
            const Z = this.add(Q);

            const X = field.zero(), Y = field.zero(), Zr = field.zero();
            for(let i = 0; i < len; i++) {
                if(!isZero(Zr)) ldDouble(X, Y, Zr);
                const kBit = ks.charCodeAt(i) === 49, lBit = ls.charCodeAt(i) === 49;
                const P = kBit ? (lBit ? Z : this) : lBit ? Q : undefined;
                if(P && !P.isZero()) ldAddMixed(X, Y, Zr, P.x, P.y);
            }

            if(isZero(Zr)) return Point.ZERO;
            const zi = invert(Zr);
            return new Point(mul(X, zi), mul(Y, sqr(zi)));
        }

        compress(): Uint32Array {
            const r = this.x.slice();
            r[0] = (r[0] & ~1) | field.trace(div(this.y, this.x));
            return r;
        }

        toBytes(isCompressed = false): Uint8Array<ArrayBuffer> {
            if(isCompressed) return field.toBytes(this.compress());
            return concatBytes(field.toBytes(this.x), field.toBytes(this.y));
        }

        static fromBytes(bytes: Uint8Array): Point {
            let p: Point;
            if(bytes.length === pointByteLength) p = Point.fromAffine(
                field.fromBytes(bytes.subarray(0, field.LENGTH)),
                field.fromBytes(bytes.subarray(field.LENGTH))
            );
            else if(bytes.length === field.LENGTH) {
                const { x, y } = _decompressPoint(field, parameters.a, b, bytes);
                p = Point.fromAffine(x, y);
            } else
                throw new Error(`Invalid bytes length. Must be ${pointByteLength} for uncompressed and ${field.LENGTH} for compressed`);

            if(p.isZero()) throw new Error("Invalid point: point at infinity");
            return p;
        }
    }

    Point.BASE = Point.fromAffine(
        field.fromBytes(hexToBytesUnpadded(parameters.Gx)),
        field.fromBytes(hexToBytesUnpadded(parameters.Gy))
    );

    return Object.freeze({
        Field: field, Point,
        ORDER: order,
        MASK: orderBits - 1,
        parameters, lengths
    });
}