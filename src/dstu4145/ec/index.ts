import { bytesToNumberBE, concatBytes } from "@noble/curves/utils.js";
import type { DSTUParameters } from "../const.js";
import { createField } from "../gf2m/index.js";
import { _decompressPoint, hexToBytesUnpadded } from "./expand.js";

export const binaryWeierstrass = (parameters: DSTUParameters) => {
    const field = createField(parameters.m, parameters.ks),
        { add, mul, sqr, div, invert, isZero, eq } = field;

    const order = bytesToNumberBE(hexToBytesUnpadded(parameters.order)),
        b = field.fromBytes(hexToBytesUnpadded(parameters.b)),
        c = field.sqrt(b);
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
        if(parameters.a === 1) rhs = add(rhs, x2);
        return eq(lhs, rhs);
    }

    const Madd = (X1: Uint32Array, Z1: Uint32Array, X2: Uint32Array, Z2: Uint32Array, x: Uint32Array): [Uint32Array<ArrayBuffer>, Uint32Array<ArrayBuffer>] => {
        const A = mul(X1, Z2), B = mul(Z1, X2), T = mul(A, B);
        const Znew = sqr(add(A, B));
        return [add(mul(Znew, x), T), Znew];
    }

    const Mdouble = (X: Uint32Array, Z: Uint32Array): [Uint32Array<ArrayBuffer>, Uint32Array<ArrayBuffer>] => {
        const X2 = sqr(X), Z2 = sqr(Z), T = sqr(mul(Z2, c));
        return [add(sqr(X2), T), mul(X2, Z2)];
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

            let lbd: Uint32Array, x2: Uint32Array;
            if(!eq(this.x, p.x)) {
                lbd = div(add(this.y, p.y), add(this.x, p.x));
                x2 = add(add(sqr(lbd), lbd), add(this.x, p.x));
            } else {
                if(!eq(this.y, p.y) || isZero(p.x)) return Point.ZERO;
                lbd = add(p.x, div(p.y, p.x));
                x2 = add(sqr(lbd), lbd);
            }
            if(parameters.a === 1) x2[0] ^= 1;

            const y2 = add(add(mul(lbd, add(p.x, x2)), x2), p.y);
            return new Point(x2, y2);
        }

        double(): Point { return this.add(this); }

        mul(f: bigint): Point {
            if(f < 0n) throw new Error("Scalar must be non-negative");
            if(f === 0n || isZero(this.x)) return Point.ZERO;

            let X1 = this.x, Z1 = field.one();
            const xSqr = sqr(this.x);
            let X2 = add(sqr(xSqr), b), Z2 = xSqr;

            const bits = f.toString(2);
            for(let i = 1; i < bits.length; i++) {
                if(bits.charCodeAt(i) === 49) {
                    [X1, Z1] = Madd(X1, Z1, X2, Z2, this.x);
                    [X2, Z2] = Mdouble(X2, Z2);
                } else {
                    [X2, Z2] = Madd(X2, Z2, X1, Z1, this.x);
                    [X1, Z1] = Mdouble(X1, Z1);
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

            let R = Point.ZERO;
            for(let i = 0; i < len; i++) {
                R = R.double();
                const kBit = ks.charCodeAt(i) === 49, lBit = ls.charCodeAt(i) === 49;
                if(kBit) R = R.add(lBit ? Z : this);
                else if(lBit) R = R.add(Q);
            }
            return R;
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