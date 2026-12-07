import { invWords, modWords, mulWords, sqrWords, WORD_BITS } from "./utils.js";

/** Create `GF(2^m)` field */
export const createField = (m: number, ks: number[]) => {
    const n = Math.ceil(m / WORD_BITS),
        nInv = Math.floor(m / WORD_BITS) + 1,
        rem = m % WORD_BITS,
        topMask = rem === 0 ? 0xffffffff : 0xffffffff >>> (WORD_BITS - rem),
        byteLength = Math.ceil(m / 8);

    const polyBits = Int32Array.from([m, ...[...ks].sort((a, b) => b - a), 0]),
        polyWords = new Uint32Array(nInv);
    for(const e of polyBits) polyWords[e >>> 5] |= 1 << (e & 31);

    const zero = (): Uint32Array<ArrayBuffer> => new Uint32Array(n);
    const one = (): Uint32Array<ArrayBuffer> => { const r = new Uint32Array(n); r[0] = 1; return r; }

    const isZero = (a: Uint32Array): boolean => {
        let r = 0;
        for(let i = 0; i < n; i++) r |= a[i];
        return r === 0;
    }

    const eq = (a: Uint32Array, b: Uint32Array): boolean => {
        let r = 0;
        for(let i = 0; i < n; i++) r |= a[i] ^ b[i];
        return r === 0;
    }

    const add = (a: Uint32Array, b: Uint32Array): Uint32Array<ArrayBuffer> => {
        const r = new Uint32Array(n);
        for(let i = 0; i < n; i++) r[i] = a[i] ^ b[i];
        return r;
    }

    const reduce = (w: Uint32Array): Uint32Array<ArrayBuffer> => modWords(w, polyBits).subarray(0, n);

    const mul = (a: Uint32Array, b: Uint32Array): Uint32Array<ArrayBuffer> => reduce(mulWords(a, b));

    const div = (a: Uint32Array, b: Uint32Array): Uint32Array<ArrayBuffer> => mul(a, invert(b));

    const sqr = (a: Uint32Array): Uint32Array<ArrayBuffer> => reduce(sqrWords(a));

    const sqrt = (a: Uint32Array): Uint32Array<ArrayBuffer> => {
        let r = a;
        for(let i = 0; i < m - 1; i++) r = sqr(r);
        return r as Uint32Array<ArrayBuffer>;
    }

    let traceMask: Uint32Array | undefined;
    const getTraceMask = () => {
        if(traceMask) return traceMask;
        const e = new Uint8Array(m + 1); // e_j = coeff of t^(m-j)
        for(const t of polyBits.subarray(1)) e[m - t] = 1;
        const p = new Uint8Array(m);
        p[0] = m & 1;
        for(let k = 1; k < m; k++) {
            let v = (k & 1) & e[k];
            for(let j = 1; j < k; j++) v ^= e[j] & p[k - j];
            p[k] = v;
        }
        const mask = new Uint32Array(n);
        for(let i = 0; i < m; i++) if(p[i]) mask[i >>> 5] |= 1 << (i & 31);

        return traceMask = mask;
    }

    const trace = (x: Uint32Array): 0 | 1 => {
        const mask = getTraceMask();
        let t = 0;
        for(let i = 0; i < n; i++) {
            let v = x[i] & mask[i];
            v ^= v >>> 16; v ^= v >>> 8; v ^= v >>> 4; v ^= v >>> 2; v ^= v >>> 1;
            t ^= v & 1;
        }
        return t as 0 | 1;
    }

    const htrace = (x: Uint32Array): Uint32Array<ArrayBuffer> => {
        let ht = x;
        for(let i = 1; i <= (m - 1) >>> 1; i++) ht = add(sqr(sqr(ht)), x);
        return ht as Uint32Array<ArrayBuffer>;
    }

    const invert = (a: Uint32Array): Uint32Array<ArrayBuffer> => {
        const words = new Uint32Array(nInv);
        words.set(a);
        return invWords(words, polyWords).subarray(0, n);
    }

    const solve_quad = (v: Uint32Array): Uint32Array<ArrayBuffer> => {
        const z = htrace(v);
        if(eq(add(sqr(z), z), v)) return z;

        throw new Error("Quadratic equation has no solution");
    }

    const hashToField = (hash: Uint8Array): Uint32Array<ArrayBuffer> => {
        const r = new Uint32Array(n);
        for(let i = 0; i < hash.length && (i >>> 2) < n; i++)
            r[i >>> 2] |= hash[hash.length - 1 - i] << ((i & 3) * 8);
        r[n - 1] &= topMask;

        return r;
    }

    const fromBytes = (bytes: Uint8Array): Uint32Array<ArrayBuffer> => {
        const r = new Uint32Array(n);
        for(let i = 0; i < bytes.length; i++) {
            const v = bytes[bytes.length - 1 - i], w = i >>> 2;
            if(w < n) r[w] |= v << ((i & 3) * 8);
            else if(v) throw new Error("Invalid field element: out of range");
        }
        if(r[n - 1] & ~topMask) throw new Error("Invalid field element: out of range");

        return r;
    }

    const toBytes = (a: Uint32Array, length = byteLength): Uint8Array<ArrayBuffer> => {
        const out = new Uint8Array(length);
        for(let i = 0; i < length; i++) out[length - 1 - i] = a[i >>> 2] >>> ((i & 3) * 8);
        return out;
    }

    const toBigInt = (a: Uint32Array): bigint => {
        let r = 0n;
        for(let i = n - 1; i >= 0; i--) r = (r << 32n) | BigInt(a[i]);
        return r;
    }

    return Object.freeze({
        LENGTH: byteLength, WORDS: n,
        zero, one, isZero, eq, add,
        mul, sqr, div, invert, sqrt,
        trace, solve_quad,
        fromBytes, hashToField, toBytes, toBigInt
    });
}