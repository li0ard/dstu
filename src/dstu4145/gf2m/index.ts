import { invWords, modWords, mulWords, sqrWords, WORD_BITS } from "./utils.js";

/** Create `GF(2^m)` field */
export const createField = (m: number, ks: number[]) => {
    const n = Math.ceil(m / WORD_BITS),
        nInv = Math.floor(m / WORD_BITS) + 1,
        rem = m % WORD_BITS,
        topMask = rem === 0 ? 0xffffffff : 0xffffffff >>> (WORD_BITS - rem),
        byteLength = Math.ceil(m / 8);

    const polyBits = Int32Array.from([m, ...[...ks].sort((a, b) => b - a), 0]), // always set first bit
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

    const tmp = new Uint32Array(2 * n),
        iu = new Uint32Array(nInv), iv = new Uint32Array(nInv),
        ib = new Uint32Array(nInv), ic = new Uint32Array(nInv),
        qt = new Uint32Array(n),
        dq = new Uint32Array(n);

    const addTo = (d: Uint32Array, a: Uint32Array, b: Uint32Array) => {
        for(let i = 0; i < n; i++) d[i] = a[i] ^ b[i];
    }

    const mulTo = (d: Uint32Array, a: Uint32Array, b: Uint32Array) => {
        mulWords(a, b, tmp);
        modWords(tmp, polyBits);
        for(let i = 0; i < n; i++) d[i] = tmp[i];
    }

    const sqrTo = (d: Uint32Array, a: Uint32Array) => {
        sqrWords(a, tmp);
        modWords(tmp, polyBits);
        for(let i = 0; i < n; i++) d[i] = tmp[i];
    }

    const invertTo = (d: Uint32Array, a: Uint32Array) => {
        const r = invWords(a, polyWords, iu, iv, ib, ic);
        for(let i = 0; i < n; i++) d[i] = r[i];
    }

    const divTo = (d: Uint32Array, a: Uint32Array, b: Uint32Array) => {
        invertTo(dq, b);
        mulTo(d, a, dq);
    }

    const add = (a: Uint32Array, b: Uint32Array): Uint32Array<ArrayBuffer> => {
        const r = new Uint32Array(n); addTo(r, a, b); return r;
    }

    const mul = (a: Uint32Array, b: Uint32Array): Uint32Array<ArrayBuffer> => {
        const r = new Uint32Array(n); mulTo(r, a, b); return r;
    }

    const sqr = (a: Uint32Array): Uint32Array<ArrayBuffer> => {
        const r = new Uint32Array(n); sqrTo(r, a); return r;
    }

    const invert = (a: Uint32Array): Uint32Array<ArrayBuffer> => {
        const r = new Uint32Array(n); invertTo(r, a); return r;
    }

    const div = (a: Uint32Array, b: Uint32Array): Uint32Array<ArrayBuffer> => {
        const r = new Uint32Array(n); divTo(r, a, b); return r;
    }

    const sqrt = (a: Uint32Array): Uint32Array<ArrayBuffer> => {
        const r = new Uint32Array(n);
        r.set(a);
        for(let i = 0; i < m - 1; i++) sqrTo(r, r);
        return r;
    }

    let traceMask: Uint32Array | undefined;
    const getTraceMask = () => {
        if(traceMask) return traceMask;
        const e = new Uint8Array(m + 1);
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
        const ht = new Uint32Array(n);
        ht.set(x);
        for(let i = 1; i <= (m - 1) >>> 1; i++) {
            sqrTo(ht, ht);
            sqrTo(ht, ht);
            addTo(ht, ht, x);
        }
        return ht;
    }

    const solve_quad = (v: Uint32Array): Uint32Array<ArrayBuffer> => {
        const z = htrace(v);
        sqrTo(qt, z);
        addTo(qt, qt, z);
        if(eq(qt, v)) return z;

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
        addTo, mulTo, sqrTo, divTo, invertTo,
        trace, solve_quad,
        fromBytes, hashToField, toBytes, toBigInt
    });
}