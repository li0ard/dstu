export const SQR_PRECOMP = /* @__PURE__ */ (() => {
    const out = new Uint16Array(256);
    for (let b = 0; b < 256; b++) {
        let res = 0;
        for (let bit = 0; bit < 8; bit++)
            if ((b >> bit) & 1) res |= 1 << (2 * bit);
        out[b] = res;
    }

    return out;
})();

export const WORD_BITS = 32;

const wBitLen = (words: Uint32Array): number => {
    let nz = words.length - 1;
    while(nz >= 0 && words[nz] === 0) nz--;
    if(nz < 0) return 0;

    let x = words[nz], r = 1, t;
    if((t = x >>> 16) !== 0) { x = t; r += 16; }
    if((t = x >> 8) !== 0) { x = t; r += 8; }
    if((t = x >> 4) !== 0) { x = t; r += 4; }
    if((t = x >> 2) !== 0) { x = t; r += 2; }
    if((t = x >> 1) !== 0) { x = t; r += 1; }

    return nz * WORD_BITS + r;
}

const TAB = /* @__PURE__ */ new Int32Array(8);
const mul_1x1 = (offset: number, a: number, b: number, dst: Uint32Array) => {
    const a1 = a & 0x3fffffff,
        a2 = a1 << 1,
        a4 = a2 << 1;
    TAB[1] = a1; TAB[2] = a2; TAB[3] = a1 ^ a2; TAB[4] = a4;
    TAB[5] = a1 ^ a4; TAB[6] = a2 ^ a4; TAB[7] = a1 ^ a2 ^ a4;

    let s = TAB[b & 7], l = s;
    s = TAB[(b >>> 3) & 7];
    l ^= s << 3;
    let h = s >>> 29;
    s = TAB[(b >>> 6) & 7];
    l ^= s << 6;
    h ^= s >>> 26;
    s = TAB[(b >>> 9) & 7];
    l ^= s << 9;
    h ^= s >>> 23;
    s = TAB[(b >>> 12) & 7];
    l ^= s << 12;
    h ^= s >>> 20;
    s = TAB[(b >>> 15) & 7];
    l ^= s << 15;
    h ^= s >>> 17;
    s = TAB[(b >>> 18) & 7];
    l ^= s << 18;
    h ^= s >>> 14;
    s = TAB[(b >>> 21) & 7];
    l ^= s << 21;
    h ^= s >>> 11;
    s = TAB[(b >>> 24) & 7];
    l ^= s << 24;
    h ^= s >>> 8;
    s = TAB[(b >>> 27) & 7];
    l ^= s << 27;
    h ^= s >>> 5;
    s = TAB[b >>> 30];
    l ^= s << 30;
    h ^= s >>> 2;

    const t2b = a >>> 30;
    if(t2b & 1) {
        l ^= b << 30;
        h ^= b >>> 2;
    }
    if(t2b & 2) {
        l ^= b << 31;
        h ^= b >>> 1;
    }

    dst[offset + 1] = h;
    dst[offset] = l;
}

const mul_2x2 = (a1: number, a0: number, b1: number, b0: number, dst: Uint32Array) => {
    mul_1x1(2, a1, b1, dst);
    mul_1x1(0, a0, b0, dst);
    mul_1x1(4, a0 ^ a1, b0 ^ b1, dst);

    dst[2] ^= dst[5] ^ dst[1] ^ dst[3];
    dst[1] = dst[3] ^ dst[2] ^ dst[0] ^ dst[4] ^ dst[5];
    dst[4] = 0;
    dst[5] = 0;
}

export const mulWords = (a: Uint32Array, b: Uint32Array): Uint32Array<ArrayBuffer> => {
    const out = new Uint32Array(a.length + b.length),
        x22 = new Uint32Array(6);

    for(let j = 0; j < b.length; j += 2) {
        const y0 = b[j],
            y1 = j + 1 === b.length ? 0 : b[j + 1];
        if(y0 === 0 && y1 === 0) continue;

        for(let i = 0; i < a.length; i += 2) {
            const x0 = a[i],
                x1 = i + 1 === a.length ? 0 : a[i + 1];
            if(x0 === 0 && x1 === 0) continue;

            mul_2x2(x1, x0, y1, y0, x22);
            out[j + i] ^= x22[0];
            out[j + i + 1] ^= x22[1];
            out[j + i + 2] ^= x22[2];
            out[j + i + 3] ^= x22[3];
        }
    }

    return out;
}

export const sqrWords = (xw: Uint32Array): Uint32Array<ArrayBuffer> => {
    const out = new Uint32Array(xw.length * 2);
    for(let j = 0; j < xw.length; j++) {
        const w = xw[j];
        if(w === 0) continue;

        const b0 = w & 0xff,
            b1 = (w >>> 8) & 0xff,
            b2 = (w >>> 16) & 0xff,
            b3 = (w >>> 24) & 0xff;
        out[2 * j] = SQR_PRECOMP[b0] | (SQR_PRECOMP[b1] << 16);
        out[2 * j + 1] = SQR_PRECOMP[b2] | (SQR_PRECOMP[b3] << 16);
    }
    return out;
}

export const modWords = (a: Uint32Array, poly: Int32Array): Uint32Array<ArrayBuffer> => {
    const dN = Math.floor(poly[0] / WORD_BITS),
        len = Math.max(a.length, dN + 1),
        res = new Uint32Array(len);
    res.set(a);

    let j = len - 1;
    while(j > dN) {
        const zz = res[j];
        if(zz === 0) {
            j--;
            continue;
        }
        res[j] = 0;

        for(let k = 1; poly[k]; k++) {
            let n = poly[0] - poly[k];
            const d0 = n % WORD_BITS;
            n = Math.floor(n / WORD_BITS);
            res[j - n] ^= zz >>> d0;
            if(d0) res[j - n - 1] ^= zz << (WORD_BITS - d0);
        }

        const d0m = poly[0] % WORD_BITS;
        res[j - dN] ^= zz >>> d0m;
        if(d0m) res[j - dN - 1] ^= zz << (WORD_BITS - d0m);
    }

    while(j === dN) {
        const d0 = poly[0] % WORD_BITS, zz = res[dN] >>> d0;
        if(zz === 0) break;
        const d1 = WORD_BITS - d0;

        res[dN] = d0 ? (res[dN] << d1) >>> d1 : 0;
        res[0] ^= zz;

        for(let k = 1; poly[k]; k++) {
            const n = Math.floor(poly[k] / WORD_BITS),
                dd0 = poly[k] % WORD_BITS,
                dd1 = WORD_BITS - dd0;
            res[n] ^= zz << dd0;
            const carry = zz >>> dd1;
            if(dd0 && carry) res[n + 1] ^= carry;
        }
    }

    return res;
}

export const invWords = (a: Uint32Array, poly: Uint32Array): Uint32Array<ArrayBuffer> => {
    const len = a.length;
    let uu = new Uint32Array(len),
        vv = new Uint32Array(len),
        bb = new Uint32Array(len),
        cc = new Uint32Array(len);

    bb[0] = 1;
    uu.set(a);
    vv.set(poly);

    let ubits = wBitLen(uu), vbits = wBitLen(vv);
    if(ubits === 0) throw new Error("Element is 0, there's no inverse");

    let iter = 100000;
    while(true) {
        if(--iter <= 0) throw new Error("Failed to converge");

        while(ubits && !(uu[0] & 1)) {
            let u0 = uu[0], b0 = bb[0];
            const mask = (b0 & 1) ? 0xffffffff : 0;
            b0 ^= poly[0] & mask;

            let idx = 0;
            for(; idx < len - 1; idx++) {
                const u1 = uu[idx + 1];
                uu[idx] = (u0 >>> 1) | (u1 << 31);
                u0 = u1;

                const b1 = bb[idx + 1] ^ (poly[idx + 1] & mask);
                bb[idx] = (b0 >>> 1) | (b1 << 31);
                b0 = b1;
            }

            uu[idx] = u0 >>> 1;
            bb[idx] = b0 >>> 1;
            ubits--;
        }

        if(ubits <= 32 && uu[0] === 1) break;
        if(ubits < vbits) {
            let t = ubits;
            ubits = vbits;
            vbits = t;
            let tw = uu;
            uu = vv;
            vv = tw;
            tw = bb;
            bb = cc;
            cc = tw;
        }

        for(let idx = 0; idx < len; idx++) {
            uu[idx] ^= vv[idx];
            bb[idx] ^= cc[idx];
        }

        if(ubits === vbits) ubits = wBitLen(uu);
    }

    return bb;
}