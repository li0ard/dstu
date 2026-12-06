import { hexToBytes, type TArg, type TRet } from "@noble/hashes/utils.js";
import { createField } from "../gf2m/index.js";
import type { DSTUShortParameters } from "../const.js";

export const _decompressPoint = (
    field: ReturnType<typeof createField>, a: 0 | 1,
    b: Uint32Array, xBytes: Uint8Array
) => {
    const x = field.fromBytes(xBytes);
    const bit = x[0] & 1;
    x[0] &= ~1;
    if(field.trace(x) !== a) x[0] |= 1;

    const x2 = field.sqr(x), x3 = field.mul(x2, x);
    const z = field.solve_quad(field.div(field.add(a === 1 ? field.add(x3, x2) : x3, b), x2));
    if(field.trace(z) !== bit) z[0] ^= 1;

    return { x, y: field.mul(z, x) }
}

/** Uncompress point without creating full API curve */
export const expandPoint = (
    xBytes: TArg<Uint8Array>,
    params: DSTUShortParameters
): { x: TRet<Uint8Array>; y: TRet<Uint8Array> } => {
    const field = createField(params.m, params.ks);
    const { x, y } = _decompressPoint(
        field, params.a,
        field.fromBytes(hexToBytesUnpadded(params.b)), xBytes
    );

    return {
        x: field.toBytes(x) as TRet<Uint8Array>,
        y: field.toBytes(y) as TRet<Uint8Array>
    }
}

export const hexToBytesUnpadded = (hex: string) => hexToBytes(hex.length & 1 ? "0" + hex : hex);