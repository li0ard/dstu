// For test vectors

import { hexToBytes } from "@noble/hashes/utils.js";
import { Kalyna128, Kalyna128_256, Kalyna256, Kalyna256_512, Kalyna512 } from "../kalyna";
import { Dstu9311 } from "../dstu9311";
import { GOSTR_3411_94_TEST_PARAM_SET } from "../dstu9311/const";

export const alphabet = hexToBytes(
    "000102030405060708090A0B0C0D0E0F" + // 16
	"101112131415161718191A1B1C1D1E1F" + // 32
	"202122232425262728292A2B2C2D2E2F" + // 48
	"303132333435363738393A3B3C3D3E3F" + // 64
	"404142434445464748494A4B4C4D4E4F" + // 80
	"505152535455565758595A5B5C5D5E5F" + // 96
	"606162636465666768696A6B6C6D6E6F" + // 112
	"707172737475767778797A7B7C7D7E7F" + // 128
	"808182838485868788898A8B8C8D8E8F" + // 144
	"909192939495969798999A9B9C9D9E9F" + // 160
	"A0A1A2A3A4A5A6A7A8A9AAABACADAEAF" + // 176
	"B0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF" + // 192
	"C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF" + // 208
	"D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF" + // 224
	"E0E1E2E3E4E5E6E7E8E9EAEBECEDEEEF" + // 240
	"F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF" // 256
);

// Keys
export const KEY128 = alphabet.subarray(0,16);
export const KEY256 = alphabet.subarray(0,32);
export const KEY256_rev = alphabet.slice(0,32).reverse();
export const KEY512 = alphabet.subarray(0,64);

// IV's
export const IV128 = alphabet.subarray(16,32);
export const IV128_256 = alphabet.subarray(32,48);
export const IV128_256_rev = alphabet.slice(32,48).reverse();
export const IV256 = alphabet.subarray(32,64);
export const IV256_512 = alphabet.subarray(64,96);
export const IV512 = alphabet.subarray(64,128);

// Cipher instances
export const kalyna128 = new Kalyna128(KEY128);
export const kalyna128_256 = new Kalyna128_256(KEY256);
export const kalyna128_256_rev = new Kalyna128_256(KEY256_rev);
export const kalyna256 = new Kalyna256(KEY256);
export const kalyna256_512 = new Kalyna256_512(KEY512);
export const kalyna512 = new Kalyna512(KEY512);

export const getTestDstu9311 = (key: Uint8Array) => new Dstu9311(key, GOSTR_3411_94_TEST_PARAM_SET);