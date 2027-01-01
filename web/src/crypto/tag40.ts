/**
 * Fortitude `tag40` (`ft1...` Base36) — Contract-and-Chain-Bound 40-Byte Caller Tags (FIP-4 / FIP-115 / FIP-116)
 *
 * Byte-for-bit identical to Rust `crates/fort-crypto/src/tag40.rs`:
 * - `tag40` (40 bytes) = `raw_tag[32] || checksum[8]`
 * - Zero sentinel: `[0; 40]` (`"ft1" + "0".repeat(62)`). Rejects `[0; 32] || nonzero`.
 * - Non-zero checksum: `SHA3-256("fort:tag40:v1:" || u64le(chain_id) || contract_addr[32] || raw_tag[32])[0..8]`
 *   using NIST FIPS 202 SHA3-256 (NOT Keccak-256).
 * - Base36 string: `"ft1"` + 62-char lowercase Base36 (`0-9a-z`, big-endian 320-bit uint, left-padded `'0'`) = 65 chars.
 */

import { sha3_256 } from "@noble/hashes/sha3";
import { decodeFortAddress as libDecodeFortAddress } from "libfortitude";

const te = new TextEncoder();

export const TAG40_DOMAIN_SEP = te.encode("fort:tag40:v1:");
export const TAG40_PREFIX = "ft1";
export const TAG40_BASE36_LEN = 62;
export const TAG40_STR_LEN = 65;
export const TAG40_BYTE_LEN = 40;
export const TAG40_ZERO_BYTES = new Uint8Array(TAG40_BYTE_LEN);
export const TAG40_ZERO_STR = `${TAG40_PREFIX}${"0".repeat(TAG40_BASE36_LEN)}`;

const BASE36_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz";

function resolveContractBytes(contractAddr: string | Uint8Array): Uint8Array {
  if (typeof contractAddr === "string") {
    const clean = contractAddr.trim().toLowerCase();
    if (!clean.startsWith("fort1")) {
      throw new Error("Contract address must be a valid Bech32m fort1... address.");
    }
    return libDecodeFortAddress(clean);
  }
  if (contractAddr.length !== 32) {
    throw new Error("Contract address bytes must be exactly 32 bytes.");
  }
  return contractAddr;
}

function isAllZero(bytes: Uint8Array, start = 0, end = bytes.length): boolean {
  let acc = 0;
  for (let i = start; i < end; i++) acc |= bytes[i];
  return acc === 0;
}

function ctEqual(a: Uint8Array, aOff: number, b: Uint8Array, bOff: number, len: number): boolean {
  let diff = 0;
  for (let i = 0; i < len; i++) {
    diff |= a[aOff + i] ^ b[bOff + i];
  }
  return diff === 0;
}

/** Computes the 8-byte FIPS 202 SHA3-256 contract-and-chain-bound checksum for a 32-byte `rawTag`. */
export function tag40Checksum(
  chainId: number | bigint,
  contractAddr: string | Uint8Array,
  rawTag: Uint8Array
): Uint8Array {
  if (rawTag.length !== 32) {
    throw new Error("rawTag must be exactly 32 bytes.");
  }
  const cid = BigInt(chainId);
  if (cid < 0n || cid > 0xffff_ffff_ffff_ffffn) {
    throw new Error("chainId must fit in u64.");
  }
  const contractBytes = resolveContractBytes(contractAddr);
  const preimage = new Uint8Array(14 + 8 + 32 + 32);
  preimage.set(TAG40_DOMAIN_SEP, 0);
  new DataView(preimage.buffer).setBigUint64(14, cid, true);
  preimage.set(contractBytes, 22);
  preimage.set(rawTag, 54);
  return sha3_256(preimage).slice(0, 8);
}

/** Derives canonical 40-byte `tag40` for `(rawTag, chainId, contractAddr)`. Returns `[0; 40]` for zero sentinel. */
export function deriveTag40Bytes(
  rawTag: Uint8Array,
  chainId: number | bigint,
  contractAddr: string | Uint8Array
): Uint8Array {
  if (rawTag.length !== 32) {
    throw new Error("rawTag must be exactly 32 bytes.");
  }
  if (isAllZero(rawTag)) {
    return new Uint8Array(TAG40_BYTE_LEN);
  }
  const cksum = tag40Checksum(chainId, contractAddr, rawTag);
  const out = new Uint8Array(TAG40_BYTE_LEN);
  out.set(rawTag, 0);
  out.set(cksum, 32);
  return out;
}

/** Verifies that a 40-byte `tag40` is either canonical zero `[0; 40]` or carries the valid checksum for `(chainId, contractAddr)`. */
export function verifyTag40Bytes(
  tag40: Uint8Array,
  chainId: number | bigint,
  contractAddr: string | Uint8Array
): boolean {
  if (tag40.length !== TAG40_BYTE_LEN) return false;
  if (isAllZero(tag40, 0, 32)) {
    return isAllZero(tag40, 32, 40);
  }
  try {
    const expected = tag40Checksum(chainId, contractAddr, tag40.subarray(0, 32));
    return ctEqual(tag40, 32, expected, 0, 8);
  } catch {
    return false;
  }
}

/** Strictly verifies a non-zero 40-byte `tag40` against `(chainId, contractAddr)`. */
export function verifyTag40BytesNonZero(
  tag40: Uint8Array,
  chainId: number | bigint,
  contractAddr: string | Uint8Array
): boolean {
  if (tag40.length !== TAG40_BYTE_LEN) return false;
  return !isAllZero(tag40, 0, 32) && verifyTag40Bytes(tag40, chainId, contractAddr);
}

/** Encodes 40-byte `tag40` into its canonical 65-character `"ft1" + 62-char lowercase Base36` string. */
export function encodeTag40Base36(tag40: Uint8Array): string {
  if (tag40.length !== TAG40_BYTE_LEN) {
    throw new Error("tag40 must be exactly 40 bytes.");
  }
  const buf = tag40.slice();
  const digits = new Array<string>(TAG40_BASE36_LEN);
  for (let pos = TAG40_BASE36_LEN - 1; pos >= 0; pos--) {
    let rem = 0;
    for (let i = 0; i < TAG40_BYTE_LEN; i++) {
      const acc = (rem << 8) | buf[i];
      buf[i] = Math.floor(acc / 36);
      rem = acc % 36;
    }
    digits[pos] = BASE36_ALPHABET[rem];
  }
  return `${TAG40_PREFIX}${digits.join("")}`;
}

/** Decodes `"ft1" + 62-char Base36` into 40 bytes without checking contract/chain checksum binding. */
export function decodeTag40Base36Unchecked(s: string): Uint8Array {
  const trimmed = s.trim();
  let body: string;
  if (trimmed.startsWith(TAG40_PREFIX) || trimmed.startsWith("FT1")) {
    body = trimmed.slice(3);
  } else {
    throw new Error(`tag40 must start with '${TAG40_PREFIX}' prefix.`);
  }
  if (body.length !== TAG40_BASE36_LEN) {
    throw new Error(
      `tag40 must be ${TAG40_STR_LEN} characters ('${TAG40_PREFIX}' + ${TAG40_BASE36_LEN} base36 chars), got ${trimmed.length}.`
    );
  }
  const out = new Uint8Array(TAG40_BYTE_LEN);
  for (let i = 0; i < body.length; i++) {
    const code = body.charCodeAt(i);
    let digit: number;
    if (code >= 48 && code <= 57) digit = code - 48; // 0-9
    else if (code >= 97 && code <= 122) digit = code - 97 + 10; // a-z
    else if (code >= 65 && code <= 90) digit = code - 65 + 10; // A-Z
    else throw new Error(`Invalid base36 character '${body[i]}' in tag40.`);

    let carry = digit;
    for (let j = TAG40_BYTE_LEN - 1; j >= 0; j--) {
      const acc = out[j] * 36 + carry;
      out[j] = acc & 0xff;
      carry = acc >>> 8;
    }
    if (carry !== 0) {
      throw new Error("tag40 base36 value overflows 40 bytes (320 bits).");
    }
  }
  return out;
}

/** Decodes `"ft1..."` Base36 `tag40` and verifies its 8-byte checksum against `(chainId, contractAddr)`. */
export function decodeTag40Base36(
  s: string,
  chainId: number | bigint,
  contractAddr: string | Uint8Array
): Uint8Array {
  const bytes = decodeTag40Base36Unchecked(s);
  if (!verifyTag40Bytes(bytes, chainId, contractAddr)) {
    const contractLabel = typeof contractAddr === "string" ? contractAddr.trim() : "<contract>";
    throw new Error(
      `tag40 checksum mismatch: this tag is not designated for contract ${contractLabel} on chain ${String(chainId)}.`
    );
  }
  return bytes;
}

/** Convenience helper: derives `tag40` from 32-byte `rawTag` and formats as canonical `"ft1..."` Base36. */
export function formatTag40(
  rawTag: Uint8Array,
  chainId: number | bigint,
  contractAddr: string | Uint8Array
): string {
  return encodeTag40Base36(deriveTag40Bytes(rawTag, chainId, contractAddr));
}

/** Returns true iff `s` is syntactically a valid 65-char `ft1...` Base36 encoding fitting in 320 bits. */
export function isValidTag40Format(s: string): boolean {
  try {
    decodeTag40Base36Unchecked(s);
    return true;
  } catch {
    return false;
  }
}

/** Returns true iff `s` decodes as `ft1...` (or 80-char hex `tag40`) and matches `(chainId, contractAddr)`. */
export function isValidTag40ForContract(
  input: string,
  chainId: number | bigint,
  contractAddr: string | Uint8Array,
  opts?: { allowZero?: boolean }
): boolean {
  try {
    parseFortTag40(input, chainId, contractAddr, opts);
    return true;
  } catch {
    return false;
  }
}

/**
 * Parses a Fortitude `tag40` recipient (`ft1...` 65-char Base36 primary, or 80-char hex `tag40`)
 * and strictly verifies its 8-byte contract+chain checksum against `(chainId, contractAddr)`.
 * Rejects `fort1...` Bech32m addresses, bare 64-char legacy `tag32` hex, typos, and wrong-contract/wrong-chain tags.
 */
export function parseFortTag40(
  input: string,
  chainId: number | bigint,
  contractAddr: string | Uint8Array,
  opts?: { allowZero?: boolean }
): Uint8Array {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error("Enter a valid ft1... contract tag (tag40).");
  }
  if (/^fort1/i.test(trimmed)) {
    throw new Error(
      "Raw fort1... addresses are not valid FRC-20 recipients; enter the recipient's contract-bound ft1... tag40."
    );
  }
  let bytes: Uint8Array;
  if (/^ft1/i.test(trimmed)) {
    bytes = decodeTag40Base36(trimmed, chainId, contractAddr);
  } else {
    const cleanHex = trimmed.replace(/^0x/i, "");
    if (/^[0-9a-fA-F]{64}$/.test(cleanHex)) {
      throw new Error(
        "Bare 64-char tag32 hex is not accepted in v0.9.4; enter a contract-and-chain-bound ft1... tag40 (65 chars) or 80-char hex tag40."
      );
    }
    if (!/^[0-9a-fA-F]{80}$/.test(cleanHex)) {
      throw new Error(
        "Invalid tag40: expected a 65-char ft1... Base36 tag (or 80-char hex tag40) bound to this contract and network."
      );
    }
    bytes = new Uint8Array(TAG40_BYTE_LEN);
    for (let i = 0; i < TAG40_BYTE_LEN; i++) {
      bytes[i] = parseInt(cleanHex.slice(i * 2, i * 2 + 2), 16);
    }
    if (!verifyTag40Bytes(bytes, chainId, contractAddr)) {
      const contractLabel = typeof contractAddr === "string" ? contractAddr.trim() : "<contract>";
      throw new Error(
        `tag40 checksum mismatch: this tag is not designated for contract ${contractLabel} on chain ${String(chainId)}.`
      );
    }
  }
  if (!opts?.allowZero && isAllZero(bytes, 0, 32)) {
    throw new Error("Zero tag40 sentinel cannot be used as a transfer recipient.");
  }
  return bytes;
}
