/**
 * Honeypot — Native Post-Quantum Fortitude (FORT) Cryptography & Transaction Signing
 *
 * Bit-for-bit compatible with `libfortitude` & Fortitude v0.5.1 Testnet (`chain_id = 4314`, KoalaBear + Poseidon2):
 * - NIST FIPS 204 ML-DSA-65 signing with domain context `fort:sig:v1`
 * - NIST FIPS 203 ML-KEM-768 shielded viewing key
 * - Bech32m `fort1...` 32-byte addresses (`SHA3-256("fort:addr:v1:" || pubkey)`)
 * - Sender-bound v3 Public Transaction hashing (`fort:tx:body:v3:`)
 * - Canonical FRC-20 (`FIP-4` SHA3-256 4-byte selectors) encoding & holder tag resolution
 */

import { sha3_256, shake256 } from "@noble/hashes/sha3";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import { ml_kem768 } from "@noble/post-quantum/ml-kem";
import { getMessage } from "@noble/post-quantum/utils";
import { bech32m } from "@scure/base";
import {
  buildShieldedContractCallTx,
  buildShieldedTransferTx,
  decodeShieldedAddress,
  encodeFrc20Transfer,
  encodeShieldedAddress,
  getWalletShieldedAddress,
  getWalletShieldedContractTag,
  initFortZk,
  scanOwnedNotes,
  type NoteMerklePath,
  type OwnedShieldedNote,
  type ShieldedNoteRecord,
  type ShieldedTxEnvelope,
} from "libfortitude";

export const FORT_ADDRESS_HRP = "fort";
export const FORT_TESTNET_CHAIN_ID = 4314;
export const FORT_DECIMALS = 18;
export const FORT_SHIELDED_TRANSFER_FEE = 5_000_000n;
export const FORT_SHIELDED_CALL_FEE = 10_000_000n;

export type { NoteMerklePath, OwnedShieldedNote, ShieldedNoteRecord, ShieldedTxEnvelope };

let fortZkPromise: Promise<void> | null = null;
export function ensureFortZkReady(): Promise<void> {
  if (!fortZkPromise) {
    fortZkPromise = initFortZk("/fort_zk.wasm").catch((err) => {
      fortZkPromise = null;
      throw err;
    });
  }
  return fortZkPromise;
}

export function toLibFortitudeWallet(account: FortitudeAccount): any {
  return {
    address: account.address,
    spendKey: account.spendKey,
    assertNotZeroized() {
      let nonzero = 0;
      for (let i = 0; i < account.spendKey.length; i++) nonzero |= account.spendKey[i];
      if (account.spendKey.length !== 32 || nonzero === 0) {
        throw new Error("Fortitude wallet has been zeroized");
      }
    },
    viewing: {
      encapsulationKey: account.viewingEk,
      decapsulationKey: account.viewingDk,
    },
    identity: {
      address: account.address,
      addressBytes: account.addressBytes,
      publicKey: account.publicKey,
      secretKey: account.secretKey,
    },
  };
}

export async function getFortShieldedAddress(
  account: FortitudeAccount
): Promise<ShieldedPaymentAddress> {
  await ensureFortZkReady();
  return getWalletShieldedAddress(toLibFortitudeWallet(account));
}

export async function getFortShieldedAddressString(account: FortitudeAccount): Promise<string> {
  const addr = await getFortShieldedAddress(account);
  return encodeShieldedAddress(addr);
}

export async function getFortShieldedContractTag(
  account: FortitudeAccount,
  contractAddress: string
): Promise<Uint8Array> {
  await ensureFortZkReady();
  return getWalletShieldedContractTag(toLibFortitudeWallet(account), contractAddress);
}

export function isValidFortShieldedAddress(input: string): boolean {
  try {
    decodeShieldedAddress(input);
    return true;
  } catch {
    return false;
  }
}

export function isValidFortTagHex(input: string): boolean {
  const clean = input.trim().replace(/^0x/i, "");
  return /^[0-9a-fA-F]{64}$/.test(clean);
}

export function parseFortTagHex(input: string): Uint8Array {
  const clean = input.trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error("Enter a 64-char hex anonymous FRC-20 holder tag (tag32).");
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function scanFortOwnedNotes(
  account: FortitudeAccount,
  records: ShieldedNoteRecord[]
): OwnedShieldedNote[] {
  return scanOwnedNotes(toLibFortitudeWallet(account), records);
}

function requireExplicitFortChainId(chainId: number): number {
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    throw new Error("Explicit positive integer Fortitude chainId is required (implicit chain fallback is disallowed).");
  }
  return chainId;
}

export function buildFortShieldedTransfer(args: {
  account: FortitudeAccount;
  spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  recipientStr: string;
  amount: bigint;
  anchorRoot: Uint8Array;
  chainId: number;
}): ShieldedTxEnvelope {
  const chainId = requireExplicitFortChainId(args.chainId);
  const recipient = decodeShieldedAddress(args.recipientStr);
  return buildShieldedTransferTx({
    wallet: toLibFortitudeWallet(args.account),
    spends: args.spends,
    recipient,
    amount: args.amount,
    fee: FORT_SHIELDED_TRANSFER_FEE,
    anchorRoot: args.anchorRoot,
    chainId,
  });
}

export function buildFortShieldedFrc20Transfer(args: {
  account: FortitudeAccount;
  spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  contractAddress: string;
  recipientTagHex: string;
  amount: bigint;
  anchorRoot: Uint8Array;
  chainId: number;
}): ShieldedTxEnvelope {
  const chainId = requireExplicitFortChainId(args.chainId);
  const recipientTag = parseFortTagHex(args.recipientTagHex);
  const payload = encodeFrc20Transfer(recipientTag, args.amount);
  return buildShieldedContractCallTx({
    wallet: toLibFortitudeWallet(args.account),
    spends: args.spends,
    contractAddress: args.contractAddress,
    payload,
    fee: FORT_SHIELDED_CALL_FEE,
    gasLimit: 800_000,
    scoped: true,
    anchorRoot: args.anchorRoot,
    chainId,
  });
}

export function buildFortShieldedContractCall(args: {
  account: FortitudeAccount;
  spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  contractAddress: string;
  payload: Uint8Array;
  gasLimit?: number;
  scoped?: boolean;
  anchorRoot: Uint8Array;
  chainId: number;
}): ShieldedTxEnvelope {
  const chainId = requireExplicitFortChainId(args.chainId);
  return buildShieldedContractCallTx({
    wallet: toLibFortitudeWallet(args.account),
    spends: args.spends,
    contractAddress: args.contractAddress,
    payload: args.payload,
    fee: FORT_SHIELDED_CALL_FEE,
    gasLimit: args.gasLimit ?? 800_000,
    scoped: args.scoped ?? true,
    anchorRoot: args.anchorRoot,
    chainId,
  });
}

const te = new TextEncoder();
const td = new TextDecoder();

const ADDR_DOMAIN_SEP = te.encode("fort:addr:v1:");
const FORT_SIG_CONTEXT = te.encode("fort:sig:v1");
const FORT_MSG_DOMAIN_SEP = te.encode("fort:msg:v1:");
const SPEND_PK_DOMAIN = te.encode("fort:spend-pk:v1:");
const PUB_CALLTAG_DOMAIN = te.encode("fort:pub-calltag:v1:");
const TX_BODY_V3_DOMAIN = te.encode("fort:tx:body:v3:");
const DERIV_IDENTITY_DOMAIN = te.encode("fort:wallet:mldsa65:v1:");
const DERIV_VIEWING_DOMAIN = te.encode("fort:wallet:mlkem768:v1:");
const DERIV_SPEND_DOMAIN = te.encode("fort:wallet:spend:v1:");

export interface ShieldedPaymentAddress {
  display_id: string;
  spend_pk: number[];
  viewing_ek: number[];
}

export interface FortitudeAccount {
  accountIndex: number;
  address: string;
  addressBytes: Uint8Array;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  viewingEk: Uint8Array;
  viewingDk: Uint8Array;
  spendKey: Uint8Array;
  spendPk: Uint8Array;
}

export interface FortStateKey {
  contract: string;
  key: number[];
}

export interface FortTxBody {
  chain_id: number;
  gas_limit: number;
  gas_price: bigint;
  read_set: FortStateKey[];
  write_set: FortStateKey[];
  kind: {
    Public: {
      sender: string;
      nonce: number;
      to: string | null;
      value: bigint;
      data: number[];
    };
  };
}

export interface FortTxEnvelope {
  body: FortTxBody;
  witness: {
    PqSig: {
      sig_alg: "MlDsa65";
      pubkey: number[];
      signature: number[];
    };
  };
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function u32le(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
}

function u64le(n: bigint | number): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), true);
  return b;
}

function u128le(n: bigint | number): Uint8Array {
  let v = BigInt(n);
  const b = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    b[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return b;
}

export function u256le(n: bigint | number): Uint8Array {
  let v = BigInt(n);
  const b = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    b[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return b;
}

export function decodeU256Le(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

export function encodeFortAddress(addrBytes: Uint8Array): string {
  if (addrBytes.length !== 32) throw new Error("Fortitude address must be 32 bytes");
  return bech32m.encode(FORT_ADDRESS_HRP, bech32m.toWords(addrBytes));
}

export function decodeFortAddress(address: string): Uint8Array {
  const clean = address.trim();
  if (clean.startsWith("fort1")) {
    const dec = bech32m.decode(clean as `${string}1${string}`);
    if (dec.prefix !== FORT_ADDRESS_HRP) throw new Error(`Invalid Fortitude HRP: ${dec.prefix}`);
    const bytes = new Uint8Array(bech32m.fromWords(dec.words));
    if (bytes.length !== 32) throw new Error("Invalid Fortitude address length");
    return bytes;
  }
  const hex = clean.startsWith("0x") ? clean.slice(2) : clean;
  if (hex.length !== 64) throw new Error("Invalid Fortitude hex address");
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function isValidFortAddress(address: string): boolean {
  try {
    decodeFortAddress(address);
    return address.trim().startsWith("fort1");
  } catch {
    return false;
  }
}

export function deriveFortAddressBytes(pubkey: Uint8Array): Uint8Array {
  return sha3_256(concatBytes(ADDR_DOMAIN_SEP, pubkey));
}

export function deriveFortitudeFromMaster32(
  masterSecret32: Uint8Array,
  accountIndex = 0
): FortitudeAccount {
  const idx = u32le(accountIndex);
  const idSeed = shake256(concatBytes(DERIV_IDENTITY_DOMAIN, masterSecret32, idx), { dkLen: 32 });
  const viewSeed = shake256(concatBytes(DERIV_VIEWING_DOMAIN, masterSecret32, idx), { dkLen: 64 });
  const spendKey = shake256(concatBytes(DERIV_SPEND_DOMAIN, masterSecret32, idx), { dkLen: 32 });

  const dsa = ml_dsa65.keygen(idSeed);
  const kem = ml_kem768.keygen(viewSeed);
  const addressBytes = deriveFortAddressBytes(dsa.publicKey);
  const address = encodeFortAddress(addressBytes);
  const spendPk = sha3_256(concatBytes(SPEND_PK_DOMAIN, spendKey));

  return {
    accountIndex,
    address,
    addressBytes,
    publicKey: dsa.publicKey,
    secretKey: dsa.secretKey,
    viewingEk: kem.publicKey,
    viewingDk: kem.secretKey,
    spendKey,
    spendPk,
  };
}

export function signMlDsa65(secretKey: Uint8Array, msg: Uint8Array): Uint8Array {
  const framed = getMessage(msg, FORT_SIG_CONTEXT);
  return ml_dsa65.internal.sign(secretKey, framed, new Uint8Array(32));
}

/** Domain-separated off-chain message signing so user messages can never collide with protocol digests. */
export function signFortMessage(secretKey: Uint8Array, message: string | Uint8Array): Uint8Array {
  const raw = typeof message === "string" ? te.encode(message) : message;
  return signMlDsa65(secretKey, concatBytes(FORT_MSG_DOMAIN_SEP, raw));
}

function encodeStateKeys(keys: FortStateKey[]): Uint8Array {
  const parts: Uint8Array[] = [u32le(keys.length)];
  for (const k of keys) {
    parts.push(decodeFortAddress(k.contract));
    parts.push(u32le(k.key.length));
    parts.push(new Uint8Array(k.key));
  }
  return concatBytes(...parts);
}

export function hashFortPublicTxBody(body: FortTxBody): Uint8Array {
  const p = body.kind.Public;
  const parts: Uint8Array[] = [
    TX_BODY_V3_DOMAIN,
    u64le(body.chain_id),
    u64le(body.gas_limit),
    u128le(body.gas_price),
    encodeStateKeys(body.read_set),
    encodeStateKeys(body.write_set),
    new Uint8Array([2]),
    decodeFortAddress(p.sender),
    u64le(p.nonce),
  ];
  if (p.to) {
    parts.push(new Uint8Array([1]));
    parts.push(decodeFortAddress(p.to));
  } else {
    parts.push(new Uint8Array([0]));
  }
  parts.push(u128le(p.value));
  parts.push(u32le(p.data.length));
  parts.push(new Uint8Array(p.data));
  return sha3_256(concatBytes(...parts));
}

export function signFortPublicTx(body: FortTxBody, account: FortitudeAccount): FortTxEnvelope {
  const bound: FortTxBody = {
    ...body,
    kind: {
      Public: {
        ...body.kind.Public,
        sender: account.address,
      },
    },
  };
  const hash = hashFortPublicTxBody(bound);
  const sig = signMlDsa65(account.secretKey, hash);
  return {
    body: bound,
    witness: {
      PqSig: {
        sig_alg: "MlDsa65",
        pubkey: Array.from(account.publicKey),
        signature: Array.from(sig),
      },
    },
  };
}

export function stringifyFortJson(value: unknown): string {
  const SENTINEL = "__FORT_BIGINT__";
  const raw = JSON.stringify(value, (_k, v) =>
    typeof v === "bigint" ? `${SENTINEL}${v.toString()}${SENTINEL}` : v
  );
  return raw.replace(new RegExp(`"${SENTINEL}(-?\\d+)${SENTINEL}"`, "g"), "$1");
}

// --- FRC-20 helpers (FIP-4 4-byte SHA3-256 selectors) ---

export function fip4Selector(sig: string): Uint8Array {
  return sha3_256(te.encode(sig)).slice(0, 4);
}

export function derivePublicCallerTag(senderAddr: string, contractAddr: string): Uint8Array {
  return sha3_256(
    concatBytes(PUB_CALLTAG_DOMAIN, decodeFortAddress(senderAddr), decodeFortAddress(contractAddr))
  );
}

export function encodeFrc20IconUrl(): Uint8Array {
  return fip4Selector("iconUrl()");
}

export function encodeFrc20Name(): Uint8Array {
  return fip4Selector("name()");
}

export function encodeFrc20Symbol(): Uint8Array {
  return fip4Selector("symbol()");
}

export function encodeFrc20BalanceOf(ownerTag32: Uint8Array): Uint8Array {
  return concatBytes(fip4Selector("balanceOf(tag32)"), ownerTag32);
}

export function encodeFrc20TransferToAddress(
  toFortAddress: string,
  contractAddress: string,
  amount: bigint
): Uint8Array {
  const tag = derivePublicCallerTag(toFortAddress, contractAddress);
  return concatBytes(fip4Selector("transfer(tag32,uint256)"), tag, u256le(amount));
}

export function decodeFip4String(bytes: Uint8Array): string {
  if (bytes.length >= 2) {
    const len16 = new DataView(bytes.buffer, bytes.byteOffset, 2).getUint16(0, true);
    if (2 + len16 <= bytes.length && len16 > 0) {
      return td.decode(bytes.slice(2, 2 + len16));
    }
  }
  if (bytes.length >= 4) {
    const len32 = new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0, true);
    if (4 + len32 <= bytes.length && len32 > 0) {
      return td.decode(bytes.slice(4, 4 + len32));
    }
  }
  return td.decode(bytes);
}

/**
 * Imports a standalone Fortitude account from either:
 * - A 32-byte Fortitude master/seed hex key (64 hex chars, optional `0x` prefix), deriving
 *   ML-DSA-65 + ML-KEM-768 + Shielded Spend keys via Fortitude's canonical KDF.
 * - Or a JSON object `{ secretKeyHex, publicKeyHex }` / `{ masterSeedHex }` exported from another tool.
 */
export function importFortitudeFromKeyInput(rawInput: string): {
  account: FortitudeAccount;
  normalizedKeyHex: string;
} {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error("Enter a 32-byte Fortitude private seed key (64 hex chars).");
  }

  let hex = trimmed;
  let explicitPubHex: string | null = null;
  if (trimmed.startsWith("{")) {
    let parsed: any;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error("Invalid JSON Fortitude key format.");
    }
    hex = String(
      parsed.masterSeedHex || parsed.seedHex || parsed.privateKey || parsed.secretKey || parsed.secretKeyHex || ""
    ).trim();
    if (parsed.publicKeyHex || parsed.publicKey) {
      explicitPubHex = String(parsed.publicKeyHex || parsed.publicKey).trim();
    }
  }

  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error("Fortitude private key must be valid hexadecimal (64 hex chars for a 32-byte seed).");
  }

  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }

  if (bytes.length === 32) {
    const account = deriveFortitudeFromMaster32(bytes, 0);
    return { account, normalizedKeyHex: clean.toLowerCase() };
  }

  // Raw ML-DSA-65 keypair JSON ({ secretKeyHex, publicKeyHex })
  if (bytes.length === 4032 && explicitPubHex) {
    const pubClean = explicitPubHex.startsWith("0x") ? explicitPubHex.slice(2) : explicitPubHex;
    const pubBytes = new Uint8Array(pubClean.length / 2);
    for (let i = 0; i < pubBytes.length; i++) {
      pubBytes[i] = parseInt(pubClean.slice(i * 2, i * 2 + 2), 16);
    }
    if (pubBytes.length !== 1952) {
      throw new Error("Invalid ML-DSA-65 publicKeyHex length (expected 1952 bytes).");
    }
    const addressBytes = deriveFortAddressBytes(pubBytes);
    const address = encodeFortAddress(addressBytes);
    const sidecarSeed = sha3_256(concatBytes(te.encode("fort:imported-sk:v1:"), bytes));
    const viewSeed = shake256(concatBytes(DERIV_VIEWING_DOMAIN, sidecarSeed, u32le(0)), { dkLen: 64 });
    const spendKey = shake256(concatBytes(DERIV_SPEND_DOMAIN, sidecarSeed, u32le(0)), { dkLen: 32 });
    const kem = ml_kem768.keygen(viewSeed);
    const spendPk = sha3_256(concatBytes(SPEND_PK_DOMAIN, spendKey));
    const account: FortitudeAccount = {
      accountIndex: 0,
      address,
      addressBytes,
      publicKey: pubBytes,
      secretKey: bytes,
      viewingEk: kem.publicKey,
      viewingDk: kem.secretKey,
      spendKey,
      spendPk,
    };
    return {
      account,
      normalizedKeyHex: JSON.stringify({ secretKeyHex: clean.toLowerCase(), publicKeyHex: pubClean.toLowerCase() }),
    };
  }

  throw new Error(
    `Expected a 32-byte Fortitude seed (64 hex chars) or JSON { secretKeyHex, publicKeyHex }; got ${bytes.length} bytes.`
  );
}
