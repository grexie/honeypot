/**
 * Honeypot — Native Post-Quantum Fortitude (FORT) Cryptography & Transaction Signing
 *
 * Bit-for-bit compatible with `libfortitude` & Fortitude v0.8.10 Testnet (`chain_id = 4314`, Protocol V16 FIP-118 ML-KEM-1024 + KoalaBear Poseidon2):
 * - NIST FIPS 204 ML-DSA-65 signing with domain context `fort:sig:v1`
 * - NIST FIPS 203 ML-KEM-1024 shielded viewing key (`forts3:`)
 * - Bech32m `fort1...` 32-byte addresses (`SHA3-256("fort:addr:v1:" || pubkey)`)
 * - Sender-bound v3 Public Transaction hashing (`fort:tx:body:v3:`)
 * - Canonical FRC-20 (`FIP-4` SHA3-256 4-byte selectors) encoding & holder tag resolution
 */

import { sha3_256, shake256 } from "@noble/hashes/sha3";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem";
import { getMessage } from "@noble/post-quantum/utils";
import { bech32m } from "@scure/base";
import {
  buildShieldedContractCallTx,
  buildShieldedDeployTx,
  buildShieldedTransferTx,
  buildZeroNoteSponsoredContractCallTx,
  decodeFortAddress as libDecodeFortAddress,
  decodeShieldedAddress,
  deriveContractAddress,
  encodeFortDeployEnvelope,
  encodeShieldedAddressV3,
  fixedResourceBaseFee,
  FORT_ZK_WASM_SHA256,
  getWalletShieldedAddress,
  getWalletShieldedContractTag,
  hexToBytes as libHexToBytes,
  initFortZk,
  KEM_ALG_ML_KEM_1024,
  scanOwnedNotes,
  stringifyJsonWithBigInt,
  verifyFeeSponsorAuth,
  zkCallerTag,
  type FeeSponsorAuth,
  type NoteMerklePath,
  type OwnedShieldedNote,
  type ShieldedNoteRecord,
  type ShieldedTxEnvelope,
} from "libfortitude";

import {
  deriveTag40Bytes,
  encodeTag40Base36,
  parseFortTag40,
} from "./tag40";
export * from "./tag40";

export const FORT_ADDRESS_HRP = "fort";
export const FORT_TESTNET_CHAIN_ID = 4314;
export const FORT_DECIMALS = 18;
export const FORT_FRC20_GAS_LIMIT = 800_000;
export const FORT_FRC34_GAS_LIMIT = 5_000_000;
export const FORT_SHIELDED_TRANSFER_FEE = fixedResourceBaseFee({ kind: "transfer" });
export const FORT_SHIELDED_CALL_FEE = fixedResourceBaseFee({
  kind: "call",
  fuelLimit: BigInt(FORT_FRC20_GAS_LIMIT),
});
export const FORT_FRC34_CALL_FEE = fixedResourceBaseFee({
  kind: "call",
  fuelLimit: BigInt(FORT_FRC34_GAS_LIMIT),
});

export function fortShieldedCallFee(gasLimit: number = FORT_FRC20_GAS_LIMIT): bigint {
  return fixedResourceBaseFee({ kind: "call", fuelLimit: BigInt(gasLimit) });
}

export const MAX_FORT_DEPLOY_CODE_BYTES = 131_072; // 128 KiB (Protocol V18)
export const FORT_DEPLOY_BASE_FEE = 250_000_000_000n;
export const FORT_DEPLOY_PER_BYTE_FEE = 1_000_000n;

export function fortShieldedDeployFee(codeBytes: number): bigint {
  if (
    !Number.isSafeInteger(codeBytes) ||
    codeBytes < 1 ||
    codeBytes > MAX_FORT_DEPLOY_CODE_BYTES + 40
  ) {
    throw new RangeError(
      `Deploy bytecode size (${codeBytes} bytes) out of Protocol V18 bounds (1..=${MAX_FORT_DEPLOY_CODE_BYTES} bytes).`
    );
  }
  const effective =
    codeBytes > MAX_FORT_DEPLOY_CODE_BYTES ? MAX_FORT_DEPLOY_CODE_BYTES : codeBytes;
  return FORT_DEPLOY_BASE_FEE + FORT_DEPLOY_PER_BYTE_FEE * BigInt(effective);
}

export function buildFortShieldedDeploy(args: {
  account: FortitudeAccount;
  spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  bytecode: Uint8Array;
  deploySalt?: Uint8Array | string;
  creatorOnlyInit?: boolean;
  fee?: bigint;
  gasLimit?: number;
  anchorRoot: Uint8Array;
  chainId: number;
  genesisHash?: Uint8Array | string;
}): { tx: ShieldedTxEnvelope; fee: bigint; codeHashHex: string; contractAddress: string } {
  const chainId = requireExplicitFortChainId(args.chainId);
  if (args.bytecode.length < 1 || args.bytecode.length > MAX_FORT_DEPLOY_CODE_BYTES) {
    throw new RangeError(
      `Contract bytecode size (${args.bytecode.length} bytes) exceeds Protocol V18 limit (${MAX_FORT_DEPLOY_CODE_BYTES} bytes / 128 KiB).`
    );
  }
  const gasLimit = args.gasLimit ?? 5_000_000;
  const codeHash = sha3_256(args.bytecode);
  const codeHashHex = Array.from(codeHash)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  let deploySalt: Uint8Array;
  if (args.deploySalt === undefined) {
    deploySalt = new Uint8Array(32);
    crypto.getRandomValues(deploySalt);
  } else if (typeof args.deploySalt === "string") {
    deploySalt = libHexToBytes(args.deploySalt.trim());
  } else {
    deploySalt = args.deploySalt.slice();
  }

  let payload = args.bytecode;
  if (args.creatorOnlyInit) {
    // Wrap bytecode with FORTDEP1 creator-locked init envelope (+40 bytes) once contract address
    // is derived, computing the final deploy fee over the wrapped payload length (`WALLET-008`).
    const wallet = toLibFortitudeWallet(args.account);
    const tagSalt = new Uint8Array(32);
    crypto.getRandomValues(tagSalt);
    const callerTag = zkCallerTag(args.account.spendKey, new Uint8Array(32), tagSalt);
    const predictedAddr = deriveContractAddress(callerTag, deploySalt, codeHash);
    const creatorTag = getWalletShieldedContractTag(wallet, predictedAddr);
    payload = encodeFortDeployEnvelope(creatorTag, args.bytecode);
    const fee = args.fee ?? fortShieldedDeployFee(payload.length);
    const tx = buildShieldedDeployTx({
      wallet,
      spends: args.spends,
      bytecode: payload,
      deploySalt,
      callerTagSalt: tagSalt,
      fee,
      gasLimit,
      anchorRoot: args.anchorRoot,
      chainId,
      genesisHash: toOptionalGenesisBytes(args.genesisHash),
    });
    return { tx, fee, codeHashHex, contractAddress: predictedAddr };
  }

  const fee = args.fee ?? fortShieldedDeployFee(payload.length);
  const tx = buildShieldedDeployTx({
    wallet: toLibFortitudeWallet(args.account),
    spends: args.spends,
    bytecode: payload,
    deploySalt,
    fee,
    gasLimit,
    anchorRoot: args.anchorRoot,
    chainId,
    genesisHash: toOptionalGenesisBytes(args.genesisHash),
  });
  const callerTag = Uint8Array.from((tx.body.kind as any).Shielded.caller_tag);
  const contractAddress = deriveContractAddress(callerTag, deploySalt, codeHash);
  return { tx, fee, codeHashHex, contractAddress };
}

export type { NoteMerklePath, OwnedShieldedNote, ShieldedNoteRecord, ShieldedTxEnvelope };

export const EXPECTED_FORT_ZK_WASM_SHA256 =
  "4c2f15c523508dffb59af3c3183c78d28ec56125d8eb0b1569d94ee49fc6c0ec";

let fortZkPromise: Promise<void> | null = null;
export function ensureFortZkReady(): Promise<void> {
  if (!fortZkPromise) {
    if (FORT_ZK_WASM_SHA256.toLowerCase() !== EXPECTED_FORT_ZK_WASM_SHA256) {
      return Promise.reject(
        new Error(
          `libfortitude fort_zk.wasm SHA-256 mismatch: expected ${EXPECTED_FORT_ZK_WASM_SHA256}, got ${FORT_ZK_WASM_SHA256}`
        )
      );
    }
    fortZkPromise = initFortZk(`/fort_zk.wasm?v=${EXPECTED_FORT_ZK_WASM_SHA256.slice(0, 12)}`).catch((err) => {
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
      alg: KEM_ALG_ML_KEM_1024,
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
  return encodeShieldedAddressV3(addr);
}

export async function getFortShieldedContractTag(
  account: FortitudeAccount,
  contractAddress: string
): Promise<Uint8Array> {
  await ensureFortZkReady();
  return getWalletShieldedContractTag(toLibFortitudeWallet(account), contractAddress);
}

export interface DerivedContractTag40 {
  rawTag: Uint8Array;
  rawTagHex: string;
  tag40Bytes: Uint8Array;
  tag40Hex: string;
  tag40: string;
  contract: string;
  chainId: number;
}

function bytesToLowerHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Derives the canonical Fortitude v0.9.4 contract-and-chain-bound `tag40` (`ft1...` Base36)
 * together with `tag40_hex` (40B) and `raw_tag_hex` (32B) for `(account, contractAddress, chainId)`.
 */
export async function getFortShieldedContractTag40(
  account: FortitudeAccount,
  contractAddress: string,
  chainId: number
): Promise<DerivedContractTag40> {
  const validChain = requireExplicitFortChainId(chainId);
  const cleanContract = contractAddress.trim().toLowerCase();
  const rawTag = await getFortShieldedContractTag(account, cleanContract);
  const tag40Bytes = deriveTag40Bytes(rawTag, validChain, cleanContract);
  const tag40 = encodeTag40Base36(tag40Bytes);
  return {
    rawTag,
    rawTagHex: bytesToLowerHex(rawTag),
    tag40Bytes,
    tag40Hex: bytesToLowerHex(tag40Bytes),
    tag40,
    contract: cleanContract,
    chainId: validChain,
  };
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
  records: ShieldedNoteRecord[],
  chainId?: number
): OwnedShieldedNote[] {
  return scanOwnedNotes(
    toLibFortitudeWallet(account),
    records,
    chainId !== undefined ? { chainId } : undefined
  );
}

function requireExplicitFortChainId(chainId: number): number {
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    throw new Error("Explicit positive integer Fortitude chainId is required (implicit chain fallback is disallowed).");
  }
  return chainId;
}

function toOptionalGenesisBytes(genesisHash?: Uint8Array | string): Uint8Array | undefined {
  if (!genesisHash) return undefined;
  const bytes = typeof genesisHash === "string" ? libHexToBytes(genesisHash) : genesisHash;
  if (bytes.length !== 32) {
    throw new Error("Fortitude genesisHash must be exactly 32 bytes.");
  }
  return bytes;
}

export function buildFortShieldedTransfer(args: {
  account: FortitudeAccount;
  spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  recipientStr: string;
  amount: bigint;
  anchorRoot: Uint8Array;
  chainId: number;
  genesisHash?: Uint8Array | string;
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
    genesisHash: toOptionalGenesisBytes(args.genesisHash),
  });
}

export function buildFortShieldedFrc20Transfer(args: {
  account: FortitudeAccount;
  spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  contractAddress: string;
  recipientTag?: string;
  /** @deprecated Alias for `recipientTag` — accepts `ft1...` Base36 `tag40` or 80-char hex `tag40`. */
  recipientTagHex?: string;
  amount: bigint;
  anchorRoot: Uint8Array;
  chainId: number;
  genesisHash?: Uint8Array | string;
}): ShieldedTxEnvelope {
  const chainId = requireExplicitFortChainId(args.chainId);
  const rawRecipient = args.recipientTag ?? args.recipientTagHex ?? "";
  const recipientTag40 = parseFortTag40(rawRecipient, chainId, args.contractAddress);
  const payload = encodeFrc20TransferTag40(recipientTag40, args.amount);
  return buildShieldedContractCallTx({
    wallet: toLibFortitudeWallet(args.account),
    spends: args.spends,
    contractAddress: args.contractAddress,
    payload,
    fee: fortShieldedCallFee(FORT_FRC20_GAS_LIMIT),
    gasLimit: FORT_FRC20_GAS_LIMIT,
    scoped: true,
    anchorRoot: args.anchorRoot,
    chainId,
    genesisHash: toOptionalGenesisBytes(args.genesisHash),
  });
}

export function buildFortShieldedContractCall(args: {
  account: FortitudeAccount;
  spends: Array<{ note: OwnedShieldedNote; merklePath: NoteMerklePath }>;
  contractAddress: string;
  payload: Uint8Array;
  attachedValue?: bigint;
  disclosedValue?: bigint | null;
  fee?: bigint;
  gasLimit?: number;
  scoped?: boolean;
  anchorRoot: Uint8Array;
  chainId: number;
  genesisHash?: Uint8Array | string;
}): ShieldedTxEnvelope {
  const chainId = requireExplicitFortChainId(args.chainId);
  const gasLimit = args.gasLimit ?? FORT_FRC20_GAS_LIMIT;
  return buildShieldedContractCallTx({
    wallet: toLibFortitudeWallet(args.account),
    spends: args.spends,
    contractAddress: args.contractAddress,
    payload: args.payload,
    fee: args.fee ?? fortShieldedCallFee(gasLimit),
    attachedValue: args.attachedValue ?? 0n,
    disclosedValue: args.disclosedValue ?? null,
    gasLimit,
    scoped: args.scoped ?? true,
    anchorRoot: args.anchorRoot,
    chainId,
    genesisHash: toOptionalGenesisBytes(args.genesisHash),
  });
}

/**
 * Builds a Layer 1 FIP-103 Mode B0 zero-note authenticated `caller_tag` contract call (`version: 4`).
 * Requires ZERO FORT balance and ZERO shielded notes; private spendKey never leaves Honeypot.
 */
export function buildFortZeroNoteSponsoredContractCall(args: {
  account: FortitudeAccount;
  contractAddress: string;
  payload: Uint8Array;
  gasLimit?: number;
  scoped?: boolean;
  chainId: number;
  genesisHash?: Uint8Array | string;
}): ShieldedTxEnvelope {
  const chainId = requireExplicitFortChainId(args.chainId);
  return buildZeroNoteSponsoredContractCallTx({
    wallet: toLibFortitudeWallet(args.account),
    contractAddress: args.contractAddress,
    payload: args.payload,
    contractEnforcesReplayProtection: true,
    gasLimit: args.gasLimit ?? 1_500_000,
    scoped: args.scoped ?? true,
    chainId,
    genesisHash: toOptionalGenesisBytes(args.genesisHash),
  });
}

/**
 * Requests a Layer 1 FIP-103 ML-DSA-65 `FeeSponsorAuth` co-signature from an HTTPS paymaster
 * by sending ONLY the unsigned `TxBody` (zero private keys/spend keys leave Honeypot),
 * then cryptographically verifies the returned signature and target_scope before attaching.
 */
export async function requestFortFeeSponsor(args: {
  sponsorUrl: string;
  unsignedBody: ShieldedTxEnvelope["body"];
  genesisHash: string;
  liveHeight?: number;
}): Promise<FeeSponsorAuth> {
  const payloadStr = stringifyJsonWithBigInt({ body: args.unsignedBody });
  let json: any = null;
  let lastStatus = 0;
  for (let attempt = 0; attempt < 16; attempt++) {
    const res = await fetch(args.sponsorUrl, {
      method: "POST",
      credentials: "omit",
      cache: "no-store",
      headers: { "content-type": "application/json" },
      body: payloadStr,
    });
    lastStatus = res.status;
    const text = await res.text();
    json = null;
    try {
      json = JSON.parse(text);
    } catch {}
    if (res.ok && json?.retry === true && !json?.ok) {
      continue;
    }
    break;
  }
  if (!json?.ok || !json?.fee_sponsor) {
    throw new Error(
      json?.error || `Gas sponsorship paymaster rejected request (HTTP ${lastStatus}).`
    );
  }
  const raw = json.fee_sponsor;
  const auth: FeeSponsorAuth = {
    sponsor_id: raw.sponsor_id,
    profile: raw.profile,
    sponsor_nonce: Number(raw.sponsor_nonce),
    max_sponsored_fee: BigInt(String(raw.max_sponsored_fee)),
    expiry_height: Number(raw.expiry_height),
    target_scope: raw.target_scope ?? null,
    sig_alg: raw.sig_alg,
    sponsor_pubkey: raw.sponsor_pubkey,
    sponsor_signature: raw.sponsor_signature,
  };
  if (args.liveHeight !== undefined && auth.expiry_height <= args.liveHeight) {
    throw new Error("Gas sponsorship ticket returned by paymaster is already expired.");
  }
  const genesisBytes = libHexToBytes(args.genesisHash);
  if (
    !verifyFeeSponsorAuth({
      auth,
      body: args.unsignedBody,
      genesisHash: genesisBytes,
    })
  ) {
    throw new Error("Gas sponsorship paymaster returned an invalid ML-DSA-65 FeeSponsorAuth signature.");
  }
  return auth;
}

const te = new TextEncoder();
const td = new TextDecoder();

const ADDR_DOMAIN_SEP = te.encode("fort:addr:v1:");
const FORT_SIG_CONTEXT = te.encode("fort:sig:v1");
const FORT_MSG_DOMAIN_SEP = te.encode("fort:msg:v1:");
const PUB_CALLTAG_DOMAIN = te.encode("fort:pub-calltag:v1:");
const TX_BODY_V3_DOMAIN = te.encode("fort:tx:body:v3:");
const DERIV_IDENTITY_DOMAIN = te.encode("fort:wallet:mldsa65:v1:");
const DERIV_VIEWING_DOMAIN = te.encode("fort:wallet:mlkem1024:v1:");
const DERIV_SPEND_DOMAIN = te.encode("fort:wallet:spend:v1:");
const FORTK1_PREFIX = "fortk1:";
const FORTK1_CHECKSUM_DOMAIN = te.encode("fort:fortk1:v1:");
const FORT_SHIELDED_ID_DOMAIN = te.encode("fort:shielded-id:v1:");

const FORTK1_KIND_SHIELDED_V2 = 0x02; // legacy ML-KEM-768 forts2:
const FORTK1_KIND_SHIELDED_V2_NO_ID = 0x03; // legacy ML-KEM-768 forts2: (no id)
const FORTK1_KIND_SHIELDED_V3 = 0x04; // spendKey(32) || viewingSeed(64) || identitySeed(32) [FIP-118 ML-KEM-1024 forts3:]
const FORTK1_KIND_SHIELDED_V3_NO_ID = 0x05; // spendKey(32) || viewingSeed(64) [FIP-118 ML-KEM-1024 forts3:]
const FORTK1_KIND_LEGACY_SIGNING = 0x11; // identitySeed(32)
const FORTK1_KIND_LEGACY_WITH_AUX = 0x12; // spendKey(32) || viewingSeed(64) || identitySeed(32)

export interface ShieldedPaymentAddress {
  kem_alg?: number;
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
  return libDecodeFortAddress(address);
}

export function isValidFortAddress(address: string): boolean {
  try {
    libDecodeFortAddress(address);
    return address.trim().toLowerCase().startsWith("fort1");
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
  const idInput = concatBytes(DERIV_IDENTITY_DOMAIN, masterSecret32, idx);
  const viewInput = concatBytes(DERIV_VIEWING_DOMAIN, masterSecret32, idx);
  const spendInput = concatBytes(DERIV_SPEND_DOMAIN, masterSecret32, idx);
  let idSeed: Uint8Array | null = null;
  let viewSeed: Uint8Array | null = null;
  try {
    idSeed = shake256(idInput, { dkLen: 32 });
    viewSeed = shake256(viewInput, { dkLen: 64 });
    const spendKey = shake256(spendInput, { dkLen: 32 });

    const dsa = ml_dsa65.keygen(idSeed);
    const kem = ml_kem1024.keygen(viewSeed);
    const addressBytes = deriveFortAddressBytes(dsa.publicKey);
    const address = encodeFortAddress(addressBytes);

    return {
      accountIndex,
      address,
      addressBytes,
      publicKey: dsa.publicKey,
      secretKey: dsa.secretKey,
      viewingEk: kem.publicKey,
      viewingDk: kem.secretKey,
      spendKey,
    };
  } finally {
    idInput.fill(0);
    viewInput.fill(0);
    spendInput.fill(0);
    if (idSeed) idSeed.fill(0);
    if (viewSeed) viewSeed.fill(0);
  }
}

/**
 * Exports a canonical checksummed `fortk1:...` private key token from a BIP-44 32-byte
 * Fortitude master secret and account index so it imports back into Honeypot or Vault
 * with the exact same `fort1...` and `forts3:...` (FIP-118 ML-KEM-1024) addresses.
 */
export function exportFortitudeKeyTokenFromMaster32(
  masterSecret32: Uint8Array,
  accountIndex = 0
): string {
  const idx = u32le(accountIndex);
  const idInput = concatBytes(DERIV_IDENTITY_DOMAIN, masterSecret32, idx);
  const viewInput = concatBytes(DERIV_VIEWING_DOMAIN, masterSecret32, idx);
  const spendInput = concatBytes(DERIV_SPEND_DOMAIN, masterSecret32, idx);
  let idSeed: Uint8Array | null = null;
  let viewSeed: Uint8Array | null = null;
  let spendKey: Uint8Array | null = null;
  let payload: Uint8Array | null = null;
  try {
    idSeed = shake256(idInput, { dkLen: 32 });
    viewSeed = shake256(viewInput, { dkLen: 64 });
    spendKey = shake256(spendInput, { dkLen: 32 });
    payload = concatBytes(new Uint8Array([FORTK1_KIND_SHIELDED_V3]), spendKey, viewSeed, idSeed);
    return encodeFortitudeKeyToken(payload);
  } finally {
    idInput.fill(0);
    viewInput.fill(0);
    spendInput.fill(0);
    if (idSeed) idSeed.fill(0);
    if (viewSeed) viewSeed.fill(0);
    if (spendKey) spendKey.fill(0);
    if (payload) payload.fill(0);
  }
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
  return stringifyJsonWithBigInt(value);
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

export function encodeFrc20BalanceOfTag40(ownerTag40: Uint8Array): Uint8Array {
  if (ownerTag40.length !== 40) throw new Error("FRC-20 balanceOf(tag40) requires 40-byte tag40.");
  return concatBytes(fip4Selector("balanceOf(tag40)"), ownerTag40);
}

export function encodeFrc20TransferTag40(toTag40: Uint8Array, amount: bigint): Uint8Array {
  if (toTag40.length !== 40) throw new Error("FRC-20 transfer(tag40,uint256) requires 40-byte tag40.");
  return concatBytes(fip4Selector("transfer(tag40,uint256)"), toTag40, u256le(amount));
}

export function encodeFrc20ApproveTag40(spenderTag40: Uint8Array, amount: bigint): Uint8Array {
  if (spenderTag40.length !== 40) throw new Error("FRC-20 approve(tag40,uint256) requires 40-byte tag40.");
  return concatBytes(fip4Selector("approve(tag40,uint256)"), spenderTag40, u256le(amount));
}

export function encodeFrc20AllowanceTag40(ownerTag40: Uint8Array, spenderTag40: Uint8Array): Uint8Array {
  if (ownerTag40.length !== 40 || spenderTag40.length !== 40) {
    throw new Error("FRC-20 allowance(tag40,tag40) requires 40-byte tag40 arguments.");
  }
  return concatBytes(fip4Selector("allowance(tag40,tag40)"), ownerTag40, spenderTag40);
}

export function encodeFrc20TransferFromTag40(
  fromTag40: Uint8Array,
  toTag40: Uint8Array,
  amount: bigint
): Uint8Array {
  if (fromTag40.length !== 40 || toTag40.length !== 40) {
    throw new Error("FRC-20 transferFrom(tag40,tag40,uint256) requires 40-byte tag40 arguments.");
  }
  return concatBytes(
    fip4Selector("transferFrom(tag40,tag40,uint256)"),
    fromTag40,
    toTag40,
    u256le(amount)
  );
}

export function encodeFrc20FaucetDripTag40(toTag40: Uint8Array): Uint8Array {
  if (toTag40.length !== 40) throw new Error("FRC-20 faucetDrip(tag40) requires 40-byte tag40.");
  return concatBytes(fip4Selector("faucetDrip(tag40)"), toTag40);
}

export function encodeFrc20BalanceOf(ownerTag: Uint8Array): Uint8Array {
  if (ownerTag.length === 40) {
    return encodeFrc20BalanceOfTag40(ownerTag);
  }
  return concatBytes(fip4Selector("balanceOf(tag32)"), ownerTag);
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

function bytesEqualConstantTime(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function isAllZeroBytes(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) acc |= bytes[i];
  return acc === 0;
}

function toBase64UrlNoPad(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64UrlStrict(encoded: string): Uint8Array {
  if (!encoded || !/^[A-Za-z0-9_-]+$/.test(encoded)) {
    throw new Error("Fortitude key token contains invalid characters or padding.");
  }
  const padLen = (4 - (encoded.length % 4)) % 4;
  if (padLen === 3) {
    throw new Error("Invalid Fortitude key token base64url length.");
  }
  const b64 = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (toBase64UrlNoPad(out) !== encoded) {
    out.fill(0);
    throw new Error("Fortitude key token is not canonical base64url.");
  }
  return out;
}

function fortk1Checksum(payload: Uint8Array): Uint8Array {
  const input = concatBytes(FORTK1_CHECKSUM_DOMAIN, payload);
  try {
    return sha3_256(input).slice(0, 4);
  } finally {
    input.fill(0);
  }
}

export function encodeFortitudeKeyToken(payload: Uint8Array): string {
  const cksum = fortk1Checksum(payload);
  const full = concatBytes(payload, cksum);
  try {
    return FORTK1_PREFIX + toBase64UrlNoPad(full);
  } finally {
    full.fill(0);
    cksum.fill(0);
  }
}

function decodeFortitudeKeyToken(token: string): { kind: number; body: Uint8Array } {
  if (!token.startsWith(FORTK1_PREFIX)) {
    throw new Error("Fortitude key token must start with fortk1:.");
  }
  const encoded = token.slice(FORTK1_PREFIX.length);
  const raw = fromBase64UrlStrict(encoded);
  try {
    if (raw.length < 5) {
      throw new Error("Fortitude key token is too short.");
    }
    const payload = raw.subarray(0, raw.length - 4);
    const cksum = raw.subarray(raw.length - 4);
    const want = fortk1Checksum(payload);
    const ok = bytesEqualConstantTime(cksum, want);
    want.fill(0);
    if (!ok) {
      throw new Error("Invalid Fortitude key token checksum — verify no characters were altered or truncated.");
    }
    const kind = payload[0];
    const body = payload.subarray(1);
    let expectedLen: number;
    switch (kind) {
      case FORTK1_KIND_SHIELDED_V3:
      case FORTK1_KIND_LEGACY_WITH_AUX:
        expectedLen = 32 + 64 + 32;
        break;
      case FORTK1_KIND_SHIELDED_V3_NO_ID:
        expectedLen = 32 + 64;
        break;
      case FORTK1_KIND_SHIELDED_V2:
      case FORTK1_KIND_SHIELDED_V2_NO_ID:
        throw new Error(
          "Legacy ML-KEM-768 (forts2:) fortk1: key tokens are not supported on Protocol V16 / FIP-118. Create a FIP-118 ML-KEM-1024 (forts3:) Fortitude wallet in Vault."
        );
      case FORTK1_KIND_LEGACY_SIGNING:
        expectedLen = 32;
        break;
      default:
        throw new Error("Unsupported Fortitude key token version/kind.");
    }
    if (body.length !== expectedLen) {
      throw new Error("Invalid Fortitude key token payload length.");
    }
    return { kind, body: new Uint8Array(body) };
  } finally {
    raw.fill(0);
  }
}

function hexToExactBytes(value: unknown, wantLen: number, label: string): Uint8Array {
  if (typeof value !== "string") {
    throw new Error(`Fortitude ${label} must be a hex string.`);
  }
  const trimmed = value.trim();
  const clean = trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed.slice(2) : trimmed;
  if (clean.length !== wantLen * 2 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`Fortitude ${label} must be ${wantLen} bytes (${wantLen * 2} hex chars).`);
  }
  return libHexToBytes(clean);
}

function intsToExactBytes(value: unknown, wantLen: number, label: string): Uint8Array {
  if (!Array.isArray(value) || value.length !== wantLen) {
    throw new Error(`Fortitude ${label} must be an array of ${wantLen} bytes.`);
  }
  const out = new Uint8Array(wantLen);
  for (let i = 0; i < wantLen; i++) {
    const v = value[i];
    if (!Number.isInteger(v) || v < 0 || v > 255) {
      out.fill(0);
      throw new Error(`Fortitude ${label} contains an out-of-range byte value.`);
    }
    out[i] = v;
  }
  return out;
}

function buildFortitudeAccountFromSeeds(args: {
  kind: number;
  spendKey?: Uint8Array;
  viewingSeed?: Uint8Array;
  identitySeed?: Uint8Array;
  expectedViewingEk?: Uint8Array;
  expectedIdentityPk?: Uint8Array;
  expectedReceivingAddress?: string;
  expectedDisplayId?: string;
  expectedSpendPk?: Uint8Array;
}): { account: FortitudeAccount; normalizedKeyHex: string } {
  const { kind, spendKey, viewingSeed, identitySeed } = args;
  let derivedIdSeed: Uint8Array | null = null;
  let idSeedInput: Uint8Array | null = null;
  let sidecarInput: Uint8Array | null = null;
  let sidecarSeed: Uint8Array | null = null;
  let viewInput: Uint8Array | null = null;
  let spendInput: Uint8Array | null = null;
  let viewSeedTmp: Uint8Array | null = null;
  let payload: Uint8Array | null = null;

  try {
    if (spendKey) {
      if (spendKey.length !== 32 || isAllZeroBytes(spendKey)) {
        throw new Error("Fortitude spendKey must be 32 non-zero bytes.");
      }
    }
    if (viewingSeed) {
      if (viewingSeed.length !== 64 || isAllZeroBytes(viewingSeed)) {
        throw new Error("Fortitude viewingSeed must be 64 non-zero bytes.");
      }
    }
    if (identitySeed) {
      if (identitySeed.length !== 32 || isAllZeroBytes(identitySeed)) {
        throw new Error("Fortitude identity seed must be 32 non-zero bytes.");
      }
    }

    let dsa: { publicKey: Uint8Array; secretKey: Uint8Array };
    let kem: { publicKey: Uint8Array; secretKey: Uint8Array };
    let finalSpendKey: Uint8Array;

    if (spendKey && viewingSeed) {
      kem = ml_kem1024.keygen(viewingSeed);
      if (args.expectedViewingEk && !bytesEqualConstantTime(kem.publicKey, args.expectedViewingEk)) {
        kem.secretKey.fill(0);
        throw new Error("Fortitude viewing_ek does not match viewingSeed.");
      }
      if (args.expectedReceivingAddress) {
        const recv = args.expectedReceivingAddress.trim();
        if (recv.startsWith("forts1:") || recv.startsWith("forts2:")) {
          kem.secretKey.fill(0);
          throw new Error(
            "Legacy ML-KEM-768 / Goldilocks (forts1:/forts2:) wallets are not supported on Protocol V16 / FIP-118. Create a canonical ML-KEM-1024 (forts3:) Fortitude wallet in Vault."
          );
        }
        const decoded = decodeShieldedAddress(recv);
        const decodedEk = Uint8Array.from(decoded.viewing_ek);
        if (!bytesEqualConstantTime(kem.publicKey, decodedEk)) {
          kem.secretKey.fill(0);
          throw new Error("Fortitude receiving_address viewing key does not match viewingSeed.");
        }
        if (args.expectedDisplayId && args.expectedDisplayId.trim() !== decoded.display_id) {
          kem.secretKey.fill(0);
          throw new Error("Fortitude display_id does not match receiving_address.");
        }
        if (args.expectedSpendPk) {
          const decodedSpk = Uint8Array.from(decoded.spend_pk);
          if (!bytesEqualConstantTime(args.expectedSpendPk, decodedSpk)) {
            kem.secretKey.fill(0);
            throw new Error("Fortitude spend_pk does not match receiving_address.");
          }
        }
      }
      if (identitySeed) {
        dsa = ml_dsa65.keygen(identitySeed);
      } else {
        idSeedInput = concatBytes(FORT_SHIELDED_ID_DOMAIN, spendKey, viewingSeed);
        derivedIdSeed = shake256(idSeedInput, { dkLen: 32 });
        dsa = ml_dsa65.keygen(derivedIdSeed);
      }
      if (args.expectedIdentityPk && !bytesEqualConstantTime(dsa.publicKey, args.expectedIdentityPk)) {
        dsa.secretKey.fill(0);
        kem.secretKey.fill(0);
        throw new Error("Fortitude ML-DSA-65 public key does not match identity seed.");
      }
      finalSpendKey = new Uint8Array(spendKey);
      if (identitySeed) {
        payload = concatBytes(new Uint8Array([kind]), spendKey, viewingSeed, identitySeed);
      } else {
        payload = concatBytes(new Uint8Array([FORTK1_KIND_SHIELDED_V3_NO_ID]), spendKey, viewingSeed);
      }
    } else if (identitySeed) {
      dsa = ml_dsa65.keygen(identitySeed);
      if (args.expectedIdentityPk && !bytesEqualConstantTime(dsa.publicKey, args.expectedIdentityPk)) {
        dsa.secretKey.fill(0);
        throw new Error("Fortitude ML-DSA-65 public key does not match seed.");
      }
      const idAddr = encodeFortAddress(deriveFortAddressBytes(dsa.publicKey));
      if (args.expectedDisplayId && args.expectedDisplayId.trim() !== idAddr) {
        dsa.secretKey.fill(0);
        throw new Error("Fortitude display_id does not match ML-DSA-65 seed.");
      }
      sidecarInput = concatBytes(te.encode("fort:imported-sk:v1:"), dsa.secretKey);
      sidecarSeed = sha3_256(sidecarInput);
      viewInput = concatBytes(DERIV_VIEWING_DOMAIN, sidecarSeed, u32le(0));
      spendInput = concatBytes(DERIV_SPEND_DOMAIN, sidecarSeed, u32le(0));
      viewSeedTmp = shake256(viewInput, { dkLen: 64 });
      finalSpendKey = shake256(spendInput, { dkLen: 32 });
      kem = ml_kem1024.keygen(viewSeedTmp);
      payload = concatBytes(new Uint8Array([FORTK1_KIND_LEGACY_SIGNING]), identitySeed);
    } else {
      throw new Error("Fortitude wallet input is missing required key material.");
    }

    const addressBytes = deriveFortAddressBytes(dsa.publicKey);
    const address = encodeFortAddress(addressBytes);
    const account: FortitudeAccount = {
      accountIndex: 0,
      address,
      addressBytes,
      publicKey: dsa.publicKey,
      secretKey: dsa.secretKey,
      viewingEk: kem.publicKey,
      viewingDk: kem.secretKey,
      spendKey: finalSpendKey,
    };
    return {
      account,
      normalizedKeyHex: encodeFortitudeKeyToken(payload),
    };
  } finally {
    if (derivedIdSeed) derivedIdSeed.fill(0);
    if (idSeedInput) idSeedInput.fill(0);
    if (sidecarInput) sidecarInput.fill(0);
    if (sidecarSeed) sidecarSeed.fill(0);
    if (viewInput) viewInput.fill(0);
    if (spendInput) spendInput.fill(0);
    if (viewSeedTmp) viewSeedTmp.fill(0);
    if (payload) payload.fill(0);
  }
}

/**
 * Lightweight format detector for UI hints without expanding any secret keys on keystrokes.
 */
export function detectFortitudeKeyInputFormat(rawInput: string): string | null {
  const trimmed = rawInput.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith(FORTK1_PREFIX)) {
    return "Vault / Honeypot Key Token (fortk1:)";
  }
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== "object") return null;
      if (parsed.format === "fortitude-vault-recovery-v1") {
        const recv = typeof parsed.receiving_address === "string" ? parsed.receiving_address.trim() : "";
        if (
          parsed.walletKind === "shielded-legacy" ||
          (parsed.walletKind === "shielded" &&
            (parsed.version === 1 || parsed.version === 2 || recv.startsWith("forts1:") || recv.startsWith("forts2:")))
        ) {
          return "Legacy ML-KEM-768 / Goldilocks Vault Recovery (unsupported)";
        }
        return parsed.walletKind === "legacy-signing"
          ? "Vault Legacy ML-DSA-65 Recovery JSON"
          : "Vault Shielded Recovery JSON (forts3: · ML-KEM-1024)";
      }
      if ("spendKey" in parsed || "viewingSeed" in parsed) {
        if (parsed.version === 1 || parsed.version === 2) {
          return "Legacy ML-KEM-768 / Goldilocks Vault Secret (unsupported)";
        }
        return "Vault Fortitude Wallet Secret JSON (ML-KEM-1024)";
      }
      if ("spend_key" in parsed || "viewing_key" in parsed) {
        if (
          typeof parsed.receiving_address === "string" &&
          (parsed.receiving_address.trim().startsWith("forts1:") || parsed.receiving_address.trim().startsWith("forts2:"))
        ) {
          return "Legacy ML-KEM-768 / Goldilocks ShieldedWallet JSON (unsupported)";
        }
        return "Fortitude Rust ShieldedWallet JSON (ML-KEM-1024)";
      }
      if (Array.isArray(parsed.seed)) {
        return "Fortitude Rust PqKeypair JSON";
      }
      if (typeof parsed.seed === "string") {
        return "Vault Legacy ML-DSA-65 Seed JSON";
      }
      if (parsed.secretKeyHex || parsed.secretKey) {
        return "Raw ML-DSA-65 Secret Key JSON";
      }
      if (parsed.masterSeedHex || parsed.seedHex || parsed.privateKey) {
        return "Fortitude Master Seed JSON";
      }
    } catch {
      return null;
    }
    return null;
  }
  const clean = trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed.slice(2) : trimmed;
  if (/^[0-9a-fA-F]{64}$/.test(clean)) {
    return "32-Byte Fortitude Master Seed Hex";
  }
  return null;
}

/**
 * Imports a standalone Fortitude account from any of:
 * - A compact, checksummed `fortk1:...` private key token exported from Grexie Vault (or Honeypot)
 * - A Grexie Vault `fortitude-vault-recovery-v1` JSON recovery file (shielded v2 `forts2:` or legacy signing)
 * - A Grexie Vault `FortitudeWalletSecret` JSON (`{ version, alg, spendKey, viewingSeed, seed }`)
 * - A Rust `fort-crypto` `ShieldedWallet` JSON (`{ spend_key, viewing_key, identity_key }`) or `PqKeypair` JSON
 * - A 32-byte Fortitude master/seed hex key (64 hex chars, optional `0x` prefix), deriving
 *   ML-DSA-65 + ML-KEM-768 + Shielded Spend keys via Fortitude's canonical KDF
 * - Or a raw ML-DSA-65 JSON object `{ secretKeyHex, publicKeyHex }`
 */
export function importFortitudeFromKeyInput(rawInput: string): {
  account: FortitudeAccount;
  normalizedKeyHex: string;
} {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error("Enter a Vault fortk1:... token, recovery JSON, or 32-byte Fortitude seed hex.");
  }

  // 1. Compact checksummed Vault/Honeypot private key token (`fortk1:...`)
  if (trimmed.startsWith(FORTK1_PREFIX)) {
    const { kind, body } = decodeFortitudeKeyToken(trimmed);
    try {
      if (kind === FORTK1_KIND_SHIELDED_V3 || kind === FORTK1_KIND_LEGACY_WITH_AUX) {
        return buildFortitudeAccountFromSeeds({
          kind,
          spendKey: body.subarray(0, 32),
          viewingSeed: body.subarray(32, 96),
          identitySeed: body.subarray(96, 128),
        });
      }
      if (kind === FORTK1_KIND_SHIELDED_V3_NO_ID) {
        return buildFortitudeAccountFromSeeds({
          kind,
          spendKey: body.subarray(0, 32),
          viewingSeed: body.subarray(32, 96),
        });
      }
      return buildFortitudeAccountFromSeeds({
        kind: FORTK1_KIND_LEGACY_SIGNING,
        identitySeed: body.subarray(0, 32),
      });
    } finally {
      body.fill(0);
    }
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
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Invalid JSON Fortitude key object.");
    }

    // 2. Grexie Vault recovery export document (`fortitude-vault-recovery-v1`)
    if (parsed.format !== undefined) {
      if (parsed.format !== "fortitude-vault-recovery-v1") {
        throw new Error(`Unsupported Fortitude recovery file format "${String(parsed.format)}".`);
      }
      const walletKind = String(parsed.walletKind || "");
      const recvAddr = typeof parsed.receiving_address === "string" ? parsed.receiving_address.trim() : "";
      if (
        walletKind === "shielded-legacy" ||
        (walletKind === "shielded" &&
          (parsed.version === 1 || parsed.version === 2 || recvAddr.startsWith("forts1:") || recvAddr.startsWith("forts2:")))
      ) {
        throw new Error(
          "Legacy ML-KEM-768 / Goldilocks (forts1:/forts2:) Vault wallets are not supported on Protocol V16 / FIP-118. Create a canonical ML-KEM-1024 (forts3:) Fortitude wallet in Vault."
        );
      }

      if (walletKind === "shielded") {
        const vs = parsed.vaultSecret && typeof parsed.vaultSecret === "object" ? parsed.vaultSecret : null;
        const rw =
          parsed.fortCryptoShieldedWallet && typeof parsed.fortCryptoShieldedWallet === "object"
            ? parsed.fortCryptoShieldedWallet
            : null;
        if (!vs && !rw) {
          throw new Error("Vault recovery file is missing vaultSecret and fortCryptoShieldedWallet.");
        }
        if (vs && (vs.version === 1 || vs.version === 2)) {
          throw new Error(
            "Legacy ML-KEM-768 / Goldilocks (v1/v2) Vault wallets are not supported on Protocol V16 / FIP-118."
          );
        }
        let spendKey: Uint8Array | null = null;
        let viewingSeed: Uint8Array | null = null;
        let identitySeed: Uint8Array | null = null;
        let rwSpend: Uint8Array | null = null;
        let rwView: Uint8Array | null = null;
        let rwId: Uint8Array | null = null;
        try {
          if (vs) {
            if (vs.alg && vs.alg !== "ml-dsa-65" && vs.alg !== "MlDsa65") {
              throw new Error("Unsupported Fortitude algorithm (expected ml-dsa-65).");
            }
            spendKey = hexToExactBytes(vs.spendKey, 32, "vaultSecret.spendKey");
            viewingSeed = hexToExactBytes(vs.viewingSeed, 64, "vaultSecret.viewingSeed");
            if (typeof vs.seed === "string" && vs.seed.trim() !== "") {
              identitySeed = hexToExactBytes(vs.seed, 32, "vaultSecret.seed");
            }
          }
          let expectedViewingEk: Uint8Array | undefined;
          let expectedIdentityPk: Uint8Array | undefined;
          if (rw) {
            rwSpend = intsToExactBytes(rw.spend_key, 32, "fortCryptoShieldedWallet.spend_key");
            rwView = intsToExactBytes(rw.viewing_key?.seed, 64, "fortCryptoShieldedWallet.viewing_key.seed");
            if (spendKey && !bytesEqualConstantTime(spendKey, rwSpend)) {
              throw new Error("Vault recovery file spendKey mismatch between vaultSecret and fortCryptoShieldedWallet.");
            }
            if (viewingSeed && !bytesEqualConstantTime(viewingSeed, rwView)) {
              throw new Error("Vault recovery file viewingSeed mismatch between vaultSecret and fortCryptoShieldedWallet.");
            }
            if (!spendKey) spendKey = new Uint8Array(rwSpend);
            if (!viewingSeed) viewingSeed = new Uint8Array(rwView);
            if (Array.isArray(rw.viewing_key?.encapsulation_key) && rw.viewing_key.encapsulation_key.length > 0) {
              expectedViewingEk = intsToExactBytes(
                rw.viewing_key.encapsulation_key,
                1568,
                "fortCryptoShieldedWallet.viewing_key.encapsulation_key"
              );
            }
            if (rw.identity_key && typeof rw.identity_key === "object") {
              if (rw.identity_key.alg && rw.identity_key.alg !== "MlDsa65" && rw.identity_key.alg !== "ml-dsa-65") {
                throw new Error("Unsupported Fortitude identity_key algorithm (expected MlDsa65).");
              }
              rwId = intsToExactBytes(rw.identity_key.seed, 32, "fortCryptoShieldedWallet.identity_key.seed");
              if (identitySeed && !bytesEqualConstantTime(identitySeed, rwId)) {
                throw new Error("Vault recovery file identity seed mismatch.");
              }
              if (!identitySeed) identitySeed = new Uint8Array(rwId);
              if (Array.isArray(rw.identity_key.pubkey) && rw.identity_key.pubkey.length > 0) {
                expectedIdentityPk = intsToExactBytes(
                  rw.identity_key.pubkey,
                  1952,
                  "fortCryptoShieldedWallet.identity_key.pubkey"
                );
              }
            }
          }
          if (typeof parsed.viewing_ek === "string" && parsed.viewing_ek.trim() !== "") {
            const topEk = hexToExactBytes(parsed.viewing_ek, 1568, "viewing_ek");
            if (expectedViewingEk && !bytesEqualConstantTime(topEk, expectedViewingEk)) {
              throw new Error("Vault recovery file viewing_ek mismatch.");
            }
            expectedViewingEk = topEk;
          }
          const expectedSpendPk =
            typeof parsed.spend_pk === "string" && parsed.spend_pk.trim() !== ""
              ? hexToExactBytes(parsed.spend_pk, 32, "spend_pk")
              : undefined;
          return buildFortitudeAccountFromSeeds({
            kind: identitySeed ? FORTK1_KIND_SHIELDED_V3 : FORTK1_KIND_SHIELDED_V3_NO_ID,
            spendKey: spendKey!,
            viewingSeed: viewingSeed!,
            identitySeed: identitySeed ?? undefined,
            expectedViewingEk,
            expectedIdentityPk,
            expectedReceivingAddress: recvAddr || (typeof rw?.receiving_address === "string" ? rw.receiving_address : undefined),
            expectedDisplayId: typeof parsed.display_id === "string" ? parsed.display_id : undefined,
            expectedSpendPk,
          });
        } finally {
          spendKey?.fill(0);
          viewingSeed?.fill(0);
          identitySeed?.fill(0);
          rwSpend?.fill(0);
          rwView?.fill(0);
          rwId?.fill(0);
        }
      }

      if (walletKind === "legacy-signing") {
        const vs = parsed.vaultSecret && typeof parsed.vaultSecret === "object" ? parsed.vaultSecret : null;
        const kp =
          parsed.fortCryptoKeypair && typeof parsed.fortCryptoKeypair === "object"
            ? parsed.fortCryptoKeypair
            : null;
        if (!vs && !kp) {
          throw new Error("Legacy Vault recovery file is missing vaultSecret and fortCryptoKeypair.");
        }
        let identitySeed: Uint8Array | null = null;
        let spendKey: Uint8Array | null = null;
        let viewingSeed: Uint8Array | null = null;
        let kpSeed: Uint8Array | null = null;
        try {
          if (vs) {
            if (vs.alg && vs.alg !== "ml-dsa-65" && vs.alg !== "MlDsa65") {
              throw new Error("Unsupported Fortitude algorithm (expected ml-dsa-65).");
            }
            identitySeed = hexToExactBytes(vs.seed, 32, "vaultSecret.seed");
            if (typeof vs.spendKey === "string" && vs.spendKey.trim() !== "") {
              spendKey = hexToExactBytes(vs.spendKey, 32, "vaultSecret.spendKey");
            }
            if (typeof vs.viewingSeed === "string" && vs.viewingSeed.trim() !== "") {
              viewingSeed = hexToExactBytes(vs.viewingSeed, 64, "vaultSecret.viewingSeed");
            }
          }
          let expectedIdentityPk: Uint8Array | undefined;
          if (kp) {
            if (kp.alg && kp.alg !== "MlDsa65" && kp.alg !== "ml-dsa-65") {
              throw new Error("Unsupported legacy keypair algorithm (expected MlDsa65).");
            }
            kpSeed = intsToExactBytes(kp.seed, 32, "fortCryptoKeypair.seed");
            if (identitySeed && !bytesEqualConstantTime(identitySeed, kpSeed)) {
              throw new Error("Legacy Vault recovery file seed mismatch.");
            }
            if (!identitySeed) identitySeed = new Uint8Array(kpSeed);
            if (Array.isArray(kp.pubkey) && kp.pubkey.length > 0) {
              expectedIdentityPk = intsToExactBytes(kp.pubkey, 1952, "fortCryptoKeypair.pubkey");
            }
          }
          if (typeof parsed.public_key_hex === "string" && parsed.public_key_hex.trim() !== "") {
            const topPk = hexToExactBytes(parsed.public_key_hex, 1952, "public_key_hex");
            if (expectedIdentityPk && !bytesEqualConstantTime(topPk, expectedIdentityPk)) {
              throw new Error("Legacy Vault recovery file public_key_hex mismatch.");
            }
            expectedIdentityPk = topPk;
          }
          const hasAux = Boolean(spendKey && viewingSeed);
          return buildFortitudeAccountFromSeeds({
            kind: hasAux ? FORTK1_KIND_LEGACY_WITH_AUX : FORTK1_KIND_LEGACY_SIGNING,
            spendKey: hasAux ? spendKey! : undefined,
            viewingSeed: hasAux ? viewingSeed! : undefined,
            identitySeed: identitySeed!,
            expectedIdentityPk,
            expectedDisplayId: typeof parsed.display_id === "string" ? parsed.display_id : undefined,
          });
        } finally {
          identitySeed?.fill(0);
          spendKey?.fill(0);
          viewingSeed?.fill(0);
          kpSeed?.fill(0);
        }
      }

      throw new Error(`Unsupported Vault recovery walletKind "${walletKind}".`);
    }

    // 3. Vault `FortitudeWalletSecret` JSON (`{ version, alg, spendKey, viewingSeed, seed? }`)
    if ("spendKey" in parsed || "viewingSeed" in parsed) {
      if (parsed.version === 1 || parsed.version === 2) {
        throw new Error(
          "Legacy ML-KEM-768 / Goldilocks (v1/v2) Vault wallets are not supported on Protocol V16 / FIP-118. Create a canonical ML-KEM-1024 (forts3:) Fortitude wallet in Vault."
        );
      }
      if (parsed.alg && parsed.alg !== "ml-dsa-65" && parsed.alg !== "MlDsa65") {
        throw new Error("Unsupported Fortitude algorithm (expected ml-dsa-65).");
      }
      let spendKey: Uint8Array | null = null;
      let viewingSeed: Uint8Array | null = null;
      let identitySeed: Uint8Array | null = null;
      try {
        spendKey = hexToExactBytes(parsed.spendKey, 32, "spendKey");
        viewingSeed = hexToExactBytes(parsed.viewingSeed, 64, "viewingSeed");
        if (typeof parsed.seed === "string" && parsed.seed.trim() !== "") {
          identitySeed = hexToExactBytes(parsed.seed, 32, "seed");
        }
        return buildFortitudeAccountFromSeeds({
          kind: identitySeed ? FORTK1_KIND_SHIELDED_V3 : FORTK1_KIND_SHIELDED_V3_NO_ID,
          spendKey,
          viewingSeed,
          identitySeed: identitySeed ?? undefined,
        });
      } finally {
        spendKey?.fill(0);
        viewingSeed?.fill(0);
        identitySeed?.fill(0);
      }
    }

    // 4. Rust `fort-crypto` `ShieldedWallet` JSON (`{ spend_key, viewing_key, identity_key? }`)
    if ("spend_key" in parsed || "viewing_key" in parsed) {
      const recvAddr = typeof parsed.receiving_address === "string" ? parsed.receiving_address.trim() : "";
      if (recvAddr.startsWith("forts1:") || recvAddr.startsWith("forts2:")) {
        throw new Error(
          "Legacy ML-KEM-768 / Goldilocks (forts1:/forts2:) ShieldedWallet JSON is not supported on Protocol V16 / FIP-118."
        );
      }
      let spendKey: Uint8Array | null = null;
      let viewingSeed: Uint8Array | null = null;
      let identitySeed: Uint8Array | null = null;
      try {
        spendKey = intsToExactBytes(parsed.spend_key, 32, "spend_key");
        viewingSeed = intsToExactBytes(parsed.viewing_key?.seed, 64, "viewing_key.seed");
        let expectedViewingEk: Uint8Array | undefined;
        let expectedIdentityPk: Uint8Array | undefined;
        if (Array.isArray(parsed.viewing_key?.encapsulation_key) && parsed.viewing_key.encapsulation_key.length > 0) {
          expectedViewingEk = intsToExactBytes(
            parsed.viewing_key.encapsulation_key,
            1568,
            "viewing_key.encapsulation_key"
          );
        }
        if (parsed.identity_key && typeof parsed.identity_key === "object") {
          if (parsed.identity_key.alg && parsed.identity_key.alg !== "MlDsa65" && parsed.identity_key.alg !== "ml-dsa-65") {
            throw new Error("Unsupported Fortitude identity_key algorithm (expected MlDsa65).");
          }
          identitySeed = intsToExactBytes(parsed.identity_key.seed, 32, "identity_key.seed");
          if (Array.isArray(parsed.identity_key.pubkey) && parsed.identity_key.pubkey.length > 0) {
            expectedIdentityPk = intsToExactBytes(parsed.identity_key.pubkey, 1952, "identity_key.pubkey");
          }
        }
        return buildFortitudeAccountFromSeeds({
          kind: identitySeed ? FORTK1_KIND_SHIELDED_V3 : FORTK1_KIND_SHIELDED_V3_NO_ID,
          spendKey,
          viewingSeed,
          identitySeed: identitySeed ?? undefined,
          expectedViewingEk,
          expectedIdentityPk,
          expectedReceivingAddress: recvAddr || undefined,
          expectedDisplayId: typeof parsed.display_id === "string" ? parsed.display_id : undefined,
        });
      } finally {
        spendKey?.fill(0);
        viewingSeed?.fill(0);
        identitySeed?.fill(0);
      }
    }

    // 5. Rust `fort-crypto` `PqKeypair` JSON (`{ alg: "MlDsa65", seed: number[], pubkey?: number[] }`)
    if (Array.isArray(parsed.seed)) {
      if (parsed.alg && parsed.alg !== "MlDsa65" && parsed.alg !== "ml-dsa-65") {
        throw new Error("Unsupported Fortitude keypair algorithm (expected MlDsa65).");
      }
      const identitySeed = intsToExactBytes(parsed.seed, 32, "seed");
      try {
        const expectedIdentityPk =
          Array.isArray(parsed.pubkey) && parsed.pubkey.length > 0
            ? intsToExactBytes(parsed.pubkey, 1952, "pubkey")
            : undefined;
        return buildFortitudeAccountFromSeeds({
          kind: FORTK1_KIND_LEGACY_SIGNING,
          identitySeed,
          expectedIdentityPk,
        });
      } finally {
        identitySeed.fill(0);
      }
    }

    // 6. Legacy Vault signing-only ML-DSA-65 JSON (`{ alg: "ml-dsa-65", seed: "<64 hex>" }`)
    if (
      typeof parsed.seed === "string" &&
      !parsed.masterSeedHex &&
      !parsed.seedHex &&
      !parsed.privateKey &&
      !parsed.secretKey &&
      !parsed.secretKeyHex
    ) {
      if (parsed.alg && parsed.alg !== "ml-dsa-65" && parsed.alg !== "MlDsa65") {
        throw new Error("Unsupported Fortitude algorithm (expected ml-dsa-65).");
      }
      const identitySeed = hexToExactBytes(parsed.seed, 32, "seed");
      try {
        return buildFortitudeAccountFromSeeds({
          kind: FORTK1_KIND_LEGACY_SIGNING,
          identitySeed,
        });
      } finally {
        identitySeed.fill(0);
      }
    }

    // 7. Existing Honeypot JSON ({ masterSeedHex } / { seedHex } / { secretKeyHex, publicKeyHex })
    hex = String(
      parsed.masterSeedHex || parsed.seedHex || parsed.privateKey || parsed.secretKey || parsed.secretKeyHex || ""
    ).trim();
    if (parsed.publicKeyHex || parsed.publicKey) {
      explicitPubHex = String(parsed.publicKeyHex || parsed.publicKey).trim();
    }
  }

  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error(
      "Enter a Vault fortk1:... key token, Vault/fort-crypto JSON, or 64-char hex seed."
    );
  }

  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }

  if (bytes.length === 32) {
    try {
      if (isAllZeroBytes(bytes)) {
        throw new Error("Fortitude private seed cannot be all zeros.");
      }
      const account = deriveFortitudeFromMaster32(bytes, 0);
      return { account, normalizedKeyHex: clean.toLowerCase() };
    } finally {
      bytes.fill(0);
    }
  }

  // Raw ML-DSA-65 keypair JSON ({ secretKeyHex, publicKeyHex })
  if (bytes.length === 4032 && explicitPubHex) {
    const pubClean = explicitPubHex.startsWith("0x") || explicitPubHex.startsWith("0X")
      ? explicitPubHex.slice(2)
      : explicitPubHex;
    const pubBytes = libHexToBytes(pubClean);
    if (pubBytes.length !== 1952) {
      bytes.fill(0);
      throw new Error("Invalid ML-DSA-65 publicKeyHex length (expected 1952 bytes).");
    }
    const addressBytes = deriveFortAddressBytes(pubBytes);
    const address = encodeFortAddress(addressBytes);
    const sidecarInput = concatBytes(te.encode("fort:imported-sk:v1:"), bytes);
    const sidecarSeed = sha3_256(sidecarInput);
    const viewInput = concatBytes(DERIV_VIEWING_DOMAIN, sidecarSeed, u32le(0));
    const spendInput = concatBytes(DERIV_SPEND_DOMAIN, sidecarSeed, u32le(0));
    let viewSeed: Uint8Array | null = null;
    try {
      viewSeed = shake256(viewInput, { dkLen: 64 });
      const spendKey = shake256(spendInput, { dkLen: 32 });
      const kem = ml_kem1024.keygen(viewSeed);
      const account: FortitudeAccount = {
        accountIndex: 0,
        address,
        addressBytes,
        publicKey: pubBytes,
        secretKey: bytes,
        viewingEk: kem.publicKey,
        viewingDk: kem.secretKey,
        spendKey,
      };
      return {
        account,
        normalizedKeyHex: JSON.stringify({ secretKeyHex: clean.toLowerCase(), publicKeyHex: pubClean.toLowerCase() }),
      };
    } finally {
      sidecarInput.fill(0);
      sidecarSeed.fill(0);
      viewInput.fill(0);
      spendInput.fill(0);
      if (viewSeed) viewSeed.fill(0);
    }
  }

  throw new Error(
    `Expected a Vault fortk1:... token, Vault/fort-crypto JSON, 32-byte seed (64 hex chars), or JSON { secretKeyHex, publicKeyHex }; got ${bytes.length} bytes.`
  );
}
