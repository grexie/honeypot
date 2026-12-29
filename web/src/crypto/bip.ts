/**
 * Honeypot — Standardized BIP-39 / BIP-32 / BIP-44 Multi-Chain & Post-Quantum Fortitude Key Derivation
 *
 * - Generates 256-bit (24-word) standard BIP-39 mnemonics.
 * - Supports importing both 24-word (256-bit) and legacy 12-word (128-bit) BIP-39 mnemonics.
 * - Supports converting & upgrading 12-word seed phrases into true 256-bit 24-word seed phrases:
 *   1) Migration Upgrade: fresh 256-bit 24-word master mnemonic + legacy 12-word archive with 1-click sweep.
 *   2) Deterministic Entropy Extension: stretches 128-bit legacy entropy + 128-bit fresh CSPRNG salt into a
 *      valid 256-bit 24-word BIP-39 mnemonic (with optional legacy 12-word sidecar kept in vault).
 * - Standardized BIP-44 derivation paths:
 *   - EVM (Ethereum, BSC, Base, Polygon, Arbitrum, Optimism, Avalanche & Testnets): m/44'/60'/0'/0/{index}
 *   - Fortitude Post-Quantum (ML-DSA-65 + ML-KEM-768 + Shielded Spend):            m/44'/4077'/{index}'/0'/0'
 */

import { HDKey } from "@scure/bip32";
import {
  entropyToMnemonic,
  generateMnemonic,
  mnemonicToEntropy,
  mnemonicToSeedSync,
  validateMnemonic,
} from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { sha256 } from "@noble/hashes/sha256";
import { privateKeyToAccount } from "viem/accounts";
import {
  deriveFortitudeFromMaster32,
  exportFortitudeKeyTokenFromMaster32,
  importFortitudeFromKeyInput,
  FortitudeAccount,
} from "./fortitude";

export const EVM_BIP44_PREFIX = "m/44'/60'/0'/0";
export const FORTITUDE_COIN_TYPE = 4077;
export const FORTITUDE_BIP44_PREFIX = `m/44'/${FORTITUDE_COIN_TYPE}'`;

export interface DerivedWalletAccount {
  id: string;
  index: number;
  label: string;
  source: "primary24" | "legacy12" | "imported-seed" | "imported-evm" | "imported-fort";
  walletId?: string;
  wordCount?: 12 | 24;
  evmPath: string;
  evmAddress?: `0x${string}`;
  evmPrivateKeyHex?: `0x${string}`;
  fortPath: string;
  fortitude?: FortitudeAccount;
}

export function normalizeMnemonic(phrase: string): string {
  return phrase
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ");
}

export function generate24WordMnemonic(): string {
  return generateMnemonic(wordlist, 256);
}

export function isValidMnemonic(phrase: string): { valid: boolean; wordCount: number } {
  const norm = normalizeMnemonic(phrase);
  const words = norm ? norm.split(" ") : [];
  if (words.length !== 12 && words.length !== 24) {
    return { valid: false, wordCount: words.length };
  }
  return { valid: validateMnemonic(norm, wordlist), wordCount: words.length };
}

/**
 * Converts a 12-word (128-bit) BIP-39 mnemonic into a valid 24-word (256-bit) BIP-39 mnemonic
 * by combining the original 128-bit entropy with 128 bits of cryptographically secure fresh
 * entropy (or deterministic domain-separated extension if `mode === "deterministic"`).
 */
export function upgrade12WordTo24Word(
  mnemonic12: string,
  mode: "fresh-entropy" | "entropy-extend" = "fresh-entropy"
): {
  mnemonic24: string;
  entropyHex: string;
  legacyEntropyHex: string;
} {
  const norm = normalizeMnemonic(mnemonic12);
  const check = isValidMnemonic(norm);
  if (!check.valid || check.wordCount !== 12) {
    throw new Error("Please enter a valid 12-word BIP-39 seed phrase.");
  }
  const legacyEnt = mnemonicToEntropy(norm, wordlist); // 16 bytes (128 bits)
  let newEnt: Uint8Array = new Uint8Array(32);
  let extra: Uint8Array | null = null;
  try {
    if (mode === "entropy-extend") {
      // Prefix 16B legacy entropy + 16B fresh CSPRNG entropy => 32B (256-bit) valid BIP-39 24-word mnemonic
      extra = new Uint8Array(16);
      crypto.getRandomValues(extra);
      newEnt.set(legacyEnt, 0);
      newEnt.set(extra, 16);
    } else {
      // Recommended: 256 bits of completely fresh independent CSPRNG entropy
      crypto.getRandomValues(newEnt);
    }

    const mnemonic24 = entropyToMnemonic(newEnt, wordlist);
    return {
      mnemonic24,
      entropyHex: bytesToHex(newEnt),
      legacyEntropyHex: bytesToHex(legacyEnt),
    };
  } finally {
    legacyEnt.fill(0);
    newEnt.fill(0);
    if (extra) extra.fill(0);
  }
}

/**
 * Non-reversible vault lookup fingerprint derived from the master public key
 * (`SHA-256("honeypot:vault:fp:v1:" || masterPubKey)`). Never leaks private keys or seed words.
 */
export function computeSeedFingerprint(mnemonic: string, passphrase = ""): string {
  const seed = mnemonicToSeedSync(normalizeMnemonic(mnemonic), passphrase);
  let root: HDKey | null = null;
  try {
    root = HDKey.fromMasterSeed(seed);
    const pub = root.publicKey ?? new Uint8Array(33);
    const prefix = new TextEncoder().encode("honeypot:vault:fp:v1:");
    const combined = new Uint8Array(prefix.length + pub.length);
    combined.set(prefix, 0);
    combined.set(pub, prefix.length);
    return bytesToHex(sha256(combined));
  } finally {
    seed.fill(0);
    root?.privateKey?.fill(0);
    root?.chainCode?.fill(0);
  }
}

/**
 * Inflates BOTH the EVM account (`m/44'/60'/0'/0/{index}`) AND the Post-Quantum Fortitude account
 * (`m/44'/4077'/{index}'/0'/0'`) from a single BIP-39 mnemonic (24-word or 12-word).
 */
export function exportFortitudeKeyTokenFromMnemonic(
  mnemonic: string,
  index: number,
  passphrase = ""
): string {
  const norm = normalizeMnemonic(mnemonic);
  const seed = mnemonicToSeedSync(norm, passphrase);
  let root: HDKey | null = null;
  let fortChild: HDKey | null = null;
  try {
    root = HDKey.fromMasterSeed(seed);
    const fortPath = `${FORTITUDE_BIP44_PREFIX}/${index}'/0'/0'`;
    fortChild = root.derive(fortPath);
    if (!fortChild.privateKey) {
      throw new Error(`Failed to derive Fortitude seed at ${fortPath}`);
    }
    return exportFortitudeKeyTokenFromMaster32(fortChild.privateKey, index);
  } finally {
    seed.fill(0);
    root?.privateKey?.fill(0);
    root?.chainCode?.fill(0);
    fortChild?.privateKey?.fill(0);
    fortChild?.chainCode?.fill(0);
  }
}

export function deriveAccountAt(
  mnemonic: string,
  index: number,
  options: {
    id?: string;
    label?: string;
    source?: "primary24" | "legacy12" | "imported-seed";
    walletId?: string;
    wordCount?: 12 | 24;
    customEvmPath?: string;
    passphrase?: string;
  } = {}
): DerivedWalletAccount {
  const norm = normalizeMnemonic(mnemonic);
  const seed = mnemonicToSeedSync(norm, options.passphrase ?? "");
  let root: HDKey | null = null;
  let evmChild: HDKey | null = null;
  let fortChild: HDKey | null = null;
  try {
    root = HDKey.fromMasterSeed(seed);

    const evmPath = options.customEvmPath ?? `${EVM_BIP44_PREFIX}/${index}`;
    evmChild = root.derive(evmPath);
    if (!evmChild.privateKey) {
      throw new Error(`Failed to derive EVM private key at ${evmPath}`);
    }
    const evmPrivateKeyHex = `0x${bytesToHex(evmChild.privateKey)}` as `0x${string}`;
    const viemAcct = privateKeyToAccount(evmPrivateKeyHex);

    const fortPath = `${FORTITUDE_BIP44_PREFIX}/${index}'/0'/0'`;
    fortChild = root.derive(fortPath);
    if (!fortChild.privateKey) {
      throw new Error(`Failed to derive Fortitude seed at ${fortPath}`);
    }
    // Feed the hardened BIP-44 32-byte key into Fortitude's canonical SHAKE256 ML-DSA-65 / ML-KEM-768 KDF
    const fortitude = deriveFortitudeFromMaster32(fortChild.privateKey, index);

    const source = options.source ?? "primary24";
    const defaultLabel =
      source === "legacy12"
        ? `Legacy 12w #${index + 1}`
        : source === "imported-seed"
          ? `Imported Seed #${index + 1}`
          : `Account ${index + 1}`;

    return {
      id: options.id ?? `${source}:${index}`,
      index,
      label: options.label ?? defaultLabel,
      source,
      walletId: options.walletId,
      wordCount: options.wordCount,
      evmPath,
      evmAddress: viemAcct.address,
      evmPrivateKeyHex,
      fortPath,
      fortitude,
    };
  } finally {
    seed.fill(0);
    root?.privateKey?.fill(0);
    root?.chainCode?.fill(0);
    evmChild?.privateKey?.fill(0);
    evmChild?.chainCode?.fill(0);
    fortChild?.privateKey?.fill(0);
    fortChild?.chainCode?.fill(0);
  }
}

export function normalizeEvmPrivateKey(rawInput: string): `0x${string}` {
  const trimmed = rawInput.trim();
  const clean = trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed.slice(2) : trimmed;
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error("EVM private key must be 64 hexadecimal characters (32 bytes, optional 0x prefix).");
  }
  if (/^0+$/.test(clean)) {
    throw new Error("EVM private key cannot be all zeros.");
  }
  const normalized = `0x${clean.toLowerCase()}` as `0x${string}`;
  // Validate against secp256k1 curve order via viem
  privateKeyToAccount(normalized);
  return normalized;
}

export function importEvmPrivateKeyAccount(
  privateKeyInput: string,
  id: string,
  label: string
): DerivedWalletAccount {
  const evmPrivateKeyHex = normalizeEvmPrivateKey(privateKeyInput);
  const viemAcct = privateKeyToAccount(evmPrivateKeyHex);
  return {
    id: `imp_evm:${id}`,
    index: 0,
    label: label.trim() || "Imported EVM Key",
    source: "imported-evm",
    walletId: id,
    evmPath: "Imported EVM Key",
    evmAddress: viemAcct.address,
    evmPrivateKeyHex,
    fortPath: "",
  };
}

export function importFortitudePrivateKeyAccount(
  keyInput: string,
  id: string,
  label: string
): { account: DerivedWalletAccount; normalizedKeyHex: string } {
  const { account: fort, normalizedKeyHex } = importFortitudeFromKeyInput(keyInput);
  return {
    normalizedKeyHex,
    account: {
      id: `imp_fort:${id}`,
      index: 0,
      label: label.trim() || "Imported Fortitude Key",
      source: "imported-fort",
      walletId: id,
      evmPath: "",
      fortPath: "Imported Fortitude Key",
      fortitude: fort,
    },
  };
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) throw new Error("Invalid hex length");
  if (!/^[0-9a-fA-F]*$/.test(clean)) throw new Error("Invalid hex characters");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
