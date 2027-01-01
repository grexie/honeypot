/**
 * Honeypot — Client-Side EVM Transaction Signing, ERC-20 ABI & EIP-191 / EIP-712 Helpers
 */

import {
  decodeAbiParameters,
  encodeFunctionData,
  formatUnits,
  isAddress,
  parseAbi,
  parseUnits,
  type Hex,
  type TransactionSerializable,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  assertEvmTxFeeAllowed,
  type EvmChainFeeCapOverride,
  type EvmFeeConfirmation,
} from "../services/evmFeePolicy";

export const ERC20_ABI = parseAbi([
  "function name() view returns (string)",
  "function symbol() view returns (string)",
  "function decimals() view returns (uint8)",
  "function balanceOf(address owner) view returns (uint256)",
  "function allowance(address owner, address spender) view returns (uint256)",
  "function approve(address spender, uint256 amount) returns (bool)",
  "function transfer(address to, uint256 amount) returns (bool)",
]);

export function encodeErc20Decimals(): Hex {
  return encodeFunctionData({
    abi: ERC20_ABI,
    functionName: "decimals",
    args: [],
  });
}

export function encodeErc20Symbol(): Hex {
  return encodeFunctionData({
    abi: ERC20_ABI,
    functionName: "symbol",
    args: [],
  });
}

/** Decodes ABI-encoded uint8/uint256 ERC-20 `decimals()` return bytes. */
export function decodeErc20DecimalsResult(hex: string): number {
  const clean = hex.trim().toLowerCase();
  if (!clean.startsWith("0x") || clean.length < 66 || (clean.length - 2) % 64 !== 0) {
    throw new Error("Malformed ERC-20 decimals() return data.");
  }
  const val = BigInt(`0x${clean.slice(2, 66)}`);
  if (val < 0n || val > 36n) {
    throw new Error(`ERC-20 decimals() value out of safe range (0..36): ${val.toString()}.`);
  }
  return Number(val);
}

/** Decodes either standard ABI `string` OR legacy `bytes32` ERC-20 `symbol()` return bytes. */
export function decodeErc20SymbolResult(hex: string): string {
  const clean = hex.trim();
  if (!clean || clean === "0x") return "";
  try {
    const [sym] = decodeAbiParameters([{ type: "string" }], clean as Hex);
    if (typeof sym === "string" && sym.trim()) return sym.trim().slice(0, 32);
  } catch {
    // Fallback for MKR-style bytes32 symbol()
    if (/^0x[0-9a-fA-F]{64}$/.test(clean)) {
      const bytes = new Uint8Array(32);
      for (let i = 0; i < 32; i++) {
        bytes[i] = parseInt(clean.slice(2 + i * 2, 4 + i * 2), 16);
      }
      const trimmed = bytes.filter((b) => b !== 0);
      const decoded = new TextDecoder().decode(trimmed).trim();
      if (decoded) return decoded.slice(0, 32);
    }
  }
  return "";
}

export function isValidEvmAddress(addr: string): boolean {
  return isAddress(addr.trim());
}

export function encodeErc20BalanceOf(owner: `0x${string}`): Hex {
  return encodeFunctionData({
    abi: ERC20_ABI,
    functionName: "balanceOf",
    args: [owner],
  });
}

export function encodeErc20Allowance(owner: `0x${string}`, spender: `0x${string}`): Hex {
  return encodeFunctionData({
    abi: ERC20_ABI,
    functionName: "allowance",
    args: [owner, spender],
  });
}

export function encodeErc20Transfer(to: `0x${string}`, amount: bigint): Hex {
  return encodeFunctionData({
    abi: ERC20_ABI,
    functionName: "transfer",
    args: [to, amount],
  });
}

export function encodeErc20Approve(spender: `0x${string}`, amount: bigint): Hex {
  return encodeFunctionData({
    abi: ERC20_ABI,
    functionName: "approve",
    args: [spender, amount],
  });
}

export async function signEvmTransaction(
  privateKeyHex: `0x${string}`,
  tx: {
    chainId: number;
    to?: `0x${string}`;
    value?: bigint;
    data?: Hex;
    nonce: number;
    gas: bigint;
    maxFeePerGas?: bigint;
    maxPriorityFeePerGas?: bigint;
    gasPrice?: bigint;
    l1DataFeeWei?: bigint;
  },
  feeConfirmation: EvmFeeConfirmation,
  overrides?: Record<number, EvmChainFeeCapOverride> | null
): Promise<Hex> {
  // Mandatory `H2` / `P1-5` invariant guard: every EVM tx MUST carry a valid pre-sign
  // `feeConfirmation` whose ceiling covers `tx.gas * perGas + l1DataFeeWei` and complies with
  // the chain's active hard cap policy.
  assertEvmTxFeeAllowed(tx, feeConfirmation, overrides);

  const account = privateKeyToAccount(privateKeyHex);
  const serializable: TransactionSerializable =
    tx.maxFeePerGas !== undefined
      ? {
          type: "eip1559",
          chainId: tx.chainId,
          nonce: tx.nonce,
          to: tx.to,
          value: tx.value ?? 0n,
          data: tx.data ?? "0x",
          gas: tx.gas,
          maxFeePerGas: tx.maxFeePerGas,
          maxPriorityFeePerGas: tx.maxPriorityFeePerGas!,
        }
      : {
          type: "legacy",
          chainId: tx.chainId,
          nonce: tx.nonce,
          to: tx.to,
          value: tx.value ?? 0n,
          data: tx.data ?? "0x",
          gas: tx.gas,
          gasPrice: tx.gasPrice!,
        };
  return account.signTransaction(serializable);
}

export async function signPersonalMessage(
  privateKeyHex: `0x${string}`,
  message: string
): Promise<Hex> {
  const account = privateKeyToAccount(privateKeyHex);
  if (message.startsWith("0x") && /^0x[0-9a-fA-F]+$/.test(message) && message.length % 2 === 0) {
    return account.signMessage({ message: { raw: message as Hex } });
  }
  return account.signMessage({ message });
}

export async function signTypedDataV4(
  privateKeyHex: `0x${string}`,
  typedDataJson: string | Record<string, unknown>
): Promise<Hex> {
  const account = privateKeyToAccount(privateKeyHex);
  const parsed =
    typeof typedDataJson === "string" ? JSON.parse(typedDataJson) : typedDataJson;
  const types = { ...(parsed.types ?? {}) };
  delete types.EIP712Domain;
  return account.signTypedData({
    domain: parsed.domain ?? {},
    types,
    primaryType: parsed.primaryType,
    message: parsed.message ?? {},
  });
}

export function formatTokenBalance(raw: bigint, decimals: number, maxFrac = 6): string {
  const full = formatUnits(raw, decimals);
  const [intPart, fracPart] = full.split(".");
  if (!fracPart) return intPart;
  const trimmed = fracPart.slice(0, maxFrac).replace(/0+$/, "");
  return trimmed ? `${intPart}.${trimmed}` : intPart;
}

export function parseTokenAmount(input: string, decimals: number): bigint {
  const clean = input.trim();
  if (!clean || Number.isNaN(Number(clean)) || Number(clean) < 0) {
    throw new Error("Invalid token amount");
  }
  return parseUnits(clean, decimals);
}
