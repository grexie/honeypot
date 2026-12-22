/**
 * Honeypot — Client-Side EVM Transaction Signing, ERC-20 ABI & EIP-191 / EIP-712 Helpers
 */

import {
  encodeFunctionData,
  formatUnits,
  isAddress,
  parseAbi,
  parseUnits,
  type Hex,
  type TransactionSerializable,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";

export const ERC20_ABI = parseAbi([
  "function name() view returns (string)",
  "function symbol() view returns (string)",
  "function decimals() view returns (uint8)",
  "function balanceOf(address owner) view returns (uint256)",
  "function allowance(address owner, address spender) view returns (uint256)",
  "function approve(address spender, uint256 amount) returns (bool)",
  "function transfer(address to, uint256 amount) returns (bool)",
]);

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
  }
): Promise<Hex> {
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
          maxPriorityFeePerGas: tx.maxPriorityFeePerGas ?? tx.maxFeePerGas / 10n,
        }
      : {
          type: "legacy",
          chainId: tx.chainId,
          nonce: tx.nonce,
          to: tx.to,
          value: tx.value ?? 0n,
          data: tx.data ?? "0x",
          gas: tx.gas,
          gasPrice: tx.gasPrice ?? 2_000_000_000n,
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
