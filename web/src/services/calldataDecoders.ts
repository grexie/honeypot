/**
 * Honeypot — Shared EVM & FRC-20 Calldata Risk Decoders (`WALLET-008`)
 *
 * Strictly checks `>=` minimum length (never `===`!) and flags any unexpected trailing bytes
 * so a malicious dApp cannot bypass unlimited-approval or `setApprovalForAll` risk warnings
 * by appending a single extra `0x00` byte to standard ERC-20 / ERC-721 / FRC-20 calldata.
 */

import { bytesToHex, hexToBytes } from "../crypto/bip";
import { decodeU256Le, fip4Selector } from "../crypto/fortitude";

export interface DecodedEvmCall {
  action:
    | "approve"
    | "increaseAllowance"
    | "transfer"
    | "transferFrom"
    | "setApprovalForAll"
    | "permit"
    | "permit2Approve";
  target: string;
  fromAddr?: string;
  tokenAddr?: string;
  rawAmount?: bigint;
  deadline?: bigint;
  approvedBool?: boolean;
  isHighRisk: boolean;
  riskMessage?: string;
  trailingBytes: number;
}

export function decodeEvmCalldata(dataHex: unknown): DecodedEvmCall | null {
  if (typeof dataHex !== "string") return null;
  const clean = dataHex.trim().toLowerCase();
  if (!clean.startsWith("0x") || clean.length < 10 || clean.length % 2 !== 0) return null;
  const selector = clean.slice(0, 10);
  const body = clean.slice(10);
  if (!/^[0-9a-f]*$/.test(body)) return null;

  // approve(address,uint256) | transfer(address,uint256) | increaseAllowance(address,uint256)
  if (
    (selector === "0x095ea7b3" || selector === "0xa9059cbb" || selector === "0x39509351") &&
    body.length >= 128
  ) {
    const trailingBytes = (body.length - 128) / 2;
    const addrWord = body.slice(0, 64);
    const amtWord = body.slice(64, 128);
    const target = `0x${addrWord.slice(24)}`;
    const rawAmount = BigInt(`0x${amtWord}`);
    const isUnlimited =
      (selector === "0x095ea7b3" || selector === "0x39509351") && rawAmount >= 1n << 255n;
    const action =
      selector === "0x095ea7b3"
        ? "approve"
        : selector === "0x39509351"
          ? "increaseAllowance"
          : "transfer";
    const risks: string[] = [];
    if (isUnlimited) {
      risks.push(`Warning: This request grants unlimited ERC-20 spending allowance to ${target}.`);
    }
    if (trailingBytes > 0) {
      risks.push(
        `Warning: Calldata includes ${trailingBytes} unexpected trailing byte${trailingBytes === 1 ? "" : "s"} beyond standard ABI arguments.`
      );
    }
    return {
      action,
      target,
      rawAmount,
      isHighRisk: isUnlimited || trailingBytes > 0,
      riskMessage: risks.length > 0 ? risks.join(" ") : undefined,
      trailingBytes,
    };
  }

  // transferFrom(address,address,uint256)
  if (selector === "0x23b872dd" && body.length >= 192) {
    const trailingBytes = (body.length - 192) / 2;
    const fromAddr = `0x${body.slice(24, 64)}`;
    const target = `0x${body.slice(88, 128)}`;
    const rawAmount = BigInt(`0x${body.slice(128, 192)}`);
    return {
      action: "transferFrom",
      fromAddr,
      target,
      rawAmount,
      isHighRisk: trailingBytes > 0,
      riskMessage:
        trailingBytes > 0
          ? `Warning: transferFrom calldata includes ${trailingBytes} unexpected trailing byte${trailingBytes === 1 ? "" : "s"}.`
          : undefined,
      trailingBytes,
    };
  }

  // setApprovalForAll(address,bool)
  if (selector === "0xa22cb465" && body.length >= 128) {
    const trailingBytes = (body.length - 128) / 2;
    const target = `0x${body.slice(24, 64)}`;
    const approvedBool = BigInt(`0x${body.slice(64, 128)}`) !== 0n;
    const risks: string[] = [];
    if (approvedBool) {
      risks.push(
        `HIGH RISK: Grants operator ${target} full permission to transfer ALL NFTs/tokens in this collection!`
      );
    }
    if (trailingBytes > 0) {
      risks.push(
        `Warning: Calldata includes ${trailingBytes} unexpected trailing byte${trailingBytes === 1 ? "" : "s"}.`
      );
    }
    return {
      action: "setApprovalForAll",
      target,
      approvedBool,
      isHighRisk: approvedBool || trailingBytes > 0,
      riskMessage: risks.length > 0 ? risks.join(" ") : undefined,
      trailingBytes,
    };
  }

  // EIP-2612 permit(address owner,address spender,uint256 value,uint256 deadline,uint8 v,bytes32 r,bytes32 s) -> 0xd505accf
  if (selector === "0xd505accf" && body.length >= 448) {
    const trailingBytes = (body.length - 448) / 2;
    const fromAddr = `0x${body.slice(24, 64)}`;
    const target = `0x${body.slice(88, 128)}`;
    const rawAmount = BigInt(`0x${body.slice(128, 192)}`);
    const deadline = BigInt(`0x${body.slice(192, 256)}`);
    const isUnlimited = rawAmount >= 1n << 255n;
    const risks: string[] = [
      `EIP-2612 permit grants ${target} spending permission (${isUnlimited ? "UNLIMITED" : rawAmount.toString()} raw) without a separate approve() transaction.`,
    ];
    if (trailingBytes > 0) {
      risks.push(`Calldata includes ${trailingBytes} unexpected trailing bytes.`);
    }
    return {
      action: "permit",
      fromAddr,
      target,
      rawAmount,
      deadline,
      isHighRisk: true,
      riskMessage: risks.join(" "),
      trailingBytes,
    };
  }

  // DAI-style permit(address holder,address spender,uint256 nonce,uint256 expiry,bool allowed,uint8 v,bytes32 r,bytes32 s) -> 0x8fcbaf0c
  if (selector === "0x8fcbaf0c" && body.length >= 512) {
    const trailingBytes = (body.length - 512) / 2;
    const fromAddr = `0x${body.slice(24, 64)}`;
    const target = `0x${body.slice(88, 128)}`;
    const deadline = BigInt(`0x${body.slice(192, 256)}`);
    const approvedBool = BigInt(`0x${body.slice(256, 320)}`) !== 0n;
    return {
      action: "permit",
      fromAddr,
      target,
      deadline,
      approvedBool,
      isHighRisk: approvedBool || trailingBytes > 0,
      riskMessage: approvedBool
        ? `HIGH RISK: DAI-style permit() grants ${target} UNLIMITED token spending permission.`
        : undefined,
      trailingBytes,
    };
  }

  // Permit2 approve(address token,address spender,uint160 amount,uint48 expiration) -> 0x87517c45
  if (selector === "0x87517c45" && body.length >= 256) {
    const trailingBytes = (body.length - 256) / 2;
    const tokenAddr = `0x${body.slice(24, 64)}`;
    const target = `0x${body.slice(88, 128)}`;
    const rawAmount = BigInt(`0x${body.slice(128, 192)}`);
    const deadline = BigInt(`0x${body.slice(192, 256)}`);
    const isUnlimited = rawAmount >= (1n << 159n);
    const risks: string[] = [
      `Permit2 approval for token ${tokenAddr} to spender ${target} (${isUnlimited ? "MAX uint160" : rawAmount.toString()} raw).`,
    ];
    if (trailingBytes > 0) {
      risks.push(`Calldata includes ${trailingBytes} unexpected trailing bytes.`);
    }
    return {
      action: "permit2Approve",
      tokenAddr,
      target,
      rawAmount,
      deadline,
      isHighRisk: isUnlimited || trailingBytes > 0,
      riskMessage: risks.join(" "),
      trailingBytes,
    };
  }

  return null;
}

const FRC20_SEL_TRANSFER = bytesToHex(fip4Selector("transfer(tag32,uint256)"));
const FRC20_SEL_APPROVE = bytesToHex(fip4Selector("approve(tag32,uint256)"));
const FRC20_SEL_TRANSFER_FROM = bytesToHex(fip4Selector("transferFrom(tag32,tag32,uint256)"));
const FRC20_SEL_MINT = bytesToHex(fip4Selector("mint(tag32,uint256)"));
const FRC20_SEL_BURN = bytesToHex(fip4Selector("burn(uint256)"));

export interface DecodedFrc20Call {
  action: string;
  tagHex?: string;
  fromTagHex?: string;
  rawAmount?: bigint;
  isUnlimited?: boolean;
  trailingBytes: number;
}

export function decodeFrc20Calldata(raw: unknown): DecodedFrc20Call | null {
  let bytes: Uint8Array | null = null;
  if (raw instanceof Uint8Array) {
    bytes = raw;
  } else if (Array.isArray(raw)) {
    if (!raw.every((b) => typeof b === "number" && Number.isInteger(b) && b >= 0 && b <= 255)) {
      return null;
    }
    bytes = Uint8Array.from(raw);
  } else if (typeof raw === "string") {
    const clean = raw.trim().replace(/^0x/i, "");
    if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return null;
    bytes = hexToBytes(clean);
  }
  if (!bytes || bytes.length < 4) return null;
  const sel = bytesToHex(bytes.slice(0, 4));
  if (
    (sel === FRC20_SEL_TRANSFER || sel === FRC20_SEL_APPROVE || sel === FRC20_SEL_MINT) &&
    bytes.length >= 68
  ) {
    const tagHex = bytesToHex(bytes.slice(4, 36));
    const rawAmount = decodeU256Le(bytes.slice(36, 68));
    const action =
      sel === FRC20_SEL_TRANSFER
        ? "FRC-20 transfer()"
        : sel === FRC20_SEL_APPROVE
          ? "FRC-20 approve()"
          : "FRC-20 mint()";
    return {
      action,
      tagHex,
      rawAmount,
      isUnlimited: sel === FRC20_SEL_APPROVE && rawAmount >= 1n << 255n,
      trailingBytes: bytes.length - 68,
    };
  }
  if (sel === FRC20_SEL_TRANSFER_FROM && bytes.length >= 100) {
    return {
      action: "FRC-20 transferFrom()",
      fromTagHex: bytesToHex(bytes.slice(4, 36)),
      tagHex: bytesToHex(bytes.slice(36, 68)),
      rawAmount: decodeU256Le(bytes.slice(68, 100)),
      trailingBytes: bytes.length - 100,
    };
  }
  if (sel === FRC20_SEL_BURN && bytes.length >= 36) {
    return {
      action: "FRC-20 burn()",
      rawAmount: decodeU256Le(bytes.slice(4, 36)),
      trailingBytes: bytes.length - 36,
    };
  }
  return null;
}
