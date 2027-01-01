/**
 * Honeypot — Shared EVM & Fortitude v0.9.4 Calldata Clear-Signing & Risk Decoders (`WALLET-008`)
 *
 * Strictly checks `>=` minimum length (never `===`!) and flags unexpected trailing bytes
 * so a malicious dApp cannot bypass unlimited-approval or `setApprovalForAll` risk warnings
 * by appending a single extra `0x00` byte to standard ERC-20 / ERC-721 / FRC-20 calldata.
 *
 * Fortitude `v0.9.4` native `tag40` (`ft1...` Base36) decoding covers:
 * - FRC-20 (`0x4b0d7034`) + legacy `tag32` FRC-20 fallback
 * - GrexieVestingPool (`GrexieAdvisoryPool` & `GrexieInvestorPool`)
 * - FortitudeGrantsDAO
 * - FRC135AliasRegistry
 */

import { decodeFunctionData, isAddress, parseAbi, type Hex } from "viem";
import { bytesToHex, hexToBytes } from "../crypto/bip";
import {
  decodeU256Le,
  encodeFortAddress,
  encodeTag40Base36,
  fip4Selector,
  verifyTag40Bytes,
} from "../crypto/fortitude";
import type { PublicDisclosureInfo } from "./githubRationale";
import {
  FORT_AUTHORITY_REGISTRY_MAINNET_ADDR,
  FORT_AUTHORITY_REGISTRY_MARANAIA_ADDR,
  FORT_BUG_BOUNTY_MAINNET_ADDR,
  FORT_BUG_BOUNTY_MARANAIA_ADDR,
  FORT_LIQUIDITY_POOL_MAINNET_ADDR,
  FORT_LIQUIDITY_POOL_MARANAIA_ADDR,
} from "./tokens";

const td = new TextDecoder();

export const CANONICAL_PERMIT2_CONTRACT = "0x000000000022d473030f116ddee9f6b43ac78ba3";
const MAX_UINT160_UNLIMITED_THRESHOLD = 1n << 159n;
const MAX_UINT256_UNLIMITED_THRESHOLD = 1n << 255n;

const PERMIT2_CALLDATA_ABI = parseAbi([
  "function permit(address owner, ((address token, uint160 amount, uint48 expiration, uint48 nonce) details, address spender, uint256 sigDeadline) permitSingle, bytes signature)",
  "function permit(address owner, ((address token, uint160 amount, uint48 expiration, uint48 nonce)[] details, address spender, uint256 sigDeadline) permitBatch, bytes signature)",
  "function transferFrom((address from, address to, uint160 amount, address token)[] transferDetails)",
]);

export interface DecodedPermitEntry {
  token?: string;
  amount: string;
  isUnlimited: boolean;
  expiration?: string;
  expirationHuman?: string;
  nonce?: string;
  from?: string;
  to?: string;
}

export interface DecodedEvmCall {
  action:
    | "approve"
    | "increaseAllowance"
    | "transfer"
    | "transferFrom"
    | "setApprovalForAll"
    | "permit"
    | "permit2Approve"
    | "permit2PermitSingle"
    | "permit2PermitBatch"
    | "permit2TransferFromBatch";
  target: string;
  fromAddr?: string;
  tokenAddr?: string;
  rawAmount?: bigint;
  deadline?: bigint;
  approvedBool?: boolean;
  permitEntries?: DecodedPermitEntry[];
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
    const isUnlimited = rawAmount >= 1n << 159n;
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

  // Permit2 permit(address owner, PermitSingle permitSingle, bytes signature) -> 0x2b67b570
  // Permit2 permit(address owner, PermitBatch permitBatch, bytes signature) -> 0x2a2d80d1
  // Permit2 transferFrom(AllowanceTransferDetails[] transferDetails) -> 0x0d58b1db
  if (selector === "0x2b67b570" || selector === "0x2a2d80d1" || selector === "0x0d58b1db") {
    try {
      const dec = decodeFunctionData({
        abi: PERMIT2_CALLDATA_ABI,
        data: clean as Hex,
      });
      if (selector === "0x2b67b570") {
        const owner = String(dec.args[0] ?? "").toLowerCase();
        const ps = dec.args[1] as {
          details: { token: string; amount: bigint; expiration: number; nonce: number };
          spender: string;
          sigDeadline: bigint;
        };
        const token = String(ps.details.token).toLowerCase();
        const spender = String(ps.spender).toLowerCase();
        const rawAmount = BigInt(ps.details.amount);
        const expiration = BigInt(ps.details.expiration);
        const sigDeadline = BigInt(ps.sigDeadline);
        const isUnlimited = rawAmount >= MAX_UINT160_UNLIMITED_THRESHOLD;
        return {
          action: "permit2PermitSingle",
          fromAddr: owner,
          tokenAddr: token,
          target: spender,
          rawAmount,
          deadline: sigDeadline,
          permitEntries: [
            {
              token,
              amount: rawAmount.toString(),
              isUnlimited,
              expiration: expiration.toString(),
              expirationHuman: formatUnixTimestampHuman(expiration),
              nonce: String(ps.details.nonce),
            },
          ],
          isHighRisk: true,
          riskMessage: `HIGH RISK: Permit2 permit(PermitSingle) grants spender ${spender} ${isUnlimited ? "UNLIMITED (MAX uint160)" : `${rawAmount.toString()} raw`} allowance on token ${token}.`,
          trailingBytes: 0,
        };
      }
      if (selector === "0x2a2d80d1") {
        const owner = String(dec.args[0] ?? "").toLowerCase();
        const pb = dec.args[1] as {
          details: readonly { token: string; amount: bigint; expiration: number; nonce: number }[];
          spender: string;
          sigDeadline: bigint;
        };
        const spender = String(pb.spender).toLowerCase();
        const sigDeadline = BigInt(pb.sigDeadline);
        const entries: DecodedPermitEntry[] = (pb.details ?? []).map((d) => {
          const amt = BigInt(d.amount);
          const exp = BigInt(d.expiration);
          return {
            token: String(d.token).toLowerCase(),
            amount: amt.toString(),
            isUnlimited: amt >= MAX_UINT160_UNLIMITED_THRESHOLD,
            expiration: exp.toString(),
            expirationHuman: formatUnixTimestampHuman(exp),
            nonce: String(d.nonce),
          };
        });
        const anyUnlimited = entries.some((e) => e.isUnlimited);
        return {
          action: "permit2PermitBatch",
          fromAddr: owner,
          target: spender,
          deadline: sigDeadline,
          permitEntries: entries,
          isHighRisk: true,
          riskMessage: `HIGH RISK: Permit2 permit(PermitBatch) grants spender ${spender} allowances across ${entries.length} token(s)${anyUnlimited ? " including UNLIMITED (MAX uint160)" : ""}!`,
          trailingBytes: 0,
        };
      }
      // 0x0d58b1db: transferFrom(AllowanceTransferDetails[])
      const transfers = (dec.args[0] as readonly {
        from: string;
        to: string;
        amount: bigint;
        token: string;
      }[]) ?? [];
      const entries: DecodedPermitEntry[] = transfers.map((t) => {
        const amt = BigInt(t.amount);
        return {
          from: String(t.from).toLowerCase(),
          to: String(t.to).toLowerCase(),
          token: String(t.token).toLowerCase(),
          amount: amt.toString(),
          isUnlimited: amt >= MAX_UINT160_UNLIMITED_THRESHOLD,
        };
      });
      return {
        action: "permit2TransferFromBatch",
        target: entries[0]?.to ?? "",
        fromAddr: entries[0]?.from,
        tokenAddr: entries[0]?.token,
        permitEntries: entries,
        isHighRisk: true,
        riskMessage: `HIGH RISK: Permit2 batch transferFrom() moves ${entries.length} token transfer(s) using standing Permit2 allowances.`,
        trailingBytes: 0,
      };
    } catch {
      return {
        action:
          selector === "0x2b67b570"
            ? "permit2PermitSingle"
            : selector === "0x2a2d80d1"
              ? "permit2PermitBatch"
              : "permit2TransferFromBatch",
        target: "",
        isHighRisk: true,
        riskMessage: `HIGH RISK: Malformed or truncated Permit2 calldata (${selector}) — cannot clear-sign arguments safely.`,
        trailingBytes: 0,
      };
    }
  }

  return null;
}

/**
 * Safely parses an EVM JSON-RPC hex or decimal quantity (`0x`, `""`, `null`, `undefined` -> `0n`).
 * Rejects booleans, negative numbers, and malformed strings (WC edge-case guard).
 */
export function parseEvmHexQuantity(raw: unknown, label = "value"): bigint {
  if (raw === undefined || raw === null) return 0n;
  if (typeof raw === "boolean") {
    throw new Error(`Invalid ${label}: boolean value is not allowed.`);
  }
  if (typeof raw === "bigint") {
    if (raw < 0n) throw new Error(`${label} must be non-negative.`);
    return raw;
  }
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || !Number.isSafeInteger(raw) || raw < 0) {
      throw new Error(`Invalid numeric ${label}: ${String(raw)}.`);
    }
    return BigInt(raw);
  }
  if (typeof raw === "string") {
    const s = raw.trim();
    if (s === "" || s === "0x" || s === "0X") return 0n;
    if (/^0x[0-9a-fA-F]+$/.test(s) || /^\d+$/.test(s)) {
      return BigInt(s);
    }
  }
  throw new Error(`Malformed EVM ${label}: ${String(raw)}.`);
}

/**
 * Strictly parses an EIP-712 `domain.chainId`, explicitly rejecting boolean coercion
 * (`Number(true) === 1`), empty strings, NaN, floats, and non-positive values.
 */
export function parseStrictDomainChainId(raw: unknown): number | null {
  if (raw === undefined || raw === null || typeof raw === "boolean") return null;
  if (typeof raw === "number") {
    return Number.isSafeInteger(raw) && raw > 0 ? raw : null;
  }
  if (typeof raw === "bigint") {
    return raw > 0n && raw <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(raw) : null;
  }
  if (typeof raw === "string") {
    const s = raw.trim();
    if (!s) return null;
    if (/^0x[0-9a-fA-F]+$/.test(s)) {
      const bi = BigInt(s);
      return bi > 0n && bi <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(bi) : null;
    }
    if (/^\d+$/.test(s)) {
      const bi = BigInt(s);
      return bi > 0n && bi <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(bi) : null;
    }
  }
  return null;
}

export function formatUnixTimestampHuman(ts: bigint): string {
  if (ts <= 0n) return "0 (expired / immediate)";
  // Distinguish plausible unix seconds vs far-future / MAX_UINT48 / MAX_UINT256
  if (ts >= 253_402_300_800n) {
    return "Never (far-future / max timestamp)";
  }
  try {
    return new Date(Number(ts) * 1000).toISOString();
  } catch {
    return ts.toString();
  }
}

function parseUnsignedIntField(raw: unknown): bigint | null {
  if (raw === undefined || raw === null || typeof raw === "boolean") return null;
  if (typeof raw === "bigint") return raw >= 0n ? raw : null;
  if (typeof raw === "number") {
    return Number.isFinite(raw) && Number.isSafeInteger(raw) && raw >= 0 ? BigInt(raw) : null;
  }
  if (typeof raw === "string") {
    const s = raw.trim();
    if (!s) return null;
    if (/^\d+$/.test(s) || /^0x[0-9a-fA-F]+$/.test(s)) {
      return BigInt(s);
    }
  }
  return null;
}

export interface DecodedTypedDataSummary {
  primaryType: string;
  domainName?: string;
  verifyingContract?: string;
  domainChainId?: string;
  parsedDomainChainId?: number;
  requestedChainId?: number;
  missingChainId: boolean;
  invalidChainId: boolean;
  chainIdMismatch: boolean;
  isPermit: boolean;
  isCanonicalPermit2: boolean;
  permitKind?:
    | "PermitSingle"
    | "PermitBatch"
    | "PermitTransferFrom"
    | "PermitBatchTransferFrom"
    | "PermitWitnessTransferFrom"
    | "PermitBatchWitnessTransferFrom"
    | "DaiPermit"
    | "ERC2612Permit"
    | "GenericPermit";
  spender?: string;
  amount?: string;
  deadline?: string;
  deadlineHuman?: string;
  permitEntries: DecodedPermitEntry[];
  isUnlimited: boolean;
  isHighRisk: boolean;
  malformedPermit: boolean;
  blockReasons: string[];
  riskWarnings: string[];
}

/**
 * Inspects an EIP-712 `eth_signTypedData` / `eth_signTypedData_v4` request (`P2-7`):
 * - Decodes Permit2 `PermitSingle`, `PermitBatch`, `PermitTransferFrom`, `PermitBatchTransferFrom`,
 *   `PermitWitnessTransferFrom`, `PermitBatchWitnessTransferFrom`, DAI `Permit`, and ERC-2612 `Permit`.
 * - Detects canonical Permit2 `verifyingContract` (`0x000000000022d473030f116ddee9f6b43ac78ba3`)
 *   EVEN IF `primaryType` does not contain `"permit"`.
 * - Rejects boolean `domain.chainId` coercion, missing/mismatched `chainId`, and malformed or
 *   empty `PermitBatch.details` / `PermitBatchTransferFrom.permitted`.
 */
export function inspectTypedDataRequest(
  params: unknown[],
  requestedCaip2OrChainId?: string | number
): DecodedTypedDataSummary | null {
  try {
    const rawTyped = params[1] ?? params[0];
    const parsed = typeof rawTyped === "string" ? JSON.parse(rawTyped) : rawTyped;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;

    const domain = (
      parsed.domain && typeof parsed.domain === "object" && !Array.isArray(parsed.domain)
        ? parsed.domain
        : {}
    ) as Record<string, unknown>;
    const msg = (
      parsed.message && typeof parsed.message === "object" && !Array.isArray(parsed.message)
        ? parsed.message
        : {}
    ) as Record<string, unknown>;
    const primaryType = String(parsed.primaryType ?? "Unknown").trim() || "Unknown";

    const rawChainId = domain.chainId;
    const missingChainId = rawChainId === undefined || rawChainId === null || rawChainId === "";
    const parsedDomainChainId = missingChainId ? null : parseStrictDomainChainId(rawChainId);
    const invalidChainId = !missingChainId && parsedDomainChainId === null;

    let requestedChainId: number | undefined;
    if (typeof requestedCaip2OrChainId === "number" && Number.isSafeInteger(requestedCaip2OrChainId)) {
      requestedChainId = requestedCaip2OrChainId;
    } else if (typeof requestedCaip2OrChainId === "string") {
      const m = requestedCaip2OrChainId.trim().match(/^(?:eip155:)?(\d+)$/i);
      if (m) requestedChainId = Number(m[1]);
    }
    const chainIdMismatch =
      requestedChainId !== undefined &&
      parsedDomainChainId !== null &&
      parsedDomainChainId !== requestedChainId;

    const verifyingContract =
      typeof domain.verifyingContract === "string" && domain.verifyingContract.trim()
        ? domain.verifyingContract.trim()
        : undefined;
    const isCanonicalPermit2 =
      verifyingContract?.toLowerCase() === CANONICAL_PERMIT2_CONTRACT;

    const primaryLower = primaryType.toLowerCase();
    const looksLikePermit =
      isCanonicalPermit2 ||
      /permit/i.test(primaryType) ||
      (typeof msg.spender === "string" &&
        (msg.value !== undefined ||
          msg.amount !== undefined ||
          msg.details !== undefined ||
          msg.permitted !== undefined ||
          msg.allowed !== undefined));

    const blockReasons: string[] = [];
    const riskWarnings: string[] = [];
    if (missingChainId) {
      blockReasons.push("EIP-712 domain omits chainId (cross-chain signature replay risk).");
    } else if (invalidChainId) {
      blockReasons.push(
        `Invalid EIP-712 domain.chainId (${typeof rawChainId === "boolean" ? `boolean ${String(rawChainId)}` : String(rawChainId)}).`
      );
    } else if (chainIdMismatch) {
      blockReasons.push(
        `EIP-712 domain.chainId (${parsedDomainChainId}) does not match requested chain (${requestedChainId}).`
      );
    }

    let permitKind: DecodedTypedDataSummary["permitKind"];
    let spender: string | undefined;
    let amount: string | undefined;
    let deadline: string | undefined;
    let deadlineHuman: string | undefined;
    const permitEntries: DecodedPermitEntry[] = [];
    let isUnlimited = false;
    let malformedPermit = false;

    if (looksLikePermit) {
      const PERMIT2_DETAILS_PRIMARY = new Set(["permitsingle", "permitbatch"]);
      const PERMIT2_TRANSFER_PRIMARY = new Set([
        "permittransferfrom",
        "permitbatchtransferfrom",
        "permitwitnesstransferfrom",
        "permitbatchwitnesstransferfrom",
      ]);
      const CANONICAL_PERMIT2_PRIMARY = new Set([
        ...PERMIT2_DETAILS_PRIMARY,
        ...PERMIT2_TRANSFER_PRIMARY,
      ]);
      const typesObj =
        parsed.types && typeof parsed.types === "object" && !Array.isArray(parsed.types)
          ? (parsed.types as Record<string, unknown>)
          : null;

      // F8: On canonical Permit2 verifyingContract, allow ONLY the 6 canonical Permit2 primaryTypes
      // AND verify `parsed.types[primaryType]` declares the matching primary field (`details` vs `permitted`)!
      if (isCanonicalPermit2) {
        if (!CANONICAL_PERMIT2_PRIMARY.has(primaryLower)) {
          malformedPermit = true;
          blockReasons.push(
            `Blocked unsupported or spoofed Permit2 primaryType ("${primaryType}") targeting canonical Permit2 contract.`
          );
        } else {
          const rawPrimaryFields = typesObj?.[primaryType];
          const primaryFields = Array.isArray(rawPrimaryFields)
            ? rawPrimaryFields.filter(
                (f): f is { name?: unknown; type?: unknown } => Boolean(f) && typeof f === "object"
              )
            : null;
          const fieldNames = primaryFields
            ? new Set(
                primaryFields
                  .map((f) => (typeof f.name === "string" ? f.name : ""))
                  .filter(Boolean)
              )
            : null;
          const expectsDetails = PERMIT2_DETAILS_PRIMARY.has(primaryLower);
          const expectedField = expectsDetails ? "details" : "permitted";
          const forbiddenField = expectsDetails ? "permitted" : "details";
          if (!fieldNames || !fieldNames.has(expectedField) || fieldNames.has(forbiddenField)) {
            malformedPermit = true;
            blockReasons.push(
              `Permit2 EIP-712 types["${primaryType}"] is missing required "${expectedField}" field or contains conflicting "${forbiddenField}" field.`
            );
          }
        }
      }

      const hasDetailsField = msg.details !== undefined;
      const hasPermittedField = msg.permitted !== undefined;
      const hasAllowedField = msg.allowed !== undefined;
      const hasValueOrAmountField = msg.value !== undefined || msg.amount !== undefined;

      const hasDetailsArray = Array.isArray(msg.details);
      const hasDetailsObj =
        Boolean(msg.details) && typeof msg.details === "object" && !Array.isArray(msg.details);
      const hasPermittedArray = Array.isArray(msg.permitted);
      const hasPermittedObj =
        Boolean(msg.permitted) && typeof msg.permitted === "object" && !Array.isArray(msg.permitted);

      // F8: Dispatch STRICTLY by canonical `primaryType` FIRST; use structural heuristics ONLY for
      // unrecognized non-Permit2 `primaryType`s!
      let dispatchKind:
        | "PermitBatch"
        | "PermitSingle"
        | "PermitBatchTransferFrom"
        | "PermitBatchWitnessTransferFrom"
        | "PermitTransferFrom"
        | "PermitWitnessTransferFrom"
        | "DaiPermit"
        | "ERC2612Permit"
        | "UnsupportedPermit2"
        | "GenericPermit";

      if (primaryLower === "permitbatch") {
        dispatchKind = "PermitBatch";
      } else if (primaryLower === "permitsingle") {
        dispatchKind = "PermitSingle";
      } else if (primaryLower === "permitbatchtransferfrom") {
        dispatchKind = "PermitBatchTransferFrom";
      } else if (primaryLower === "permitbatchwitnesstransferfrom") {
        dispatchKind = "PermitBatchWitnessTransferFrom";
      } else if (primaryLower === "permittransferfrom") {
        dispatchKind = "PermitTransferFrom";
      } else if (primaryLower === "permitwitnesstransferfrom") {
        dispatchKind = "PermitWitnessTransferFrom";
      } else if (isCanonicalPermit2) {
        dispatchKind = "UnsupportedPermit2";
      } else if (primaryLower === "permit") {
        const isDaiShape =
          typeof msg.allowed === "boolean" ||
          msg.allowed !== undefined ||
          msg.holder !== undefined ||
          msg.expiry !== undefined;
        dispatchKind = isDaiShape ? "DaiPermit" : "ERC2612Permit";
      } else {
        // Unrecognized non-Permit2 primaryType: structural heuristic fallback
        if (hasDetailsArray) dispatchKind = "PermitBatch";
        else if (hasDetailsObj) dispatchKind = "PermitSingle";
        else if (hasPermittedArray) {
          dispatchKind = primaryLower.includes("witness")
            ? "PermitBatchWitnessTransferFrom"
            : "PermitBatchTransferFrom";
        } else if (hasPermittedObj) {
          dispatchKind = primaryLower.includes("witness")
            ? "PermitWitnessTransferFrom"
            : "PermitTransferFrom";
        } else if (
          typeof msg.allowed === "boolean" ||
          msg.allowed !== undefined ||
          msg.holder !== undefined ||
          msg.expiry !== undefined
        ) {
          dispatchKind = "DaiPermit";
        } else {
          dispatchKind = "GenericPermit";
        }
      }

      // F8: Reject conflicting cross-variant decoy fields in `message`!
      const assertNoConflictingFields = (variantLabel: string, conflicts: [string, boolean][]) => {
        const present = conflicts.filter(([, hit]) => hit).map(([name]) => name);
        if (present.length > 0) {
          malformedPermit = true;
          blockReasons.push(
            `Conflicting cross-variant permit field(s) [${present.join(", ")}] present on ${variantLabel} message (decoy confusion blocked).`
          );
        }
      };

      if (dispatchKind === "PermitBatch") {
        permitKind = "PermitBatch";
        assertNoConflictingFields("PermitBatch", [
          ["permitted", hasPermittedField],
          ["allowed", hasAllowedField],
          ["value/amount", hasValueOrAmountField],
        ]);
        const sp = typeof msg.spender === "string" ? msg.spender.trim() : "";
        if (!isAddress(sp)) {
          malformedPermit = true;
          blockReasons.push("PermitBatch is missing a valid spender address.");
        } else {
          spender = sp;
        }
        const sigDl = parseUnsignedIntField(msg.sigDeadline);
        if (sigDl === null) {
          malformedPermit = true;
          blockReasons.push("PermitBatch is missing a valid sigDeadline.");
        } else {
          deadline = sigDl.toString();
          deadlineHuman = formatUnixTimestampHuman(sigDl);
        }
        if (!Array.isArray(msg.details) || msg.details.length === 0) {
          malformedPermit = true;
          blockReasons.push("PermitBatch.details must be a non-empty array of token approvals.");
        } else {
          for (let i = 0; i < msg.details.length; i++) {
            const entry = msg.details[i] as Record<string, unknown> | null;
            if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
              malformedPermit = true;
              blockReasons.push(`PermitBatch.details[${i}] is malformed.`);
              continue;
            }
            const tok = typeof entry.token === "string" ? entry.token.trim() : "";
            const amtBi = parseUnsignedIntField(entry.amount);
            const expBi = parseUnsignedIntField(entry.expiration);
            if (!isAddress(tok) || amtBi === null || expBi === null) {
              malformedPermit = true;
              blockReasons.push(`PermitBatch.details[${i}] is missing valid token, amount, or expiration.`);
              continue;
            }
            const unlim = amtBi >= MAX_UINT160_UNLIMITED_THRESHOLD;
            if (unlim) isUnlimited = true;
            permitEntries.push({
              token: tok,
              amount: amtBi.toString(),
              isUnlimited: unlim,
              expiration: expBi.toString(),
              expirationHuman: formatUnixTimestampHuman(expBi),
              nonce: entry.nonce !== undefined ? String(entry.nonce) : undefined,
            });
          }
        }
        if (permitEntries.length > 0) {
          riskWarnings.push(
            `Permit2 Batch approval grants ${spender ?? "spender"} access to ${permitEntries.length} token(s)${isUnlimited ? " (INCLUDES UNLIMITED MAX_UINT160!)" : ""}.`
          );
        }
      } else if (dispatchKind === "PermitSingle") {
        permitKind = "PermitSingle";
        assertNoConflictingFields("PermitSingle", [
          ["permitted", hasPermittedField],
          ["allowed", hasAllowedField],
          ["value/amount", hasValueOrAmountField],
        ]);
        const sp = typeof msg.spender === "string" ? msg.spender.trim() : "";
        if (!isAddress(sp)) {
          malformedPermit = true;
          blockReasons.push("PermitSingle is missing a valid spender address.");
        } else {
          spender = sp;
        }
        const sigDl = parseUnsignedIntField(msg.sigDeadline);
        if (sigDl === null) {
          malformedPermit = true;
          blockReasons.push("PermitSingle is missing a valid sigDeadline.");
        } else {
          deadline = sigDl.toString();
          deadlineHuman = formatUnixTimestampHuman(sigDl);
        }
        const d =
          msg.details && typeof msg.details === "object" && !Array.isArray(msg.details)
            ? (msg.details as Record<string, unknown>)
            : null;
        const tok = typeof d?.token === "string" ? d.token.trim() : "";
        const amtBi = parseUnsignedIntField(d?.amount);
        const expBi = parseUnsignedIntField(d?.expiration);
        if (!d || !isAddress(tok) || amtBi === null || expBi === null) {
          malformedPermit = true;
          blockReasons.push("PermitSingle.details is missing valid token, amount, or expiration.");
        } else {
          const unlim = amtBi >= MAX_UINT160_UNLIMITED_THRESHOLD;
          isUnlimited = unlim;
          amount = amtBi.toString();
          permitEntries.push({
            token: tok,
            amount: amtBi.toString(),
            isUnlimited: unlim,
            expiration: expBi.toString(),
            expirationHuman: formatUnixTimestampHuman(expBi),
            nonce: d.nonce !== undefined ? String(d.nonce) : undefined,
          });
        }
      } else if (
        dispatchKind === "PermitBatchTransferFrom" ||
        dispatchKind === "PermitBatchWitnessTransferFrom"
      ) {
        permitKind = dispatchKind;
        assertNoConflictingFields(permitKind, [
          ["details", hasDetailsField],
          ["allowed", hasAllowedField],
          ["value/amount", hasValueOrAmountField],
        ]);
        const sp = typeof msg.spender === "string" ? msg.spender.trim() : "";
        if (!isAddress(sp)) {
          malformedPermit = true;
          blockReasons.push(`${permitKind} is missing a valid spender address.`);
        } else {
          spender = sp;
        }
        const dl = parseUnsignedIntField(msg.deadline);
        if (dl === null) {
          malformedPermit = true;
          blockReasons.push(`${permitKind} is missing a valid deadline.`);
        } else {
          deadline = dl.toString();
          deadlineHuman = formatUnixTimestampHuman(dl);
        }
        if (!Array.isArray(msg.permitted) || msg.permitted.length === 0) {
          malformedPermit = true;
          blockReasons.push(`${permitKind}.permitted must be a non-empty array.`);
        } else {
          for (let i = 0; i < msg.permitted.length; i++) {
            const entry = msg.permitted[i] as Record<string, unknown> | null;
            const tok = typeof entry?.token === "string" ? entry.token.trim() : "";
            const amtBi = parseUnsignedIntField(entry?.amount);
            if (!entry || typeof entry !== "object" || Array.isArray(entry) || !isAddress(tok) || amtBi === null) {
              malformedPermit = true;
              blockReasons.push(`${permitKind}.permitted[${i}] is missing valid token or amount.`);
              continue;
            }
            const unlim = amtBi >= MAX_UINT256_UNLIMITED_THRESHOLD;
            if (unlim) isUnlimited = true;
            permitEntries.push({
              token: tok,
              amount: amtBi.toString(),
              isUnlimited: unlim,
            });
          }
        }
      } else if (
        dispatchKind === "PermitTransferFrom" ||
        dispatchKind === "PermitWitnessTransferFrom"
      ) {
        permitKind = dispatchKind;
        assertNoConflictingFields(permitKind, [
          ["details", hasDetailsField],
          ["allowed", hasAllowedField],
          ["value/amount", hasValueOrAmountField],
        ]);
        const sp = typeof msg.spender === "string" ? msg.spender.trim() : "";
        if (!isAddress(sp)) {
          malformedPermit = true;
          blockReasons.push(`${permitKind} is missing a valid spender address.`);
        } else {
          spender = sp;
        }
        const dl = parseUnsignedIntField(msg.deadline);
        if (dl === null) {
          malformedPermit = true;
          blockReasons.push(`${permitKind} is missing a valid deadline.`);
        } else {
          deadline = dl.toString();
          deadlineHuman = formatUnixTimestampHuman(dl);
        }
        const p =
          msg.permitted && typeof msg.permitted === "object" && !Array.isArray(msg.permitted)
            ? (msg.permitted as Record<string, unknown>)
            : null;
        const tok = typeof p?.token === "string" ? p.token.trim() : "";
        const amtBi = parseUnsignedIntField(p?.amount);
        if (!p || !isAddress(tok) || amtBi === null) {
          malformedPermit = true;
          blockReasons.push(`${permitKind}.permitted is missing valid token or amount.`);
        } else {
          const unlim = amtBi >= MAX_UINT256_UNLIMITED_THRESHOLD;
          isUnlimited = unlim;
          amount = amtBi.toString();
          permitEntries.push({
            token: tok,
            amount: amtBi.toString(),
            isUnlimited: unlim,
          });
        }
      } else if (dispatchKind === "DaiPermit") {
        permitKind = "DaiPermit";
        assertNoConflictingFields("DaiPermit", [
          ["details", hasDetailsField],
          ["permitted", hasPermittedField],
          ["value/amount", hasValueOrAmountField],
        ]);
        const sp = typeof msg.spender === "string" ? msg.spender.trim() : "";
        if (!isAddress(sp)) {
          malformedPermit = true;
          blockReasons.push("DAI Permit is missing a valid spender address.");
        } else {
          spender = sp;
        }
        const exp = parseUnsignedIntField(msg.expiry);
        if (exp !== null) {
          deadline = exp.toString();
          // F9: DAI Permit `expiry === 0` means NEVER EXPIRES on-chain!
          deadlineHuman =
            exp === 0n
              ? "0 (Never expires — infinite DAI permit)"
              : formatUnixTimestampHuman(exp);
        }
        if (typeof msg.allowed !== "boolean") {
          malformedPermit = true;
          blockReasons.push("DAI Permit is missing boolean `allowed` field.");
        } else {
          isUnlimited = msg.allowed;
          amount = msg.allowed ? "UNLIMITED (allowed=true)" : "0 (revoke / allowed=false)";
          permitEntries.push({
            token: verifyingContract,
            amount,
            isUnlimited: msg.allowed,
            expiration: deadline,
            expirationHuman: deadlineHuman,
            nonce: msg.nonce !== undefined ? String(msg.nonce) : undefined,
          });
        }
      } else if (dispatchKind === "UnsupportedPermit2") {
        malformedPermit = true;
        // blockReason already pushed above in canonical Permit2 gate
      } else {
        // ERC-2612 Permit or GenericPermit
        permitKind = dispatchKind === "ERC2612Permit" ? "ERC2612Permit" : "GenericPermit";
        assertNoConflictingFields(permitKind, [
          ["details", hasDetailsField],
          ["permitted", hasPermittedField],
          ["allowed", hasAllowedField],
        ]);
        const sp = typeof msg.spender === "string" ? msg.spender.trim() : "";
        const valBi = parseUnsignedIntField(msg.value ?? msg.amount);
        const dl = parseUnsignedIntField(msg.deadline ?? msg.sigDeadline);
        if (!isAddress(sp) || valBi === null) {
          malformedPermit = true;
          blockReasons.push(
            `Permit request (${primaryType}) is missing a valid spender address or value/amount.`
          );
        } else {
          spender = sp;
          amount = valBi.toString();
          isUnlimited = valBi >= MAX_UINT256_UNLIMITED_THRESHOLD;
          if (dl !== null) {
            deadline = dl.toString();
            deadlineHuman = formatUnixTimestampHuman(dl);
          }
          permitEntries.push({
            token: verifyingContract,
            amount: valBi.toString(),
            isUnlimited,
            expiration: deadline,
            expirationHuman: deadlineHuman,
            nonce: msg.nonce !== undefined ? String(msg.nonce) : undefined,
          });
        }
      }
    }

    if (isCanonicalPermit2 && !/permit/i.test(primaryType)) {
      riskWarnings.push(
        `Canonical Permit2 contract detected even though primaryType is "${primaryType}".`
      );
    }
    if (isUnlimited) {
      riskWarnings.push(
        "UNLIMITED spending allowance requested — spender can move your entire balance of the approved token(s)!"
      );
    }

    return {
      primaryType,
      domainName: typeof domain.name === "string" ? domain.name : undefined,
      verifyingContract,
      domainChainId: missingChainId ? undefined : String(rawChainId),
      parsedDomainChainId: parsedDomainChainId ?? undefined,
      requestedChainId,
      missingChainId,
      invalidChainId,
      chainIdMismatch,
      isPermit: looksLikePermit,
      isCanonicalPermit2,
      permitKind,
      spender,
      amount,
      deadline,
      deadlineHuman,
      permitEntries,
      isUnlimited,
      isHighRisk: looksLikePermit || isUnlimited || isCanonicalPermit2 || malformedPermit,
      malformedPermit,
      blockReasons,
      riskWarnings,
    };
  } catch {
    return null;
  }
}

// --- Fortitude v0.9.4 FIP-4 Selectors ---

// FRC-20 (v0.9.4 tag40, interface ID 0x4b0d7034)
const FRC20_SEL_BALANCE_OF_40 = bytesToHex(fip4Selector("balanceOf(tag40)")); // 900a5b6b
const FRC20_SEL_TRANSFER_40 = bytesToHex(fip4Selector("transfer(tag40,uint256)")); // 0983a48d
const FRC20_SEL_APPROVE_40 = bytesToHex(fip4Selector("approve(tag40,uint256)")); // 3ae532dd
const FRC20_SEL_ALLOWANCE_40 = bytesToHex(fip4Selector("allowance(tag40,tag40)")); // c6a48dc1
const FRC20_SEL_TRANSFER_FROM_40 = bytesToHex(fip4Selector("transferFrom(tag40,tag40,uint256)")); // 62bc3bd8
const FRC20_SEL_TRANSFER_AND_CALL = bytesToHex(fip4Selector("transferAndCall(address,uint256,bytes)")); // 5c766278
const FRC20_SEL_FAUCET_DRIP_40 = bytesToHex(fip4Selector("faucetDrip(tag40)")); // a731138a
const FRC20_SEL_MINT_40 = bytesToHex(fip4Selector("mint(tag40,uint256)")); // 4e60af41
const FRC20_SEL_BURN = bytesToHex(fip4Selector("burn(uint256)")); // 1d5a4eb6

// Legacy FRC-20 (pre-v0.9.4 tag32 — retained for backward-compatible risk decoding)
const FRC20_SEL_TRANSFER_32 = bytesToHex(fip4Selector("transfer(tag32,uint256)"));
const FRC20_SEL_APPROVE_32 = bytesToHex(fip4Selector("approve(tag32,uint256)"));
const FRC20_SEL_TRANSFER_FROM_32 = bytesToHex(fip4Selector("transferFrom(tag32,tag32,uint256)"));
const FRC20_SEL_MINT_32 = bytesToHex(fip4Selector("mint(tag32,uint256)"));

// GrexieVestingPool (Advisory & Investor Pools)
const VEST_SEL_TRANSFER_ADMIN = bytesToHex(fip4Selector("transferAdmin(tag40)")); // 25e34ebb
const VEST_SEL_ACCEPT_ADMIN = bytesToHex(fip4Selector("acceptAdmin()")); // e162ada1
const VEST_SEL_ADD_BY_ADDRESS = bytesToHex(fip4Selector("addByAddress(address,uint128,string)")); // cb36a1c2
const VEST_SEL_ADD_BY_TAG = bytesToHex(fip4Selector("addByTag(tag40,uint128,string)")); // 589076ad
const VEST_SEL_ADD_BATCH = bytesToHex(fip4Selector("addBeneficiariesBatch(bytes)")); // d113cae2
const VEST_SEL_REMOVE_BENEFICIARY = bytesToHex(fip4Selector("removeBeneficiary(u64)")); // 1fb4a634
const VEST_SEL_BIND_WALLET = bytesToHex(fip4Selector("bindBeneficiaryWallet(address,bytes,bytes)")); // 0a72d787
const VEST_SEL_CLAIM_VESTED = bytesToHex(fip4Selector("claimVested(u64,uint128,bytes)")); // e4530fe0
const VEST_SEL_BIND_AND_CLAIM = bytesToHex(fip4Selector("bindAndClaimVested(u64,bytes,bytes,uint128,bytes)")); // 66fd7de5
const VEST_SEL_POOL_INFO = bytesToHex(fip4Selector("poolInfo()")); // 7d02e6c7
const VEST_SEL_BOUND_TAG_OF = bytesToHex(fip4Selector("boundTagOf(address)")); // 527b66f8

// FortitudeLiquidityPool (FIP-119 Immutable Genesis Liquidity Pool — v0.9.5)
const FLP_SEL_ISSUE_AND_WITHDRAW = bytesToHex(
  fip4Selector("issueAndWithdraw(u8,string,string,string,string,bytes32,uint128,bytes)")
); // 8b241973
const FLP_SEL_ISSUE_TO_RECIPIENT = bytesToHex(
  fip4Selector("issueToRecipient(u8,string,u8,bytes32,string,string,string,bytes32,uint128)")
); // 6979ddc2
const FLP_SEL_CANCEL_UNCLAIMED = bytesToHex(fip4Selector("cancelUnclaimedIssuance(u64)")); // 58cbdae1
const FLP_SEL_BIND_RECIPIENT = bytesToHex(fip4Selector("bindRecipientWallet(address,bytes,bytes)")); // 18938d16
const FLP_SEL_CLAIM_ISSUANCE = bytesToHex(fip4Selector("claimIssuance(u64,uint128,bytes)")); // 534ac463
const FLP_SEL_BIND_AND_CLAIM = bytesToHex(fip4Selector("bindAndClaimIssuance(u64,bytes,bytes,uint128,bytes)")); // 22559b08
const FLP_SEL_RETURN_FORT = bytesToHex(fip4Selector("returnFort(u64)")); // 1dc7b8a2
const FLP_SEL_REGISTER_LP = bytesToHex(fip4Selector("registerIssuanceLpToken(u64,address)")); // 1b625ced
const FLP_SEL_RETURN_LP = bytesToHex(fip4Selector("returnLpTokens(u64,address)")); // c6830e0c
const FLP_SEL_REDEEM_LP = bytesToHex(fip4Selector("redeemLpPosition(u64,address,address,bytes)")); // b99eebdd
const FLP_SEL_INIT_GENESIS = bytesToHex(fip4Selector("initWithGenesis(bytes32)")); // 8ea7fa72
// FortitudeLiquidityPool views
const FLP_SEL_AVAILABLE_FORT = bytesToHex(fip4Selector("availableFort()")); // c44e2b2b
const FLP_SEL_GET_ISSUANCE = bytesToHex(fip4Selector("getIssuance(u64)")); // 27b973af
const FLP_SEL_GET_DISCLOSURE = bytesToHex(fip4Selector("getIssuanceDisclosure(u64)")); // 24e05630
const FLP_SEL_GET_LP_HOLDING = bytesToHex(fip4Selector("getIssuanceLpHolding(u64,address)")); // 41d3abb3
const FLP_SEL_LIST_ISSUANCES = bytesToHex(fip4Selector("listIssuances(u64,u64)")); // e2362df8
const FLP_SEL_CHAIN_ID = bytesToHex(fip4Selector("chainId()")); // 0101332c
const FLP_SEL_GENESIS_HASH = bytesToHex(fip4Selector("genesisHash()")); // ab35892b
const FLP_SEL_ISSUER = bytesToHex(fip4Selector("issuer()")); // 800ec1ee
const FLP_SEL_POOL_CAP = bytesToHex(fip4Selector("poolCap()")); // 11ebd709
const FLP_SEL_TOTAL_DISBURSED = bytesToHex(fip4Selector("totalDisbursed()")); // 4b325383
const FLP_SEL_TOTAL_RESERVED = bytesToHex(fip4Selector("totalReserved()")); // 8d754f3a
const FLP_SEL_TOTAL_RETURNED = bytesToHex(fip4Selector("totalReturnedFort()")); // 6055c4eb
const FLP_SEL_TOTAL_CANCELLED = bytesToHex(fip4Selector("totalCancelled()")); // 30253542
const FLP_SEL_ISSUANCE_COUNT = bytesToHex(fip4Selector("issuanceCount()")); // 20aaafec

// FortitudeGrantsDAO — v0.9.5 (G1) Disclosure-Bearing Scheduled Bootstrap Actions (13 selectors)
const DAO_SEL_SCHEDULE_BOOTSTRAP = bytesToHex(
  fip4Selector("scheduleBootstrapAction(u8,u64,tag40,uint128,u64,u64,bytes32,string,string,string,bytes32)")
); // b9f2a0f6
const DAO_SEL_V095_AUTHORITY_AWARD = bytesToHex(
  fip4Selector("authorityAwardGrant(u64,string,string,string,bytes32)")
); // 5b0aae01
const DAO_SEL_V095_REVOKE_GRANT = bytesToHex(
  fip4Selector("revokeGrant(u64,bool,string,string,string,bytes32)")
); // 94facdc1
const DAO_SEL_V095_SET_REPUTATION = bytesToHex(
  fip4Selector("setReputation(tag40,u16,u64,u16,string,string,string,bytes32)")
); // 958a2be4
const DAO_SEL_V095_SLASH_VALIDATOR = bytesToHex(
  fip4Selector("slashValidatorStanding(tag40,string,string,string,bytes32)")
); // 31f7cffc
const DAO_SEL_V095_SET_POOL_CAP = bytesToHex(
  fip4Selector("setPoolQuarterlyCap(u8,uint128,string,string,string,bytes32)")
); // 8c33b65f
const DAO_SEL_V095_SET_GOV_PARAMS = bytesToHex(
  fip4Selector("setGovernanceParams(u64,u64,u16,u16,string,string,string,bytes32)")
); // c0df4181
const DAO_SEL_SCHEDULE_SET_MODERATOR = bytesToHex(
  fip4Selector("scheduleSetModerator(tag40,string,string,string,bytes32)")
); // 2a0ad14e
const DAO_SEL_SCHEDULE_UNBLACKLIST = bytesToHex(
  fip4Selector("scheduleUnblacklist(tag40,bytes32,string,string,string,bytes32)")
); // d62e0d1e
const DAO_SEL_SCHEDULE_TRANSFER_AUTH = bytesToHex(
  fip4Selector("scheduleTransferGrantAuthority(tag40,string,string,string,bytes32)")
); // dac5d53e
const DAO_SEL_SCHEDULE_BRIDGE_POOL4 = bytesToHex(
  fip4Selector("scheduleBridgePool4ToL1(bytes32,bytes32,bytes,bytes,string,string,string,bytes32)")
); // d29ff39b
const DAO_SEL_RECORD_SPONSORED_USAGE = bytesToHex(
  fip4Selector("recordSponsoredUsage(bytes32,uint128,string,string,string,bytes32)")
); // 2ce4a3f0
const DAO_SEL_SCHEDULE_SET_ALIAS_REG = bytesToHex(
  fip4Selector("scheduleSetAliasRegistry(address,string,string,string,bytes32)")
); // bc77d08b

// FortitudeGrantsDAO — v0.9.5 Governance, Bootstrap Lifecycle, Paged Tally & Milestone Selectors
const DAO_SEL_AUTHORITY_VETO_PROPOSAL = bytesToHex(fip4Selector("authorityVetoProposal(u64,string)")); // 569551b1
const DAO_SEL_AUTHORITY_VETO_BOOTSTRAP = bytesToHex(fip4Selector("authorityVetoBootstrapAction(u64,string)")); // c1426118
const DAO_SEL_CANCEL_BOOTSTRAP = bytesToHex(fip4Selector("cancelBootstrapAction(u64)")); // df2c94d2
const DAO_SEL_PUBLIC_VETO_BOOTSTRAP = bytesToHex(fip4Selector("publicVetoBootstrapAction(u64)")); // 413b7a30
const DAO_SEL_EXECUTE_BOOTSTRAP = bytesToHex(fip4Selector("executeBootstrapAction(u64)")); // cfbc9c57
const DAO_SEL_EXPIRE_BOOTSTRAP = bytesToHex(fip4Selector("expireBootstrapAction(u64)")); // 85f66b5a
const DAO_SEL_ACCEPT_GRANT_AUTH = bytesToHex(fip4Selector("acceptGrantAuthority(u64)")); // 267f5290
const DAO_SEL_EXPIRE_PROPOSAL = bytesToHex(fip4Selector("expireProposal(u64)")); // ce363d80
const DAO_SEL_FINALIZE_MILESTONE = bytesToHex(fip4Selector("finalizeMilestone(u64)")); // 2c9dfd25
const DAO_SEL_RECLAIM_EXPIRED_GRANT = bytesToHex(fip4Selector("reclaimExpiredGrant(u64)")); // cba6c7bb
const DAO_SEL_CLAIM_CHALLENGE_BOND_REFUND = bytesToHex(fip4Selector("claimChallengeBondRefund(u64,u8,bytes)")); // b654e831
const DAO_SEL_LINK_ALIAS = bytesToHex(fip4Selector("linkAlias(bytes32,bytes,bytes)")); // 84100c97
const DAO_SEL_ADVANCE_PROPOSAL_SNAPSHOT = bytesToHex(fip4Selector("advanceProposalSnapshot(u64,u64)")); // 7f6e5a4b
const DAO_SEL_ADVANCE_PROPOSAL_TALLY = bytesToHex(fip4Selector("advanceProposalTally(u64,u64)")); // 86b7c49f
const DAO_SEL_ADVANCE_BOOTSTRAP_SNAPSHOT = bytesToHex(fip4Selector("advanceBootstrapSnapshot(u64,u64)")); // 80036fd4
const DAO_SEL_ADVANCE_MILESTONE_SNAPSHOT = bytesToHex(fip4Selector("advanceMilestoneSnapshot(u64,u64)")); // 5d8e628c
const DAO_SEL_FUND_POOL = bytesToHex(fip4Selector("fundPool(u8)")); // 8d08d739
const DAO_SEL_QUEUE_PROPOSAL = bytesToHex(fip4Selector("queueProposal(u64)")); // c69d8495
const DAO_SEL_FINALIZE_AND_AWARD = bytesToHex(fip4Selector("finalizeAndAward(u64)")); // 9aa2f97c
const DAO_SEL_APPROVE_MILESTONE = bytesToHex(fip4Selector("approveMilestone(u64)")); // 27c22b2a
const DAO_SEL_CHALLENGE_MILESTONE = bytesToHex(fip4Selector("challengeMilestone(u64)")); // 6e7c72da
const DAO_SEL_RECLAIM_EXPIRED_SPONSORSHIP = bytesToHex(fip4Selector("reclaimExpiredSponsorship(bytes32)")); // 4f337f1c
const DAO_SEL_REFRESH_MY_ACTIVITY = bytesToHex(fip4Selector("refreshMyActivity()")); // 79bc382c
const DAO_SEL_LINK_DISPLAY_ADDR = bytesToHex(fip4Selector("linkDisplayAddress(bytes32,bytes,bytes)")); // 2d6e3c38
const DAO_SEL_SUBMIT_PROPOSAL = bytesToHex(
  fip4Selector("submitProposal(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128)")
); // a53fad65
const DAO_SEL_PROPOSE_BOUNTY_TOP_UP = bytesToHex(
  fip4Selector("proposeBountyTopUp(u8,uint128,u8)")
); // 7496cfb5
const DAO_SEL_SUBMIT_PROPOSAL_WITH_SPLIT = bytesToHex(
  fip4Selector(
    "submitProposalWithSplit(u8,string,string,bytes32,uint128,u16,u64,u64,u8,bytes32,uint128,uint128,address,u16,bytes)"
  )
); // 275a38d1
const DAO_SEL_GET_PROPOSAL_SPLIT = bytesToHex(
  fip4Selector("getProposalContractSplit(u64)")
); // 73a9254b

// GrexieAuthorityRegistry (FIP-120 / v0.9.5 Canonical Authority & Recovery Multisig Registry)
const GAR_SEL_INIT_GENESIS = bytesToHex(
  fip4Selector("initGenesis(u64,bytes,bytes,u8,bytes)")
); // 4af09924
const GAR_SEL_INIT_RECOVERY_TAGS = bytesToHex(
  fip4Selector("initRecoveryTags(u8,u8,bytes)")
); // 259116a7
const GAR_SEL_PROPOSE_BY_TAG = bytesToHex(
  fip4Selector("proposeAuthorityChangeByTag(u8,address,bytes40,bytes,u8,u8,string)")
); // f72598da
const GAR_SEL_PROPOSE_EMERGENCY_BY_TAG = bytesToHex(
  fip4Selector("proposeEmergencyRotationByTag(u8,address,bytes40,bytes,string)")
); // c7703737
const GAR_SEL_APPROVE_BY_TAG = bytesToHex(
  fip4Selector("approveAuthorityChangeByTag(u64)")
); // 319a770c
const GAR_SEL_CANCEL_BY_TAG = bytesToHex(
  fip4Selector("cancelAuthorityChangeByTag(u64,string)")
); // 66f01b25
const GAR_SEL_AUTH_EXT_CANCEL_BY_TAG = bytesToHex(
  fip4Selector("authorizeExternalCancelByTag(address,bytes32)")
); // a3f19161
const GAR_SEL_CONSUME_EXT_CANCEL_BY_TAG = bytesToHex(
  fip4Selector("consumeExternalCancelByTag(bytes32)")
); // 485f4921
const GAR_SEL_PROPOSE_CHANGE = bytesToHex(
  fip4Selector("proposeAuthorityChange(u8,address,bytes40,bytes,u8,string,bytes,bytes)")
); // 4208b6d1
const GAR_SEL_PROPOSE_EMERGENCY = bytesToHex(
  fip4Selector("proposeEmergencyRotation(u8,address,bytes40,bytes,string,bytes,bytes)")
); // cc67783b
const GAR_SEL_EXECUTE_CHANGE = bytesToHex(
  fip4Selector("executeAuthorityChange(u64)")
); // fe674eb2
const GAR_SEL_CANCEL_CHANGE = bytesToHex(
  fip4Selector("cancelAuthorityChange(u64,string,bytes,bytes)")
); // 59873ca8
const GAR_SEL_VERIFY_REC_CANCEL = bytesToHex(
  fip4Selector("verifyAndRecordRecoveryCancel(bytes32,bytes,bytes)")
); // a27719e2
// GrexieAuthorityRegistry views
const GAR_SEL_AUTHORITY_OF = bytesToHex(fip4Selector("authorityOf(bytes40)")); // 65c4e4f2
const GAR_SEL_IS_OPERATIONAL = bytesToHex(fip4Selector("isOperational(bytes40,bytes40)")); // 3431d834
const GAR_SEL_IS_RECOVERY = bytesToHex(fip4Selector("isRecovery(bytes40,bytes40)")); // b024a0b7
const GAR_SEL_RECOVERY_TAG_CONFIG = bytesToHex(fip4Selector("recoveryTagConfig()")); // dfb5139c
const GAR_SEL_RECOVERY_TAG_AT = bytesToHex(fip4Selector("recoveryTagAt(u8)")); // ef3b15dd
const GAR_SEL_PROPOSAL_APPROVAL_STATUS = bytesToHex(fip4Selector("proposalApprovalStatus(u64)")); // 5f03a513
const GAR_SEL_AUTHORITY_EPOCH_OF = bytesToHex(fip4Selector("authorityEpochOf(bytes40)")); // b7de8fd3
const GAR_SEL_DEV_TREASURY_DEST = bytesToHex(fip4Selector("devTreasuryDestination()")); // 3883cab8
const GAR_SEL_RECOVERY_CONFIG = bytesToHex(fip4Selector("recoveryConfig()")); // 679d8095
const GAR_SEL_RECOVERY_KEY_AT = bytesToHex(fip4Selector("recoveryKeyAt(u8)")); // 5db4abed
const GAR_SEL_GET_PROPOSAL = bytesToHex(fip4Selector("getProposal(u64)")); // c94720e8

// FortitudeBugBountyPayout (FIP-120 / v0.9.5 Bug Bounty Treasury & Discretionary Tip Engine)
const BTY_SEL_INIT_PROXY_CORE = bytesToHex(
  fip4Selector("initProxyCore(u64,address,address,u64,uint128,uint128,bytes)")
); // 10c0db9a
const BTY_SEL_TOP_UP_POST_MAINNET = bytesToHex(fip4Selector("topUpPostMainnet()")); // 2d035d66
const BTY_SEL_TOP_UP_FROM_DAO = bytesToHex(fip4Selector("topUpFromDao(u8)")); // b3ac003e
const BTY_SEL_SYNC_VESTING = bytesToHex(fip4Selector("syncBountyVesting()")); // 97c7176b
const BTY_SEL_IMPORT_PRE_ANCHORS = bytesToHex(
  fip4Selector("importPreMainnetAnchors(bytes,bytes)")
); // 84d44f24
const BTY_SEL_FINALIZE_PRE_IMPORT = bytesToHex(
  fip4Selector("finalizePreMainnetImport(u32,string,bytes32,bytes)")
); // a05f3e39
const BTY_SEL_ANCHOR_REPORTS = bytesToHex(
  fip4Selector("anchorReports(bytes32,u32,bytes)")
); // 054be128
const BTY_SEL_AMEND_PAYEE = bytesToHex(
  fip4Selector("amendPayee(bytes32,bytes32,u64,bytes,bytes)")
); // e9bdf7e2
const BTY_SEL_SCHEDULE_PAYOUT = bytesToHex(
  fip4Selector("schedulePayout(bytes32,bytes32,bytes32[],u64,bool,u8,uint128,bytes32,bytes32,bytes32,bytes32,bytes)")
); // ffaaf991
const BTY_SEL_WITHDRAW_PENDING = bytesToHex(fip4Selector("withdrawPending(u64,bytes)")); // 6ce2561a
const BTY_SEL_EXPIRE_PENDING = bytesToHex(fip4Selector("expirePendingPayout(u64)")); // ec6b8a13
const BTY_SEL_AUTHORIZE_BATCH = bytesToHex(fip4Selector("authorizeBatch(bytes,u64,bytes)")); // b219822c
const BTY_SEL_CANCEL_PAYOUT = bytesToHex(
  fip4Selector("cancelPayout(u64,string,u8,bytes,bytes)")
); // e63c4665
const BTY_SEL_PUBLISH_PAYOUT = bytesToHex(
  fip4Selector("publishPayout(u64,string,string,string,bytes32,u8,string,bytes,bytes32,bytes32,bytes32,bytes32,bytes32,bytes)")
); // 4c1214cd
const BTY_SEL_CLAIM_PAYOUT = bytesToHex(fip4Selector("claimPayout(u64,bytes,bytes)")); // 3c5c4ffa
const BTY_SEL_REGISTER_OPENING = bytesToHex(
  fip4Selector("registerReportOpening(bytes32,bool,bytes32,bytes32,bytes32,bytes32)")
); // b54c39f8
const BTY_SEL_SCHEDULE_TIP = bytesToHex(
  fip4Selector("scheduleTip(bytes32,bytes32[],u64,bytes32,bytes32,u8,uint128,u64,string,string,string,bytes32,bytes)")
); // c9190117
const BTY_SEL_WITHDRAW_PENDING_TIP = bytesToHex(fip4Selector("withdrawPendingTip(u64,bytes)")); // c8751f7f
const BTY_SEL_EXPIRE_PENDING_TIP = bytesToHex(fip4Selector("expirePendingTip(u64)")); // 008631cf
const BTY_SEL_AUTHORIZE_TIP_BATCH = bytesToHex(
  fip4Selector("authorizeTipBatch(bytes,u64,bytes)")
); // 7e334549
const BTY_SEL_CANCEL_TIP = bytesToHex(fip4Selector("cancelTip(u64,string,u8,bytes,bytes)")); // 7414f525
const BTY_SEL_CLAIM_TIP = bytesToHex(fip4Selector("claimTip(u64,bytes,bytes)")); // 30d6019e
const BTY_SEL_SCHEDULE_REWARD_TABLE = bytesToHex(fip4Selector("scheduleRewardTable(bytes)")); // 4b870277
const BTY_SEL_REVOKE_REWARD_TABLE = bytesToHex(
  fip4Selector("revokeRewardTable(string,bytes,bytes)")
); // cdc207b4
const BTY_SEL_EXECUTE_REWARD_TABLE = bytesToHex(fip4Selector("executeRewardTable()")); // 7059df1a
const BTY_SEL_SCHEDULE_UPGRADE = bytesToHex(
  fip4Selector("scheduleUpgrade(address,string,string,string,u32)")
); // 73df419d
const BTY_SEL_REVOKE_UPGRADE = bytesToHex(fip4Selector("revokeUpgrade(string,bytes,bytes)")); // 8a6cbbae
const BTY_SEL_EXECUTE_UPGRADE = bytesToHex(fip4Selector("executeUpgrade()")); // 80f9f23f
const BTY_SEL_SCHEDULE_BACKEND_KEY = bytesToHex(
  fip4Selector("scheduleBackendKeyRotation(bytes)")
); // 63d90e36
const BTY_SEL_CANCEL_BACKEND_KEY = bytesToHex(
  fip4Selector("cancelBackendKeyRotation(string,bytes,bytes)")
); // 45ea1c52
const BTY_SEL_EXECUTE_BACKEND_KEY = bytesToHex(fip4Selector("executeBackendKeyRotation()")); // ddd32c1f
const BTY_SEL_CLOSE_PRE_REPORT = bytesToHex(
  fip4Selector("closePreMainnetReport(bytes32,u8,bytes)")
); // 0a3615a7
const BTY_SEL_ROLLOVER_PRE = bytesToHex(fip4Selector("rolloverPreMainnet()")); // 4c8b5153
// FortitudeBugBountyPayout views
const BTY_SEL_BUCKET_BALANCES = bytesToHex(fip4Selector("bucketBalances()")); // f7ed940e
const BTY_SEL_GET_REWARD_BAND = bytesToHex(fip4Selector("getRewardBand(u64,bool,u8)")); // 35631e91
const BTY_SEL_GET_ANCHOR = bytesToHex(fip4Selector("getAnchor(bytes32)")); // 5f2ba9f7
const BTY_SEL_GET_ANCHOR_TSA = bytesToHex(fip4Selector("getAnchorBlockTsa(bytes32)")); // 48fc7076
const BTY_SEL_LATEST_AMENDMENT = bytesToHex(fip4Selector("latestPayeeAmendment(bytes32,bytes32)")); // 0c6b2145
const BTY_SEL_GET_PAYOUT = bytesToHex(fip4Selector("getPayout(u64)")); // 050de7d5
const BTY_SEL_GET_PAYOUT_DISC = bytesToHex(fip4Selector("getPayoutDisclosure(u64)")); // e5bf2903
const BTY_SEL_IS_REPORT_PAID = bytesToHex(fip4Selector("isReportPaid(bytes32)")); // 7f382023
const BTY_SEL_GET_TIP = bytesToHex(fip4Selector("getTip(u64)")); // 90921ca2
const BTY_SEL_GET_TIP_DISC = bytesToHex(fip4Selector("getTipDisclosure(u64)")); // 51a19f6b
const BTY_SEL_AUTHORITY_REGISTRY = bytesToHex(fip4Selector("authorityRegistry()")); // be1d26f0

// FortitudeGrantsDAO (pre-v0.9.5 / shared selectors)
const DAO_SEL_TRANSFER_AUTHORITY = bytesToHex(fip4Selector("transferGrantAuthority(tag40)")); // b8e1ea4e
const DAO_SEL_SET_REPUTATION = bytesToHex(fip4Selector("setReputation(tag40,u16,u64,u16)")); // c5191f97
const DAO_SEL_SLASH_VALIDATOR = bytesToHex(fip4Selector("slashValidatorStanding(tag40)")); // 39beeb69
const DAO_SEL_SYNC_DECAYED = bytesToHex(fip4Selector("syncDecayedReputation(tag40)")); // 987e3d74
const DAO_SEL_PROPOSE_GOV = bytesToHex(fip4Selector("proposeGovAction(u8,tag40,u16,u64,u16)")); // db64b790
const DAO_SEL_EXEC_GOV = bytesToHex(fip4Selector("govUpdateReputation(u64)")); // 56c01fdb
const DAO_SEL_SET_MODERATOR = bytesToHex(fip4Selector("setModerator(tag40,bool)")); // 730e879e
const DAO_SEL_SET_BLACKLIST = bytesToHex(fip4Selector("setProposalBlacklist(tag40,bool)")); // d5da03cb
const DAO_SEL_SET_DISPLAY_BLACKLIST = bytesToHex(fip4Selector("setDisplayAddrProposalBlacklist(bytes32,bool)")); // 34bb24d4
const DAO_SEL_EFFECTIVE_VOTING_POWER = bytesToHex(fip4Selector("effectiveVotingPower(tag40)")); // ee3cc61a
const DAO_SEL_ENABLE_PERMISSIONLESS = bytesToHex(fip4Selector("enablePermissionlessDaoMode()")); // 76e85611
const DAO_SEL_RENOUNCE_AUTHORITY = bytesToHex(fip4Selector("renounceGrantAuthority()")); // 0f9f6d74
const DAO_SEL_SET_GOV_PARAMS = bytesToHex(fip4Selector("setGovernanceParams(u64,u64,u16,u16)")); // 3bfa3ea9
const DAO_SEL_EXEC_GOV_PARAMS = bytesToHex(fip4Selector("executeGovernanceParams()")); // e1b1cf1b
const DAO_SEL_SET_POOL_CAP = bytesToHex(fip4Selector("setPoolQuarterlyCap(u8,uint128)")); // 2c0ea923
const DAO_SEL_VETO_PROPOSAL = bytesToHex(fip4Selector("vetoProposal(u64)")); // 43c264a0
const DAO_SEL_AUTHORITY_AWARD = bytesToHex(fip4Selector("authorityAwardGrant(u64)")); // 3cda9d8a
const DAO_SEL_REVOKE_GRANT = bytesToHex(fip4Selector("revokeGrant(u64,bool)")); // 09aa65b5
const DAO_SEL_VOTE_REVOKE_GRANT = bytesToHex(fip4Selector("voteRevokeGrant(u64,bool)")); // ecdea539
const DAO_SEL_CAST_VOTE = bytesToHex(fip4Selector("castVote(u64,u8)")); // 181cef6b
const DAO_SEL_CLAIM_GRANT_VESTED = bytesToHex(fip4Selector("claimGrantVested(u64,uint128,bytes)")); // e1903aa4
const DAO_SEL_BRIDGE_POOL4 = bytesToHex(fip4Selector("bridgePool4ToL1(bytes32,bytes32,bytes,bytes)")); // 261ab15d

// FRC135AliasRegistry
const ALIAS_SEL_PROPOSE_OWNERSHIP = bytesToHex(fip4Selector("proposeOwnership(bytes32,tag40)")); // d314cbd8
const ALIAS_SEL_ACCEPT_OWNERSHIP = bytesToHex(fip4Selector("acceptOwnership(bytes32)")); // 892e7c03
const ALIAS_SEL_ROTATE = bytesToHex(fip4Selector("rotate(bytes32,bytes,bytes4)")); // da8aec2d
const ALIAS_SEL_REVOKE = bytesToHex(fip4Selector("revoke(bytes32)")); // d409c048
const ALIAS_SEL_ROTATE_SIGNED = bytesToHex(fip4Selector("rotateSigned(bytes32,bytes,bytes4,u64,u64,bytes,bytes)")); // 586560d2
const ALIAS_SEL_REVOKE_SIGNED = bytesToHex(fip4Selector("revokeSigned(bytes32,u64,u64,bytes,bytes)")); // 63654cb7
const ALIAS_SEL_ROTATE_OWNER_PK = bytesToHex(fip4Selector("rotateOwnerPk(bytes32,bytes,bytes,u64,u64,bytes,bytes)")); // 16021fca
const ALIAS_SEL_CLAIM_CALLER_TAG = bytesToHex(fip4Selector("claimCallerTagOwnership(bytes32,u64,u64,bytes,bytes)")); // e406001b

function readU16Le(bytes: Uint8Array, off: number): number {
  return bytes[off] | (bytes[off + 1] << 8);
}

function readU32Le(bytes: Uint8Array, off: number): number {
  return (
    (bytes[off] |
      (bytes[off + 1] << 8) |
      (bytes[off + 2] << 16) |
      (bytes[off + 3] << 24)) >>>
    0
  );
}

function readU64Le(bytes: Uint8Array, off: number): bigint {
  let v = 0n;
  for (let i = 7; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[off + i]);
  }
  return v;
}

function readU128Le(bytes: Uint8Array, off: number): bigint {
  let v = 0n;
  for (let i = 15; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[off + i]);
  }
  return v;
}

function readFip4StringAt(bytes: Uint8Array, off: number): { value: string; nextOff: number } | null {
  if (off + 2 > bytes.length) return null;
  const len = readU16Le(bytes, off);
  if (off + 2 + len > bytes.length) return null;
  const raw = bytes.subarray(off + 2, off + 2 + len);
  return { value: td.decode(raw), nextOff: off + 2 + len };
}

function readFip4BytesLenAt(bytes: Uint8Array, off: number): { len: number; nextOff: number } | null {
  if (off + 4 > bytes.length) return null;
  const len =
    (bytes[off] |
      (bytes[off + 1] << 8) |
      (bytes[off + 2] << 16) |
      (bytes[off + 3] << 24)) >>>
    0;
  if (off + 4 + len > bytes.length) return null;
  return { len, nextOff: off + 4 + len };
}

function readFip4BytesU16At(bytes: Uint8Array, off: number): { len: number; nextOff: number } | null {
  if (off + 2 > bytes.length) return null;
  const len = readU16Le(bytes, off);
  if (off + 2 + len > bytes.length) return null;
  return { len, nextOff: off + 2 + len };
}

function readFip4Bytes32ArrayU16At(
  bytes: Uint8Array,
  off: number
): { count: number; nextOff: number } | null {
  if (off + 2 > bytes.length) return null;
  const count = readU16Le(bytes, off);
  const byteLen = count * 32;
  if (off + 2 + byteLen > bytes.length) return null;
  return { count, nextOff: off + 2 + byteLen };
}

function readDisclosure4At(
  bytes: Uint8Array,
  off: number,
  venue?: string
): { disclosure: PublicDisclosureInfo; nextOff: number } | null {
  const sName = readFip4StringAt(bytes, off);
  if (!sName) return null;
  const sReason = readFip4StringAt(bytes, sName.nextOff);
  if (!sReason) return null;
  const sUrl = readFip4StringAt(bytes, sReason.nextOff);
  if (!sUrl) return null;
  if (sUrl.nextOff + 32 > bytes.length) return null;
  const hashHex = bytesToHex(bytes.slice(sUrl.nextOff, sUrl.nextOff + 32));
  return {
    disclosure: {
      ...(venue !== undefined ? { venue } : {}),
      recipientName: sName.value,
      reason: sReason.value,
      rationaleUrl: sUrl.value,
      rationaleHashHex: hashHex,
    },
    nextOff: sUrl.nextOff + 32,
  };
}

function malformedDisclosure(venue?: string): PublicDisclosureInfo {
  return {
    ...(venue !== undefined ? { venue } : {}),
    recipientName: "",
    reason: "",
    rationaleUrl: "",
    rationaleHashHex: "0".repeat(64),
    malformed: true,
  };
}

function isAllZeroBytes(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

function isKnownLiquidityPoolAddress(addr?: string): boolean {
  if (!addr) return false;
  const clean = addr.trim().toLowerCase();
  return (
    clean === FORT_LIQUIDITY_POOL_MAINNET_ADDR.toLowerCase() ||
    clean === FORT_LIQUIDITY_POOL_MARANAIA_ADDR.toLowerCase()
  );
}

const FLP_KIND_LABELS: Record<number, string> = {
  1: "Market Maker Loan",
  2: "Centralized Exchange Liquidity",
  3: "DEX Liquidity",
  4: "Bridge / Other Liquidity",
};

const FLP_DEST_KIND_LABELS: Record<number, string> = {
  0: "Recipient Address (ML-DSA-65 Bound)",
  1: "Scoped Contract Tag (tag40)",
  2: "Direct Issuer Withdrawal",
};

const DAO_BOOTSTRAP_KIND_LABELS: Record<number, string> = {
  1: "Authority Award Grant",
  2: "Revoke Grant",
  3: "Set Reputation / Slash Validator",
  4: "Set Pool Quarterly Cap",
  5: "Set Governance Params",
  6: "Set Moderator",
  7: "Unblacklist Account",
  8: "Transfer Grant Authority",
  9: "Bridge Pool 4 To L1",
  10: "Record Sponsored Usage",
  11: "Set Alias Registry",
};

function isKnownAuthorityRegistryAddress(addr?: string): boolean {
  if (!addr) return false;
  const clean = addr.trim().toLowerCase();
  return (
    clean === FORT_AUTHORITY_REGISTRY_MAINNET_ADDR.toLowerCase() ||
    clean === FORT_AUTHORITY_REGISTRY_MARANAIA_ADDR.toLowerCase()
  );
}

function isKnownBugBountyAddress(addr?: string): boolean {
  if (!addr) return false;
  const clean = addr.trim().toLowerCase();
  return (
    clean === FORT_BUG_BOUNTY_MAINNET_ADDR.toLowerCase() ||
    clean === FORT_BUG_BOUNTY_MARANAIA_ADDR.toLowerCase()
  );
}

const GAR_PROPOSAL_KIND_LABELS: Record<number, string> = {
  1: "Set Per-Contract Operational Authority",
  2: "Remove Per-Contract Operational Authority",
  3: "Set Default Operational Authority",
  4: "Change Role-0 Dev Treasury Destination",
  5: "Rotate ML-DSA-65 Recovery Multisig Key Set",
  6: "Upgrade GrexieAuthorityRegistry Proxy Implementation",
  7: "EMERGENCY Operational Key Rotation",
  8: "EMERGENCY Role-0 Dev Treasury Destination Rotation",
  9: "Rotate Native tag40 Recovery Multisig Set & Thresholds",
};

const BTY_SEVERITY_LABELS: Record<number, string> = {
  1: "Informational",
  2: "Low",
  3: "Medium",
  4: "High",
  5: "Critical",
};

const BTY_BUCKET_LABELS: Record<number, string> = {
  0: "Pre-Mainnet Bucket",
  1: "Post-Mainnet Bucket",
};

const BTY_AUTH_MODE_LABELS: Record<number, string> = {
  0: "Treasury Operational",
  1: "Backend ML-DSA-65",
  2: "Recovery Multisig",
};

const MAX_PRE_MAINNET_TIP_FORT = 10_000n * 10n ** 18n; // 10,000 FORT (bucket === 0)
const MAX_POST_MAINNET_TIP_FORT = 5_000n * 10n ** 18n; // 5,000 FORT (bucket === 1)

function formatGarCriticalBanner(kind: number, emergency: boolean): string | undefined {
  if (emergency || kind === 7 || kind === 8) {
    return kind === 8
      ? "CRITICAL EMERGENCY ALERT: Accelerates Role-0 Dev Treasury Destination rotation (48h Mainnet / 10m Maranaia timelock)! Verify every byte and confirm full-quorum emergency authorization."
      : "CRITICAL EMERGENCY ALERT: Accelerates Operational Authority Key rotation (48h Mainnet / 10m Maranaia timelock)! Verify target contract and new operational tag40.";
  }
  if (kind === 4) {
    return "CRITICAL TREASURY ALERT: Proposes changing Role-0 Dev Treasury Destination (devTreasuryDestination — receives protocol development treasury releases)!";
  }
  if (kind === 5 || kind === 9) {
    return "CRITICAL RECOVERY MULTISIG ALERT: Proposes rotating the GrexieAuthorityRegistry recovery multisig signers/thresholds! Compromise or misconfiguration can permanently lock recovery governance.";
  }
  if (kind === 6) {
    return "CRITICAL PROXY UPGRADE ALERT: Proposes upgrading GrexieAuthorityRegistryProxy implementation (governs ALL 6 Grexie genesis surfaces)!";
  }
  return undefined;
}

export interface FortitudeCallDecodeContext {
  chainId?: number;
  contractAddress?: string;
}

export interface DecodedFrc20Call {
  action: string;
  contractFamily?:
    | "FRC-20"
    | "GrexieVestingPool"
    | "FortitudeLiquidityPool"
    | "GrexieAuthorityRegistry"
    | "FortitudeBugBountyPayout"
    | "FortitudeGrantsDAO"
    | "FRC135AliasRegistry";
  /** Canonical `ft1...` Base36 `tag40` primary recipient/target (when call uses `tag40`). */
  tag40?: string;
  /** Canonical `ft1...` Base36 `tag40` source (for `transferFrom` / `allowance`). */
  fromTag40?: string;
  /** Hex tag bytes (80 chars for `tag40`, 64 chars for legacy `tag32`). */
  tagHex?: string;
  fromTagHex?: string;
  /** Target Bech32m `fort1...` contract/wallet address (for `address` params). */
  targetAddress?: string;
  /** Associated bytes32 node/hash (e.g. `FRC135AliasRegistry.proposeOwnership`). */
  nodeHashHex?: string;
  /** Decoded public 4-field disclosure requiring mandatory pre-sign GitHub SHA3-256 verification. */
  disclosure?: PublicDisclosureInfo;
  /** Unmistakable high-visibility security banner for emergency/recovery/dev-treasury/upgrade calls. */
  criticalBanner?: string;
  rawAmount?: bigint;
  grantId?: bigint;
  boolFlag?: boolean;
  label?: string;
  summary?: string;
  isUnlimited?: boolean;
  isHighRisk?: boolean;
  riskMessage?: string;
  tag40ChecksumValid?: boolean;
  trailingBytes: number;
}

function checkTag40Binding(
  tags: Uint8Array[],
  ctx?: FortitudeCallDecodeContext
): { valid?: boolean; warning?: string } {
  if (!ctx?.chainId || !ctx?.contractAddress) return {};
  for (const t of tags) {
    if (!verifyTag40Bytes(t, ctx.chainId, ctx.contractAddress)) {
      return {
        valid: false,
        warning: `HIGH RISK: Calldata contains a tag40 (${encodeTag40Base36(t)}) whose checksum does NOT match contract ${ctx.contractAddress} on Chain ${ctx.chainId}!`,
      };
    }
  }
  return { valid: true };
}

export function decodeFrc20Calldata(
  raw: unknown,
  ctx?: FortitudeCallDecodeContext
): DecodedFrc20Call | null {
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

  // --- FRC-20 v0.9.4 (tag40) ---
  if (
    (sel === FRC20_SEL_TRANSFER_40 || sel === FRC20_SEL_APPROVE_40 || sel === FRC20_SEL_MINT_40) &&
    bytes.length >= 76
  ) {
    const tagBytes = bytes.slice(4, 44);
    const tag40 = encodeTag40Base36(tagBytes);
    const rawAmount = decodeU256Le(bytes.slice(44, 76));
    const isUnlimited = sel === FRC20_SEL_APPROVE_40 && rawAmount >= 1n << 255n;
    const trailingBytes = bytes.length - 76;
    const chk = checkTag40Binding([tagBytes], ctx);
    const risks: string[] = [];
    if (isUnlimited) risks.push("HIGH RISK: Grants unlimited FRC-20 spending allowance (MAX_UINT256).");
    if (chk.warning) risks.push(chk.warning);
    if (trailingBytes > 0) risks.push(`Calldata includes ${trailingBytes} unexpected trailing byte(s).`);
    const action =
      sel === FRC20_SEL_TRANSFER_40
        ? "FRC-20 transfer()"
        : sel === FRC20_SEL_APPROVE_40
          ? "FRC-20 approve()"
          : "FRC-20 mint()";
    return {
      action,
      contractFamily: "FRC-20",
      tag40,
      tagHex: bytesToHex(tagBytes),
      rawAmount,
      isUnlimited,
      isHighRisk: isUnlimited || chk.valid === false || trailingBytes > 0,
      riskMessage: risks.length ? risks.join(" ") : undefined,
      tag40ChecksumValid: chk.valid,
      trailingBytes,
    };
  }
  if (sel === FRC20_SEL_TRANSFER_FROM_40 && bytes.length >= 116) {
    const fromBytes = bytes.slice(4, 44);
    const toBytes = bytes.slice(44, 84);
    const rawAmount = decodeU256Le(bytes.slice(84, 116));
    const trailingBytes = bytes.length - 116;
    const chk = checkTag40Binding([fromBytes, toBytes], ctx);
    const risks: string[] = [];
    if (chk.warning) risks.push(chk.warning);
    if (trailingBytes > 0) risks.push(`Calldata includes ${trailingBytes} unexpected trailing byte(s).`);
    return {
      action: "FRC-20 transferFrom()",
      contractFamily: "FRC-20",
      fromTag40: encodeTag40Base36(fromBytes),
      fromTagHex: bytesToHex(fromBytes),
      tag40: encodeTag40Base36(toBytes),
      tagHex: bytesToHex(toBytes),
      rawAmount,
      isHighRisk: chk.valid === false || trailingBytes > 0,
      riskMessage: risks.length ? risks.join(" ") : undefined,
      tag40ChecksumValid: chk.valid,
      trailingBytes,
    };
  }
  if (sel === FRC20_SEL_ALLOWANCE_40 && bytes.length >= 84) {
    const ownerBytes = bytes.slice(4, 44);
    const spenderBytes = bytes.slice(44, 84);
    const chk = checkTag40Binding([ownerBytes, spenderBytes], ctx);
    return {
      action: "FRC-20 allowance()",
      contractFamily: "FRC-20",
      fromTag40: encodeTag40Base36(ownerBytes),
      fromTagHex: bytesToHex(ownerBytes),
      tag40: encodeTag40Base36(spenderBytes),
      tagHex: bytesToHex(spenderBytes),
      isHighRisk: chk.valid === false || bytes.length > 84,
      riskMessage: chk.warning,
      tag40ChecksumValid: chk.valid,
      trailingBytes: bytes.length - 84,
    };
  }
  if ((sel === FRC20_SEL_BALANCE_OF_40 || sel === FRC20_SEL_FAUCET_DRIP_40) && bytes.length >= 44) {
    const tagBytes = bytes.slice(4, 44);
    const chk = checkTag40Binding([tagBytes], ctx);
    return {
      action: sel === FRC20_SEL_BALANCE_OF_40 ? "FRC-20 balanceOf()" : "FRC-20 faucetDrip()",
      contractFamily: "FRC-20",
      tag40: encodeTag40Base36(tagBytes),
      tagHex: bytesToHex(tagBytes),
      isHighRisk: chk.valid === false || bytes.length > 44,
      riskMessage: chk.warning,
      tag40ChecksumValid: chk.valid,
      trailingBytes: bytes.length - 44,
    };
  }
  if (sel === FRC20_SEL_TRANSFER_AND_CALL && bytes.length >= 72) {
    const targetAddress = encodeFortAddress(bytes.slice(4, 36));
    const rawAmount = decodeU256Le(bytes.slice(36, 68));
    const cb = readFip4BytesLenAt(bytes, 68);
    const trailingBytes = cb ? bytes.length - cb.nextOff : 0;
    return {
      action: "FRC-20 transferAndCall()",
      contractFamily: "FRC-20",
      targetAddress,
      rawAmount,
      summary: `Push-transfer ${rawAmount.toString()} raw units to contract ${targetAddress}${cb ? ` (${cb.len}B callback)` : ""}`,
      isHighRisk: trailingBytes > 0,
      trailingBytes,
    };
  }
  if (sel === FRC20_SEL_BURN && bytes.length >= 36) {
    return {
      action: "FRC-20 burn()",
      contractFamily: "FRC-20",
      rawAmount: decodeU256Le(bytes.slice(4, 36)),
      trailingBytes: bytes.length - 36,
    };
  }

  // --- GrexieVestingPool (Advisory & Investor Pools) ---
  if (sel === VEST_SEL_TRANSFER_ADMIN && bytes.length >= 44) {
    const tagBytes = bytes.slice(4, 44);
    const tag40 = encodeTag40Base36(tagBytes);
    const chk = checkTag40Binding([tagBytes], ctx);
    const risks = [
      `HIGH RISK: Proposes transferring Vesting Pool admin authority to ${tag40}.`,
      ...(chk.warning ? [chk.warning] : []),
    ];
    return {
      action: "GrexieVestingPool.transferAdmin()",
      contractFamily: "GrexieVestingPool",
      tag40,
      tagHex: bytesToHex(tagBytes),
      isHighRisk: true,
      riskMessage: risks.join(" "),
      tag40ChecksumValid: chk.valid,
      trailingBytes: bytes.length - 44,
    };
  }
  if (sel === VEST_SEL_ACCEPT_ADMIN) {
    return {
      action: "GrexieVestingPool.acceptAdmin()",
      contractFamily: "GrexieVestingPool",
      isHighRisk: true,
      riskMessage: "Accepts pending GrexieVestingPool admin role for this account.",
      trailingBytes: bytes.length - 4,
    };
  }
  if (sel === VEST_SEL_ADD_BY_TAG && bytes.length >= 62) {
    const tagBytes = bytes.slice(4, 44);
    const tag40 = encodeTag40Base36(tagBytes);
    const rawAmount = readU128Le(bytes, 44);
    const strRes = readFip4StringAt(bytes, 60);
    const chk = checkTag40Binding([tagBytes], ctx);
    const trailingBytes = strRes ? bytes.length - strRes.nextOff : 0;
    return {
      action: "GrexieVestingPool.addByTag()",
      contractFamily: "GrexieVestingPool",
      tag40,
      tagHex: bytesToHex(tagBytes),
      rawAmount,
      label: strRes?.value,
      summary: `Add vesting beneficiary ${tag40} (${rawAmount.toString()} raw${strRes?.value ? `, "${strRes.value}"` : ""})`,
      isHighRisk: chk.valid === false || trailingBytes > 0,
      riskMessage: chk.warning,
      tag40ChecksumValid: chk.valid,
      trailingBytes,
    };
  }
  if (sel === VEST_SEL_ADD_BY_ADDRESS && bytes.length >= 54) {
    const targetAddress = encodeFortAddress(bytes.slice(4, 36));
    const rawAmount = readU128Le(bytes, 36);
    const strRes = readFip4StringAt(bytes, 52);
    const trailingBytes = strRes ? bytes.length - strRes.nextOff : 0;
    return {
      action: "GrexieVestingPool.addByAddress()",
      contractFamily: "GrexieVestingPool",
      targetAddress,
      rawAmount,
      label: strRes?.value,
      summary: `Add vesting beneficiary ${targetAddress} (${rawAmount.toString()} raw${strRes?.value ? `, "${strRes.value}"` : ""})`,
      isHighRisk: trailingBytes > 0,
      trailingBytes,
    };
  }
  if (sel === VEST_SEL_ADD_BATCH && bytes.length >= 8) {
    const batch = readFip4BytesLenAt(bytes, 4);
    return {
      action: "GrexieVestingPool.addBeneficiariesBatch()",
      contractFamily: "GrexieVestingPool",
      summary: `Batch-add vesting beneficiaries (${batch ? `${batch.len}B payload` : `${bytes.length - 4}B`})`,
      isHighRisk: true,
      riskMessage: `Admin batch operation: adds multiple vesting beneficiaries (${batch ? `${batch.len}B` : `${bytes.length - 4}B`}).`,
      trailingBytes: batch ? bytes.length - batch.nextOff : 0,
    };
  }
  if (sel === VEST_SEL_REMOVE_BENEFICIARY && bytes.length >= 12) {
    const grantId = readU64Le(bytes, 4);
    return {
      action: "GrexieVestingPool.removeBeneficiary()",
      contractFamily: "GrexieVestingPool",
      grantId,
      summary: `Remove unvested beneficiary grant #${grantId.toString()}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Removes beneficiary grant #${grantId.toString()} from the vesting pool.`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === VEST_SEL_BIND_WALLET && bytes.length >= 36) {
    const targetAddress = encodeFortAddress(bytes.slice(4, 36));
    return {
      action: "GrexieVestingPool.bindBeneficiaryWallet()",
      contractFamily: "GrexieVestingPool",
      targetAddress,
      summary: `Bind beneficiary wallet ${targetAddress} to your scoped vesting tag40`,
      trailingBytes: 0,
    };
  }
  if (sel === VEST_SEL_CLAIM_VESTED && bytes.length >= 28) {
    const grantId = readU64Le(bytes, 4);
    const rawAmount = readU128Le(bytes, 12);
    return {
      action: "GrexieVestingPool.claimVested()",
      contractFamily: "GrexieVestingPool",
      grantId,
      rawAmount,
      summary: `Claim ${rawAmount.toString()} raw vested FORT from grant #${grantId.toString()}`,
      trailingBytes: 0,
    };
  }
  if (sel === VEST_SEL_BIND_AND_CLAIM && bytes.length >= 12) {
    const grantId = readU64Le(bytes, 4);
    const b1 = readFip4BytesLenAt(bytes, 12);
    const b2 = b1 ? readFip4BytesLenAt(bytes, b1.nextOff) : null;
    const rawAmount =
      b2 && b2.nextOff + 16 <= bytes.length ? readU128Le(bytes, b2.nextOff) : undefined;
    return {
      action: "GrexieVestingPool.bindAndClaimVested()",
      contractFamily: "GrexieVestingPool",
      grantId,
      rawAmount,
      summary: `Bind wallet and claim ${rawAmount !== undefined ? `${rawAmount.toString()} raw ` : ""}vested FORT from grant #${grantId.toString()}`,
      trailingBytes: 0,
    };
  }
  if (sel === VEST_SEL_POOL_INFO) {
    const isFlp = isKnownLiquidityPoolAddress(ctx?.contractAddress);
    return {
      action: isFlp ? "FortitudeLiquidityPool.poolInfo()" : "GrexieVestingPool.poolInfo()",
      contractFamily: isFlp ? "FortitudeLiquidityPool" : "GrexieVestingPool",
      trailingBytes: bytes.length - 4,
    };
  }
  if (sel === VEST_SEL_BOUND_TAG_OF && bytes.length >= 36) {
    const targetAddress = encodeFortAddress(bytes.slice(4, 36));
    const isFlp = isKnownLiquidityPoolAddress(ctx?.contractAddress);
    return {
      action: isFlp ? "FortitudeLiquidityPool.boundTagOf()" : "GrexieVestingPool.boundTagOf()",
      contractFamily: isFlp ? "FortitudeLiquidityPool" : "GrexieVestingPool",
      targetAddress,
      trailingBytes: bytes.length - 36,
    };
  }

  // --- FortitudeLiquidityPool (FIP-119 Immutable Genesis Liquidity Pool — v0.9.5) ---
  if (sel === FLP_SEL_ISSUE_AND_WITHDRAW) {
    if (bytes.length < 5) {
      return {
        action: "FortitudeLiquidityPool.issueAndWithdraw()",
        contractFamily: "FortitudeLiquidityPool",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed or truncated FortitudeLiquidityPool.issueAndWithdraw() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const kind = bytes[4];
    const kindLabel = FLP_KIND_LABELS[kind] ?? `Kind #${kind}`;
    const venueRes = readFip4StringAt(bytes, 5);
    const discRes = venueRes ? readDisclosure4At(bytes, venueRes.nextOff, venueRes.value) : null;
    if (!venueRes || !discRes || discRes.nextOff + 16 > bytes.length) {
      return {
        action: "FortitudeLiquidityPool.issueAndWithdraw()",
        contractFamily: "FortitudeLiquidityPool",
        label: kindLabel,
        disclosure: malformedDisclosure(venueRes?.value),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed or truncated FortitudeLiquidityPool.issueAndWithdraw() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const rawAmount = readU128Le(bytes, discRes.nextOff);
    const envRes = readFip4BytesU16At(bytes, discRes.nextOff + 16);
    const trailingBytes = envRes ? bytes.length - envRes.nextOff : 0;
    const risks = [
      `HIGH RISK: Direct Liquidity Pool outflow (${kindLabel}) of ${rawAmount.toString()} raw FORT to issuer for "${discRes.disclosure.recipientName}". Mandatory GitHub SHA3-256 rationale verification required.`,
    ];
    if (trailingBytes > 0) {
      risks.push(`Calldata includes ${trailingBytes} unexpected trailing byte(s).`);
    }
    return {
      action: "FortitudeLiquidityPool.issueAndWithdraw()",
      contractFamily: "FortitudeLiquidityPool",
      rawAmount,
      label: kindLabel,
      disclosure: discRes.disclosure,
      summary: `Direct liquidity outflow (${kindLabel}${venueRes.value ? ` · ${venueRes.value}` : ""}) for "${discRes.disclosure.recipientName}"`,
      isHighRisk: true,
      riskMessage: risks.join(" "),
      trailingBytes,
    };
  }
  if (sel === FLP_SEL_ISSUE_TO_RECIPIENT) {
    if (bytes.length < 5) {
      return {
        action: "FortitudeLiquidityPool.issueToRecipient()",
        contractFamily: "FortitudeLiquidityPool",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed or truncated FortitudeLiquidityPool.issueToRecipient() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const kind = bytes[4];
    const kindLabel = FLP_KIND_LABELS[kind] ?? `Kind #${kind}`;
    const venueRes = readFip4StringAt(bytes, 5);
    if (!venueRes || venueRes.nextOff + 33 > bytes.length) {
      return {
        action: "FortitudeLiquidityPool.issueToRecipient()",
        contractFamily: "FortitudeLiquidityPool",
        label: kindLabel,
        disclosure: malformedDisclosure(venueRes?.value),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed or truncated FortitudeLiquidityPool.issueToRecipient() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const destKind = bytes[venueRes.nextOff];
    const destKindLabel = FLP_DEST_KIND_LABELS[destKind] ?? `DestKind #${destKind}`;
    const destIdBytes = bytes.slice(venueRes.nextOff + 1, venueRes.nextOff + 33);
    const discRes = readDisclosure4At(bytes, venueRes.nextOff + 33, venueRes.value);
    if (!discRes || discRes.nextOff + 16 > bytes.length) {
      return {
        action: "FortitudeLiquidityPool.issueToRecipient()",
        contractFamily: "FortitudeLiquidityPool",
        label: kindLabel,
        disclosure: malformedDisclosure(venueRes.value),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed or truncated FortitudeLiquidityPool.issueToRecipient() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const rawAmount = readU128Le(bytes, discRes.nextOff);
    const trailingBytes = bytes.length - (discRes.nextOff + 16);
    const targetAddress = destKind === 0 ? encodeFortAddress(destIdBytes) : undefined;
    const tagHex = destKind === 1 ? bytesToHex(destIdBytes) : undefined;
    const destDisp = targetAddress ?? (tagHex ? `tag 0x${tagHex.slice(0, 16)}…` : destKindLabel);
    const risks = [
      `HIGH RISK: Allocates ${rawAmount.toString()} raw FORT (${kindLabel}) to recipient "${discRes.disclosure.recipientName}" (${destDisp}). Mandatory GitHub SHA3-256 rationale verification required.`,
    ];
    if (trailingBytes > 0) {
      risks.push(`Calldata includes ${trailingBytes} unexpected trailing byte(s).`);
    }
    return {
      action: "FortitudeLiquidityPool.issueToRecipient()",
      contractFamily: "FortitudeLiquidityPool",
      targetAddress,
      tagHex,
      rawAmount,
      label: kindLabel,
      disclosure: discRes.disclosure,
      summary: `Allocate liquidity (${kindLabel}${venueRes.value ? ` · ${venueRes.value}` : ""}) to "${discRes.disclosure.recipientName}" (${destKindLabel})`,
      isHighRisk: true,
      riskMessage: risks.join(" "),
      trailingBytes,
    };
  }
  if (sel === FLP_SEL_CANCEL_UNCLAIMED && bytes.length >= 12) {
    const id = readU64Le(bytes, 4);
    return {
      action: "FortitudeLiquidityPool.cancelUnclaimedIssuance()",
      contractFamily: "FortitudeLiquidityPool",
      grantId: id,
      summary: `Cancel unclaimed liquidity issuance #${id.toString()} and return reserved FORT to pool`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Cancels unclaimed liquidity issuance #${id.toString()}.`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === FLP_SEL_BIND_RECIPIENT && bytes.length >= 36) {
    const targetAddress = encodeFortAddress(bytes.slice(4, 36));
    const pkRes = readFip4BytesU16At(bytes, 36);
    const sigRes = pkRes ? readFip4BytesU16At(bytes, pkRes.nextOff) : null;
    return {
      action: "FortitudeLiquidityPool.bindRecipientWallet()",
      contractFamily: "FortitudeLiquidityPool",
      targetAddress,
      summary: `Bind recipient wallet ${targetAddress} to your Liquidity Pool scoped tag40`,
      trailingBytes: sigRes ? bytes.length - sigRes.nextOff : 0,
    };
  }
  if (sel === FLP_SEL_CLAIM_ISSUANCE && bytes.length >= 28) {
    const id = readU64Le(bytes, 4);
    const rawAmount = readU128Le(bytes, 12);
    const envRes = readFip4BytesU16At(bytes, 28);
    return {
      action: "FortitudeLiquidityPool.claimIssuance()",
      contractFamily: "FortitudeLiquidityPool",
      grantId: id,
      rawAmount,
      summary: `Claim ${rawAmount.toString()} raw FORT from liquidity issuance #${id.toString()}`,
      trailingBytes: envRes ? bytes.length - envRes.nextOff : 0,
    };
  }
  if (sel === FLP_SEL_BIND_AND_CLAIM && bytes.length >= 12) {
    const id = readU64Le(bytes, 4);
    const pkRes = readFip4BytesU16At(bytes, 12);
    const sigRes = pkRes ? readFip4BytesU16At(bytes, pkRes.nextOff) : null;
    const rawAmount =
      sigRes && sigRes.nextOff + 16 <= bytes.length ? readU128Le(bytes, sigRes.nextOff) : undefined;
    const envRes =
      sigRes && sigRes.nextOff + 16 <= bytes.length
        ? readFip4BytesU16At(bytes, sigRes.nextOff + 16)
        : null;
    return {
      action: "FortitudeLiquidityPool.bindAndClaimIssuance()",
      contractFamily: "FortitudeLiquidityPool",
      grantId: id,
      rawAmount,
      summary: `Bind wallet and claim ${rawAmount !== undefined ? `${rawAmount.toString()} raw ` : ""}FORT from liquidity issuance #${id.toString()}`,
      trailingBytes: envRes ? bytes.length - envRes.nextOff : 0,
    };
  }
  if (sel === FLP_SEL_RETURN_FORT && bytes.length >= 12) {
    const id = readU64Le(bytes, 4);
    return {
      action: "FortitudeLiquidityPool.returnFort()",
      contractFamily: "FortitudeLiquidityPool",
      grantId: id,
      summary: `Return attached FORT back into Liquidity Pool for issuance #${id.toString()}`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === FLP_SEL_REGISTER_LP && bytes.length >= 44) {
    const id = readU64Le(bytes, 4);
    const targetAddress = encodeFortAddress(bytes.slice(12, 44));
    return {
      action: "FortitudeLiquidityPool.registerIssuanceLpToken()",
      contractFamily: "FortitudeLiquidityPool",
      grantId: id,
      targetAddress,
      summary: `Register FRC-20 LP token ${targetAddress} for custody tracking on issuance #${id.toString()}`,
      trailingBytes: bytes.length - 44,
    };
  }
  if (sel === FLP_SEL_RETURN_LP && bytes.length >= 44) {
    const id = readU64Le(bytes, 4);
    const targetAddress = encodeFortAddress(bytes.slice(12, 44));
    return {
      action: "FortitudeLiquidityPool.returnLpTokens()",
      contractFamily: "FortitudeLiquidityPool",
      grantId: id,
      targetAddress,
      summary: `Record returned FRC-20 LP tokens (${targetAddress}) for issuance #${id.toString()}`,
      trailingBytes: bytes.length - 44,
    };
  }
  if (sel === FLP_SEL_REDEEM_LP && bytes.length >= 76) {
    const id = readU64Le(bytes, 4);
    const lpToken = encodeFortAddress(bytes.slice(12, 44));
    const router = encodeFortAddress(bytes.slice(44, 76));
    const callRes = readFip4BytesU16At(bytes, 76);
    const trailingBytes = callRes ? bytes.length - callRes.nextOff : 0;
    return {
      action: "FortitudeLiquidityPool.redeemLpPosition()",
      contractFamily: "FortitudeLiquidityPool",
      grantId: id,
      targetAddress: router,
      summary: `Redeem LP token ${lpToken} for issuance #${id.toString()} via router ${router}${callRes ? ` (${callRes.len}B calldata)` : ""}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Approves and executes external router call on ${router} to unwind LP token ${lpToken} back into Liquidity Pool FORT.`,
      trailingBytes,
    };
  }
  if (sel === FLP_SEL_INIT_GENESIS && bytes.length >= 36) {
    const isGar = isKnownAuthorityRegistryAddress(ctx?.contractAddress);
    const isBty = isKnownBugBountyAddress(ctx?.contractAddress);
    const fam = isGar
      ? "GrexieAuthorityRegistry"
      : isBty
        ? "FortitudeBugBountyPayout"
        : "FortitudeLiquidityPool";
    return {
      action: `${fam}.initWithGenesis()`,
      contractFamily: fam,
      nodeHashHex: bytesToHex(bytes.slice(4, 36)),
      summary: `Bind genesis hash on ${fam}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: One-time genesis binding on ${fam}.`,
      trailingBytes: bytes.length - 36,
    };
  }

  // --- GrexieAuthorityRegistry (FIP-120 / v0.9.5 Operational & Native tag40 Recovery Multisig) ---
  if (sel === GAR_SEL_INIT_GENESIS && bytes.length >= 16) {
    const cid = readU64Le(bytes, 4);
    const devDest = readFip4BytesU16At(bytes, 12);
    const entries = devDest ? readFip4BytesU16At(bytes, devDest.nextOff) : null;
    const recThresh = entries && entries.nextOff < bytes.length ? bytes[entries.nextOff] : undefined;
    const recKeys =
      entries && entries.nextOff + 1 <= bytes.length
        ? readFip4BytesU16At(bytes, entries.nextOff + 1)
        : null;
    return {
      action: "GrexieAuthorityRegistry.initGenesis()",
      contractFamily: "GrexieAuthorityRegistry",
      criticalBanner:
        "CRITICAL TREASURY & RECOVERY INIT: Initializes GrexieAuthorityRegistry Role-0 Dev Treasury Destination, operational entries, and recovery key set.",
      summary: `Initialize GrexieAuthorityRegistry (chainId=${cid.toString()}, devDest=${devDest?.len ?? 0}B, recoveryThreshold=${recThresh ?? "?"})`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: One-time genesis initialization of GrexieAuthorityRegistry on chain ${cid.toString()}.`,
      trailingBytes: recKeys ? bytes.length - recKeys.nextOff : 0,
    };
  }
  if (sel === GAR_SEL_INIT_RECOVERY_TAGS && bytes.length >= 8) {
    const normalThresh = bytes[4];
    const emergencyThresh = bytes[5];
    const packed = readFip4BytesU16At(bytes, 6);
    const signerCount = packed ? Math.floor(packed.len / 40) : 0;
    return {
      action: "GrexieAuthorityRegistry.initRecoveryTags()",
      contractFamily: "GrexieAuthorityRegistry",
      criticalBanner: `CRITICAL RECOVERY MULTISIG INIT: Configures ${normalThresh}-of-${signerCount} normal / ${emergencyThresh}-of-${signerCount} emergency native Honeypot tag40 recovery multisig!`,
      summary: `Initialize native tag40 recovery multisig (${normalThresh}-of-${signerCount} normal, ${emergencyThresh}-of-${signerCount} emergency)`,
      isHighRisk: true,
      riskMessage: `CRITICAL: Permanently initializes ${signerCount} native tag40 recovery multisig signers (normal=${normalThresh}, emergency=${emergencyThresh}).`,
      trailingBytes: packed ? bytes.length - packed.nextOff : 0,
    };
  }
  if (sel === GAR_SEL_PROPOSE_BY_TAG && bytes.length >= 79) {
    const kind = bytes[4];
    const kindLabel = GAR_PROPOSAL_KIND_LABELS[kind] ?? `Authority Change Kind #${kind}`;
    const targetBytes = bytes.slice(5, 37);
    const targetAddress = !isAllZeroBytes(targetBytes) ? encodeFortAddress(targetBytes) : undefined;
    const newTagBytes = bytes.slice(37, 77);
    const hasNewTag = !isAllZeroBytes(newTagBytes);
    const newTag40 = hasNewTag ? encodeTag40Base36(newTagBytes) : undefined;
    const newBytesRes = readFip4BytesU16At(bytes, 77);
    const newNormThresh =
      newBytesRes && newBytesRes.nextOff < bytes.length ? bytes[newBytesRes.nextOff] : undefined;
    const newEmThresh =
      newBytesRes && newBytesRes.nextOff + 1 < bytes.length
        ? bytes[newBytesRes.nextOff + 1]
        : undefined;
    const reasonRes =
      newBytesRes && newBytesRes.nextOff + 2 <= bytes.length
        ? readFip4StringAt(bytes, newBytesRes.nextOff + 2)
        : null;
    const criticalBanner = formatGarCriticalBanner(kind, false);
    return {
      action: "GrexieAuthorityRegistry.proposeAuthorityChangeByTag()",
      contractFamily: "GrexieAuthorityRegistry",
      targetAddress,
      tag40: newTag40,
      tagHex: hasNewTag ? bytesToHex(newTagBytes) : undefined,
      label: kindLabel,
      criticalBanner,
      summary: `Propose via tag40 recovery multisig: ${kindLabel}${targetAddress ? ` on ${targetAddress}` : ""}${newNormThresh ? ` (thresholds ${newNormThresh}/${newEmThresh ?? 0})` : ""}${reasonRes?.value ? ` — "${reasonRes.value}"` : ""}`,
      isHighRisk: true,
      riskMessage:
        criticalBanner ??
        `HIGH RISK: Proposes authority change (${kindLabel})${targetAddress ? ` for ${targetAddress}` : ""} via native tag40 recovery multisig.`,
      trailingBytes: reasonRes ? bytes.length - reasonRes.nextOff : 0,
    };
  }
  if (sel === GAR_SEL_PROPOSE_EMERGENCY_BY_TAG && bytes.length >= 79) {
    const kind = bytes[4];
    const kindLabel = GAR_PROPOSAL_KIND_LABELS[kind] ?? `Emergency Rotation Kind #${kind}`;
    const targetBytes = bytes.slice(5, 37);
    const targetAddress = !isAllZeroBytes(targetBytes) ? encodeFortAddress(targetBytes) : undefined;
    const newTagBytes = bytes.slice(37, 77);
    const hasNewTag = !isAllZeroBytes(newTagBytes);
    const newTag40 = hasNewTag ? encodeTag40Base36(newTagBytes) : undefined;
    const devDestRes = readFip4BytesU16At(bytes, 77);
    const reasonRes = devDestRes ? readFip4StringAt(bytes, devDestRes.nextOff) : null;
    const criticalBanner = formatGarCriticalBanner(kind, true)!;
    return {
      action: "GrexieAuthorityRegistry.proposeEmergencyRotationByTag()",
      contractFamily: "GrexieAuthorityRegistry",
      targetAddress,
      tag40: newTag40,
      tagHex: hasNewTag ? bytesToHex(newTagBytes) : undefined,
      label: kindLabel,
      criticalBanner,
      summary: `EMERGENCY tag40 rotation (${kindLabel})${targetAddress ? ` on ${targetAddress}` : ""}${devDestRes?.len ? ` (${devDestRes.len}B devDest)` : ""}${reasonRes?.value ? ` — "${reasonRes.value}"` : ""}`,
      isHighRisk: true,
      riskMessage: criticalBanner,
      trailingBytes: reasonRes ? bytes.length - reasonRes.nextOff : 0,
    };
  }
  if (sel === GAR_SEL_APPROVE_BY_TAG && bytes.length >= 12) {
    const proposalId = readU64Le(bytes, 4);
    return {
      action: "GrexieAuthorityRegistry.approveAuthorityChangeByTag()",
      contractFamily: "GrexieAuthorityRegistry",
      grantId: proposalId,
      criticalBanner: `RECOVERY MULTISIG CO-SIGN: Approves GrexieAuthorityRegistry proposal #${proposalId.toString()} — verify proposal kind, target, and destination on-chain before co-signing!`,
      summary: `Co-sign / approve recovery multisig authority proposal #${proposalId.toString()}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Casts your native tag40 recovery multisig approval for authority proposal #${proposalId.toString()}.`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === GAR_SEL_CANCEL_BY_TAG && bytes.length >= 14) {
    const proposalId = readU64Le(bytes, 4);
    const reasonRes = readFip4StringAt(bytes, 12);
    return {
      action: "GrexieAuthorityRegistry.cancelAuthorityChangeByTag()",
      contractFamily: "GrexieAuthorityRegistry",
      grantId: proposalId,
      label: reasonRes?.value,
      summary: `Cancel authority proposal #${proposalId.toString()} via tag40 recovery multisig${reasonRes?.value ? `: "${reasonRes.value}"` : ""}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Cancels GrexieAuthorityRegistry proposal #${proposalId.toString()} using tag40 recovery multisig.`,
      trailingBytes: reasonRes ? bytes.length - reasonRes.nextOff : 0,
    };
  }
  if (sel === GAR_SEL_AUTH_EXT_CANCEL_BY_TAG && bytes.length >= 68) {
    const targetAddress = encodeFortAddress(bytes.slice(4, 36));
    const actionDigestHex = bytesToHex(bytes.slice(36, 68));
    return {
      action: "GrexieAuthorityRegistry.authorizeExternalCancelByTag()",
      contractFamily: "GrexieAuthorityRegistry",
      targetAddress,
      nodeHashHex: actionDigestHex,
      summary: `Authorize external recovery cancel on ${targetAddress} (digest 0x${actionDigestHex.slice(0, 14)}…)`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Authorizes recovery multisig external cancellation on ${targetAddress} for digest 0x${actionDigestHex.slice(0, 16)}….`,
      trailingBytes: bytes.length - 68,
    };
  }
  if (sel === GAR_SEL_CONSUME_EXT_CANCEL_BY_TAG && bytes.length >= 36) {
    const actionDigestHex = bytesToHex(bytes.slice(4, 36));
    return {
      action: "GrexieAuthorityRegistry.consumeExternalCancelByTag()",
      contractFamily: "GrexieAuthorityRegistry",
      nodeHashHex: actionDigestHex,
      summary: `Consume external tag40 recovery cancel authorization (0x${actionDigestHex.slice(0, 14)}…)`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Consumes recovery multisig external cancel authorization 0x${actionDigestHex.slice(0, 16)}….`,
      trailingBytes: bytes.length - 36,
    };
  }
  if (sel === GAR_SEL_PROPOSE_CHANGE && bytes.length >= 79) {
    const kind = bytes[4];
    const kindLabel = GAR_PROPOSAL_KIND_LABELS[kind] ?? `Authority Change Kind #${kind}`;
    const targetBytes = bytes.slice(5, 37);
    const targetAddress = !isAllZeroBytes(targetBytes) ? encodeFortAddress(targetBytes) : undefined;
    const newTagBytes = bytes.slice(37, 77);
    const hasNewTag = !isAllZeroBytes(newTagBytes);
    const newTag40 = hasNewTag ? encodeTag40Base36(newTagBytes) : undefined;
    const newBytesRes = readFip4BytesU16At(bytes, 77);
    const newThresh =
      newBytesRes && newBytesRes.nextOff < bytes.length ? bytes[newBytesRes.nextOff] : undefined;
    const reasonRes =
      newBytesRes && newBytesRes.nextOff + 1 <= bytes.length
        ? readFip4StringAt(bytes, newBytesRes.nextOff + 1)
        : null;
    const idxRes = reasonRes ? readFip4BytesU16At(bytes, reasonRes.nextOff) : null;
    const sigsRes = idxRes ? readFip4BytesU16At(bytes, idxRes.nextOff) : null;
    const criticalBanner = formatGarCriticalBanner(kind, false);
    return {
      action: "GrexieAuthorityRegistry.proposeAuthorityChange()",
      contractFamily: "GrexieAuthorityRegistry",
      targetAddress,
      tag40: newTag40,
      tagHex: hasNewTag ? bytesToHex(newTagBytes) : undefined,
      label: kindLabel,
      criticalBanner,
      summary: `Propose authority change (${kindLabel})${targetAddress ? ` on ${targetAddress}` : ""}${newThresh ? ` (threshold=${newThresh})` : ""}${reasonRes?.value ? ` — "${reasonRes.value}"` : ""}`,
      isHighRisk: true,
      riskMessage:
        criticalBanner ??
        `HIGH RISK: Proposes GrexieAuthorityRegistry change (${kindLabel})${targetAddress ? ` on ${targetAddress}` : ""}.`,
      trailingBytes: sigsRes ? bytes.length - sigsRes.nextOff : 0,
    };
  }
  if (sel === GAR_SEL_PROPOSE_EMERGENCY && bytes.length >= 79) {
    const kind = bytes[4];
    const kindLabel = GAR_PROPOSAL_KIND_LABELS[kind] ?? `Emergency Rotation Kind #${kind}`;
    const targetBytes = bytes.slice(5, 37);
    const targetAddress = !isAllZeroBytes(targetBytes) ? encodeFortAddress(targetBytes) : undefined;
    const newTagBytes = bytes.slice(37, 77);
    const hasNewTag = !isAllZeroBytes(newTagBytes);
    const newTag40 = hasNewTag ? encodeTag40Base36(newTagBytes) : undefined;
    const devDestRes = readFip4BytesU16At(bytes, 77);
    const reasonRes = devDestRes ? readFip4StringAt(bytes, devDestRes.nextOff) : null;
    const idxRes = reasonRes ? readFip4BytesU16At(bytes, reasonRes.nextOff) : null;
    const sigsRes = idxRes ? readFip4BytesU16At(bytes, idxRes.nextOff) : null;
    const criticalBanner = formatGarCriticalBanner(kind, true)!;
    return {
      action: "GrexieAuthorityRegistry.proposeEmergencyRotation()",
      contractFamily: "GrexieAuthorityRegistry",
      targetAddress,
      tag40: newTag40,
      tagHex: hasNewTag ? bytesToHex(newTagBytes) : undefined,
      label: kindLabel,
      criticalBanner,
      summary: `EMERGENCY rotation (${kindLabel})${targetAddress ? ` on ${targetAddress}` : ""}${devDestRes?.len ? ` (${devDestRes.len}B devDest)` : ""}${reasonRes?.value ? ` — "${reasonRes.value}"` : ""}`,
      isHighRisk: true,
      riskMessage: criticalBanner,
      trailingBytes: sigsRes ? bytes.length - sigsRes.nextOff : 0,
    };
  }
  if (sel === GAR_SEL_EXECUTE_CHANGE && bytes.length >= 12) {
    const proposalId = readU64Le(bytes, 4);
    return {
      action: "GrexieAuthorityRegistry.executeAuthorityChange()",
      contractFamily: "GrexieAuthorityRegistry",
      grantId: proposalId,
      criticalBanner: `AUTHORITY EXECUTION ALERT: Executes matured GrexieAuthorityRegistry proposal #${proposalId.toString()} (may rotate operational keys, recovery multisig, Role-0 Dev Treasury Destination, or proxy implementation)!`,
      summary: `Execute matured GrexieAuthorityRegistry proposal #${proposalId.toString()}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Executes matured GrexieAuthorityRegistry authority change proposal #${proposalId.toString()}.`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === GAR_SEL_CANCEL_CHANGE && bytes.length >= 14) {
    const proposalId = readU64Le(bytes, 4);
    const reasonRes = readFip4StringAt(bytes, 12);
    const idxRes = reasonRes ? readFip4BytesU16At(bytes, reasonRes.nextOff) : null;
    const sigsRes = idxRes ? readFip4BytesU16At(bytes, idxRes.nextOff) : null;
    return {
      action: "GrexieAuthorityRegistry.cancelAuthorityChange()",
      contractFamily: "GrexieAuthorityRegistry",
      grantId: proposalId,
      label: reasonRes?.value,
      summary: `Cancel GrexieAuthorityRegistry proposal #${proposalId.toString()}${reasonRes?.value ? `: "${reasonRes.value}"` : ""}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Cancels GrexieAuthorityRegistry proposal #${proposalId.toString()}.`,
      trailingBytes: sigsRes ? bytes.length - sigsRes.nextOff : 0,
    };
  }
  if (sel === GAR_SEL_VERIFY_REC_CANCEL && bytes.length >= 36) {
    const actionDigestHex = bytesToHex(bytes.slice(4, 36));
    const idxRes = readFip4BytesU16At(bytes, 36);
    const sigsRes = idxRes ? readFip4BytesU16At(bytes, idxRes.nextOff) : null;
    return {
      action: "GrexieAuthorityRegistry.verifyAndRecordRecoveryCancel()",
      contractFamily: "GrexieAuthorityRegistry",
      nodeHashHex: actionDigestHex,
      summary: `Verify & record recovery multisig cancellation digest 0x${actionDigestHex.slice(0, 14)}…`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Records recovery multisig cancellation for external digest 0x${actionDigestHex.slice(0, 16)}….`,
      trailingBytes: sigsRes ? bytes.length - sigsRes.nextOff : 0,
    };
  }
  // GrexieAuthorityRegistry views
  if (
    sel === GAR_SEL_AUTHORITY_OF ||
    sel === GAR_SEL_IS_OPERATIONAL ||
    sel === GAR_SEL_IS_RECOVERY ||
    sel === GAR_SEL_RECOVERY_TAG_CONFIG ||
    sel === GAR_SEL_RECOVERY_TAG_AT ||
    sel === GAR_SEL_PROPOSAL_APPROVAL_STATUS ||
    sel === GAR_SEL_AUTHORITY_EPOCH_OF ||
    sel === GAR_SEL_DEV_TREASURY_DEST ||
    sel === GAR_SEL_RECOVERY_CONFIG ||
    sel === GAR_SEL_RECOVERY_KEY_AT
  ) {
    const viewNameMap: Record<string, string> = {
      [GAR_SEL_AUTHORITY_OF]: "authorityOf()",
      [GAR_SEL_IS_OPERATIONAL]: "isOperational()",
      [GAR_SEL_IS_RECOVERY]: "isRecovery()",
      [GAR_SEL_RECOVERY_TAG_CONFIG]: "recoveryTagConfig()",
      [GAR_SEL_RECOVERY_TAG_AT]: "recoveryTagAt()",
      [GAR_SEL_PROPOSAL_APPROVAL_STATUS]: "proposalApprovalStatus()",
      [GAR_SEL_AUTHORITY_EPOCH_OF]: "authorityEpochOf()",
      [GAR_SEL_DEV_TREASURY_DEST]: "devTreasuryDestination()",
      [GAR_SEL_RECOVERY_CONFIG]: "recoveryConfig()",
      [GAR_SEL_RECOVERY_KEY_AT]: "recoveryKeyAt()",
    };
    return {
      action: `GrexieAuthorityRegistry.${viewNameMap[sel]}`,
      contractFamily: "GrexieAuthorityRegistry",
      trailingBytes: 0,
    };
  }
  if (sel === GAR_SEL_GET_PROPOSAL && bytes.length >= 12 && isKnownAuthorityRegistryAddress(ctx?.contractAddress)) {
    const id = readU64Le(bytes, 4);
    return {
      action: "GrexieAuthorityRegistry.getProposal()",
      contractFamily: "GrexieAuthorityRegistry",
      grantId: id,
      trailingBytes: bytes.length - 12,
    };
  }

  // --- FortitudeBugBountyPayout (FIP-120 / v0.9.5 Bug Bounty Treasury & Discretionary Tip Engine) ---
  if (sel === BTY_SEL_INIT_PROXY_CORE && bytes.length >= 116) {
    const cid = readU64Le(bytes, 4);
    const registryAddr = encodeFortAddress(bytes.slice(12, 44));
    const daoAddr = encodeFortAddress(bytes.slice(44, 76));
    const preInit = readU128Le(bytes, 84);
    const postInit = readU128Le(bytes, 100);
    const pkRes = readFip4BytesU16At(bytes, 116);
    return {
      action: "FortitudeBugBountyPayout.initProxyCore()",
      contractFamily: "FortitudeBugBountyPayout",
      targetAddress: registryAddr,
      rawAmount: preInit + postInit,
      summary: `Initialize Bug Bounty proxy (chainId=${cid.toString()}, registry=${registryAddr}, dao=${daoAddr})`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: One-time initialization of FortitudeBugBountyProxy on chain ${cid.toString()}.`,
      trailingBytes: pkRes ? bytes.length - pkRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_TOP_UP_POST_MAINNET) {
    return {
      action: "FortitudeBugBountyPayout.topUpPostMainnet()",
      contractFamily: "FortitudeBugBountyPayout",
      summary: "Deposit attached FORT into Bug Bounty Post-Mainnet bucket",
      trailingBytes: bytes.length - 4,
    };
  }
  if (sel === BTY_SEL_TOP_UP_FROM_DAO && bytes.length >= 5) {
    const bucket = bytes[4];
    const bucketLabel = BTY_BUCKET_LABELS[bucket] ?? `Bucket #${bucket}`;
    return {
      action: "FortitudeBugBountyPayout.topUpFromDao()",
      contractFamily: "FortitudeBugBountyPayout",
      label: bucketLabel,
      summary: `Credit DAO top-up FORT into Bug Bounty ${bucketLabel}`,
      trailingBytes: bytes.length - 5,
    };
  }
  if (sel === BTY_SEL_SYNC_VESTING) {
    return {
      action: "FortitudeBugBountyPayout.syncBountyVesting()",
      contractFamily: "FortitudeBugBountyPayout",
      summary: "Sync linear Pool 3 Bug Bounty vesting release into Post-Mainnet bucket",
      trailingBytes: bytes.length - 4,
    };
  }
  if (sel === BTY_SEL_IMPORT_PRE_ANCHORS && bytes.length >= 6) {
    const anchorsRes = readFip4BytesU16At(bytes, 4);
    const sigRes = anchorsRes ? readFip4BytesU16At(bytes, anchorsRes.nextOff) : null;
    return {
      action: "FortitudeBugBountyPayout.importPreMainnetAnchors()",
      contractFamily: "FortitudeBugBountyPayout",
      summary: `Import pre-mainnet bug bounty report anchors (${anchorsRes ? `${anchorsRes.len}B packed` : "malformed"})`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Imports pre-mainnet anchored report roots into FortitudeBugBountyPayout.`,
      trailingBytes: sigRes ? bytes.length - sigRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_FINALIZE_PRE_IMPORT && bytes.length >= 10) {
    const totalReports = readU32Le(bytes, 4);
    const urlRes = readFip4StringAt(bytes, 8);
    const hashHex =
      urlRes && urlRes.nextOff + 32 <= bytes.length
        ? bytesToHex(bytes.slice(urlRes.nextOff, urlRes.nextOff + 32))
        : undefined;
    const sigRes =
      urlRes && urlRes.nextOff + 32 <= bytes.length
        ? readFip4BytesU16At(bytes, urlRes.nextOff + 32)
        : null;
    return {
      action: "FortitudeBugBountyPayout.finalizePreMainnetImport()",
      contractFamily: "FortitudeBugBountyPayout",
      nodeHashHex: hashHex,
      label: urlRes?.value,
      summary: `Permanently finalize pre-mainnet anchor import (${totalReports} total reports, manifest=${urlRes?.value ?? "malformed"})`,
      isHighRisk: true,
      riskMessage: `HIGH RISK (IRREVERSIBLE): Permanently locks pre-mainnet bug bounty anchor import at ${totalReports} reports (manifestHash=0x${(hashHex ?? "").slice(0, 16)}…).`,
      trailingBytes: sigRes ? bytes.length - sigRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_ANCHOR_REPORTS && bytes.length >= 40) {
    const rootHex = bytesToHex(bytes.slice(4, 36));
    const count = readU32Le(bytes, 36);
    const sigRes = readFip4BytesU16At(bytes, 40);
    return {
      action: "FortitudeBugBountyPayout.anchorReports()",
      contractFamily: "FortitudeBugBountyPayout",
      nodeHashHex: rootHex,
      summary: `Anchor ${count} post-mainnet bug bounty report(s) under Merkle root 0x${rootHex.slice(0, 14)}…`,
      trailingBytes: sigRes ? bytes.length - sigRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_AMEND_PAYEE && bytes.length >= 76) {
    const reportCmHex = bytesToHex(bytes.slice(4, 36));
    const seq = readU64Le(bytes, 68);
    const pkRes = readFip4BytesU16At(bytes, 76);
    const sigRes = pkRes ? readFip4BytesU16At(bytes, pkRes.nextOff) : null;
    return {
      action: "FortitudeBugBountyPayout.amendPayee()",
      contractFamily: "FortitudeBugBountyPayout",
      nodeHashHex: reportCmHex,
      grantId: seq,
      summary: `Amend researcher payee commitment for report 0x${reportCmHex.slice(0, 14)}… (seq=${seq.toString()})`,
      trailingBytes: sigRes ? bytes.length - sigRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_SCHEDULE_PAYOUT && bytes.length >= 70) {
    const reportCmHex = bytesToHex(bytes.slice(36, 68));
    const proofRes = readFip4Bytes32ArrayU16At(bytes, 68);
    if (proofRes && proofRes.nextOff + 154 <= bytes.length) {
      const off = proofRes.nextOff;
      const isPre = bytes[off + 8] !== 0;
      const severity = bytes[off + 9];
      const sevLabel = BTY_SEVERITY_LABELS[severity] ?? `Severity #${severity}`;
      const amount = readU128Le(bytes, off + 10);
      const sigRes = readFip4BytesU16At(bytes, off + 154);
      return {
        action: "FortitudeBugBountyPayout.schedulePayout()",
        contractFamily: "FortitudeBugBountyPayout",
        nodeHashHex: reportCmHex,
        rawAmount: amount,
        boolFlag: isPre,
        label: sevLabel,
        summary: `Schedule ${isPre ? "Pre-Mainnet" : "Post-Mainnet"} ${sevLabel} bug bounty payout (${amount.toString()} raw FORT, proofDepth=${proofRes.count})`,
        isHighRisk: true,
        riskMessage: `HIGH RISK: Schedules ${sevLabel} bug bounty payout of ${amount.toString()} raw FORT for report 0x${reportCmHex.slice(0, 14)}… (requires Treasury authorizeBatch + publishPayout).`,
        trailingBytes: sigRes ? bytes.length - sigRes.nextOff : 0,
      };
    }
    return {
      action: "FortitudeBugBountyPayout.schedulePayout()",
      contractFamily: "FortitudeBugBountyPayout",
      nodeHashHex: reportCmHex,
      isHighRisk: true,
      riskMessage: "HIGH RISK: Schedules FortitudeBugBountyPayout payout (malformed or truncated arguments).",
      trailingBytes: 0,
    };
  }
  if (sel === BTY_SEL_WITHDRAW_PENDING && bytes.length >= 12) {
    const payoutId = readU64Le(bytes, 4);
    const sigRes = readFip4BytesU16At(bytes, 12);
    return {
      action: "FortitudeBugBountyPayout.withdrawPending()",
      contractFamily: "FortitudeBugBountyPayout",
      grantId: payoutId,
      summary: `Withdraw pending bug bounty payout #${payoutId.toString()} before batch authorization`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Withdraws pending bug bounty payout #${payoutId.toString()}.`,
      trailingBytes: sigRes ? bytes.length - sigRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_EXPIRE_PENDING && bytes.length >= 12) {
    const payoutId = readU64Le(bytes, 4);
    return {
      action: "FortitudeBugBountyPayout.expirePendingPayout()",
      contractFamily: "FortitudeBugBountyPayout",
      grantId: payoutId,
      summary: `Expire 30-day unapproved bug bounty payout #${payoutId.toString()}`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === BTY_SEL_AUTHORIZE_BATCH && bytes.length >= 14) {
    const packedRes = readFip4BytesU16At(bytes, 4);
    const batchNonce =
      packedRes && packedRes.nextOff + 8 <= bytes.length
        ? readU64Le(bytes, packedRes.nextOff)
        : undefined;
    const sigRes =
      packedRes && packedRes.nextOff + 8 <= bytes.length
        ? readFip4BytesU16At(bytes, packedRes.nextOff + 8)
        : null;
    const itemCount = packedRes ? Math.floor(packedRes.len / 8) : 0;
    return {
      action: "FortitudeBugBountyPayout.authorizeBatch()",
      contractFamily: "FortitudeBugBountyPayout",
      grantId: batchNonce,
      summary: `Authorize & timelock bug bounty payout batch of ${itemCount} payout(s) (batchNonce=${batchNonce?.toString() ?? "?"})`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Treasury operational batch authorization of ${itemCount} bug bounty payout(s) (7d Mainnet / 10m Maranaia timelock).`,
      trailingBytes: sigRes ? bytes.length - sigRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_CANCEL_PAYOUT && bytes.length >= 15) {
    const payoutId = readU64Le(bytes, 4);
    const reasonRes = readFip4StringAt(bytes, 12);
    const authMode = reasonRes && reasonRes.nextOff < bytes.length ? bytes[reasonRes.nextOff] : undefined;
    const authLabel = authMode !== undefined ? (BTY_AUTH_MODE_LABELS[authMode] ?? `Mode #${authMode}`) : "?";
    const d1 = reasonRes && reasonRes.nextOff + 1 <= bytes.length ? readFip4BytesU16At(bytes, reasonRes.nextOff + 1) : null;
    const d2 = d1 ? readFip4BytesU16At(bytes, d1.nextOff) : null;
    return {
      action: "FortitudeBugBountyPayout.cancelPayout()",
      contractFamily: "FortitudeBugBountyPayout",
      grantId: payoutId,
      label: authLabel,
      summary: `Cancel bug bounty payout #${payoutId.toString()} (${authLabel}${reasonRes?.value ? `: "${reasonRes.value}"` : ""})`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Cancels bug bounty payout #${payoutId.toString()} via ${authLabel}.`,
      trailingBytes: d2 ? bytes.length - d2.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_PUBLISH_PAYOUT) {
    const payoutId = bytes.length >= 12 ? readU64Le(bytes, 4) : undefined;
    const discRes = bytes.length >= 12 ? readDisclosure4At(bytes, 12) : null;
    if (payoutId === undefined || !discRes || discRes.nextOff + 1 > bytes.length) {
      return {
        action: "FortitudeBugBountyPayout.publishPayout()",
        contractFamily: "FortitudeBugBountyPayout",
        grantId: payoutId,
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeBugBountyPayout.publishPayout() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const severity = bytes[discRes.nextOff];
    const sevLabel = BTY_SEVERITY_LABELS[severity] ?? `Severity #${severity}`;
    const fixRefRes = readFip4StringAt(bytes, discRes.nextOff + 1);
    const findingRes = fixRefRes ? readFip4BytesU16At(bytes, fixRefRes.nextOff) : null;
    const tailSigRes =
      findingRes && findingRes.nextOff + 160 <= bytes.length
        ? readFip4BytesU16At(bytes, findingRes.nextOff + 160)
        : null;
    const normalizedDisc: PublicDisclosureInfo = {
      ...discRes.disclosure,
      recipientName: discRes.disclosure.recipientName.trim() || "anonymous researcher",
    };
    return {
      action: "FortitudeBugBountyPayout.publishPayout()",
      contractFamily: "FortitudeBugBountyPayout",
      grantId: payoutId,
      label: sevLabel,
      disclosure: normalizedDisc,
      summary: `Publish public disclosure for ${sevLabel} bounty payout #${payoutId.toString()} ("${normalizedDisc.recipientName}"${fixRefRes?.value ? `, fix=${fixRefRes.value}` : ""})`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Publishes final disclosure & unlocks claim for bug bounty payout #${payoutId.toString()}. Mandatory GitHub SHA3-256 rationale verification required.`,
      trailingBytes: tailSigRes ? bytes.length - tailSigRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_CLAIM_PAYOUT && bytes.length >= 12) {
    const payoutId = readU64Le(bytes, 4);
    const envRes = readFip4BytesU16At(bytes, 12);
    const proofRes = envRes ? readFip4BytesU16At(bytes, envRes.nextOff) : null;
    return {
      action: "FortitudeBugBountyPayout.claimPayout()",
      contractFamily: "FortitudeBugBountyPayout",
      grantId: payoutId,
      summary: `Claim shielded bug bounty payout #${payoutId.toString()}`,
      trailingBytes: proofRes ? bytes.length - proofRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_REGISTER_OPENING && bytes.length >= 165) {
    const reportCmHex = bytesToHex(bytes.slice(4, 36));
    const isPre = bytes[36] !== 0;
    return {
      action: "FortitudeBugBountyPayout.registerReportOpening()",
      contractFamily: "FortitudeBugBountyPayout",
      nodeHashHex: reportCmHex,
      boolFlag: isPre,
      summary: `Register ${isPre ? "pre-mainnet" : "post-mainnet"} report commitment opening for 0x${reportCmHex.slice(0, 14)}…`,
      trailingBytes: bytes.length - 165,
    };
  }
  if (sel === BTY_SEL_SCHEDULE_TIP) {
    // scheduleTip(bytes32 reportCommitmentOrZero, bytes32[] proof, u64 leafIndex, bytes32 anchorRoot,
    //   bytes32 recipientCommitment, u8 bucket, uint128 amount, u64 tipNonce,
    //   string recipientName, string reason, string rationaleUrl, bytes32 rationaleHash, bytes backendSig)
    if (bytes.length < 38) {
      return {
        action: "FortitudeBugBountyPayout.scheduleTip()",
        contractFamily: "FortitudeBugBountyPayout",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeBugBountyPayout.scheduleTip() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const reportBytes = bytes.slice(4, 36);
    const hasLinkedReport = !isAllZeroBytes(reportBytes);
    const proofRes = readFip4Bytes32ArrayU16At(bytes, 36);
    if (!proofRes || proofRes.nextOff + 97 > bytes.length) {
      return {
        action: "FortitudeBugBountyPayout.scheduleTip()",
        contractFamily: "FortitudeBugBountyPayout",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeBugBountyPayout.scheduleTip() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const off = proofRes.nextOff;
    // off + 0..8: leafIndex (u64), off + 8..40: anchorRoot, off + 40..72: recipientCommitment
    const bucket = bytes[off + 72];
    const bucketLabel = BTY_BUCKET_LABELS[bucket] ?? `Bucket #${bucket}`;
    const amount = readU128Le(bytes, off + 73);
    const tipNonce = readU64Le(bytes, off + 89);
    const discRes = readDisclosure4At(bytes, off + 97);
    if (!discRes) {
      return {
        action: "FortitudeBugBountyPayout.scheduleTip()",
        contractFamily: "FortitudeBugBountyPayout",
        rawAmount: amount,
        grantId: tipNonce,
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeBugBountyPayout.scheduleTip() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const sigRes = readFip4BytesU16At(bytes, discRes.nextOff);
    const normalizedDisc: PublicDisclosureInfo = {
      ...discRes.disclosure,
      recipientName: discRes.disclosure.recipientName.trim() || "anonymous researcher",
    };
    const isPreMainnetBucket = bucket === 0;
    const isPostMainnetBucket = bucket === 1;
    const bucketMaxTipRaw = isPreMainnetBucket
      ? MAX_PRE_MAINNET_TIP_FORT
      : MAX_POST_MAINNET_TIP_FORT;
    const bucketCapLabel = isPreMainnetBucket ? "10,000 FORT" : "5,000 FORT";
    const bucketCapConstName = isPreMainnetBucket
      ? "MAX_PRE_MAINNET_TIP_FORT"
      : "MAX_POST_MAINNET_TIP_FORT";
    const exceedsCap = amount > bucketMaxTipRaw;
    const risks = [
      `HIGH RISK: Schedules discretionary contributor tip (${amount.toString()} raw FORT from ${bucketLabel}${hasLinkedReport ? ", linked to paid report" : ", standalone"}, <= ${bucketCapLabel} cap) for "${normalizedDisc.recipientName}". Mandatory GitHub SHA3-256 rationale verification required.`,
    ];
    if (!isPreMainnetBucket && !isPostMainnetBucket) {
      risks.push(`WARNING: Invalid Bug Bounty bucket (${bucket}; expected 0=Pre-Mainnet or 1=Post-Mainnet).`);
    } else if (exceedsCap) {
      risks.push(
        `WARNING: Tip amount exceeds ${bucketCapLabel} ${bucketCapConstName} protocol cap for ${bucketLabel} (will revert on-chain).`
      );
    }
    return {
      action: "FortitudeBugBountyPayout.scheduleTip()",
      contractFamily: "FortitudeBugBountyPayout",
      nodeHashHex: hasLinkedReport ? bytesToHex(reportBytes) : undefined,
      rawAmount: amount,
      grantId: tipNonce,
      label: bucketLabel,
      disclosure: normalizedDisc,
      summary: `Schedule discretionary contributor tip (${amount.toString()} raw FORT, ${bucketLabel}) for "${normalizedDisc.recipientName}"`,
      isHighRisk: true,
      riskMessage: risks.join(" "),
      trailingBytes: sigRes ? bytes.length - sigRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_WITHDRAW_PENDING_TIP && bytes.length >= 12) {
    const tipId = readU64Le(bytes, 4);
    const sigRes = readFip4BytesU16At(bytes, 12);
    return {
      action: "FortitudeBugBountyPayout.withdrawPendingTip()",
      contractFamily: "FortitudeBugBountyPayout",
      grantId: tipId,
      summary: `Withdraw pending contributor tip #${tipId.toString()}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Withdraws pending contributor tip #${tipId.toString()}.`,
      trailingBytes: sigRes ? bytes.length - sigRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_EXPIRE_PENDING_TIP && bytes.length >= 12) {
    const tipId = readU64Le(bytes, 4);
    return {
      action: "FortitudeBugBountyPayout.expirePendingTip()",
      contractFamily: "FortitudeBugBountyPayout",
      grantId: tipId,
      summary: `Expire 30-day unapproved contributor tip #${tipId.toString()}`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === BTY_SEL_AUTHORIZE_TIP_BATCH && bytes.length >= 14) {
    const packedRes = readFip4BytesU16At(bytes, 4);
    const batchNonce =
      packedRes && packedRes.nextOff + 8 <= bytes.length
        ? readU64Le(bytes, packedRes.nextOff)
        : undefined;
    const sigRes =
      packedRes && packedRes.nextOff + 8 <= bytes.length
        ? readFip4BytesU16At(bytes, packedRes.nextOff + 8)
        : null;
    const itemCount = packedRes ? Math.floor(packedRes.len / 8) : 0;
    return {
      action: "FortitudeBugBountyPayout.authorizeTipBatch()",
      contractFamily: "FortitudeBugBountyPayout",
      grantId: batchNonce,
      summary: `Authorize & timelock contributor tip batch of ${itemCount} tip(s) (batchNonce=${batchNonce?.toString() ?? "?"})`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Treasury operational batch authorization of ${itemCount} discretionary contributor tip(s).`,
      trailingBytes: sigRes ? bytes.length - sigRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_CANCEL_TIP && bytes.length >= 15) {
    const tipId = readU64Le(bytes, 4);
    const reasonRes = readFip4StringAt(bytes, 12);
    const authMode = reasonRes && reasonRes.nextOff < bytes.length ? bytes[reasonRes.nextOff] : undefined;
    const authLabel = authMode !== undefined ? (BTY_AUTH_MODE_LABELS[authMode] ?? `Mode #${authMode}`) : "?";
    const d1 = reasonRes && reasonRes.nextOff + 1 <= bytes.length ? readFip4BytesU16At(bytes, reasonRes.nextOff + 1) : null;
    const d2 = d1 ? readFip4BytesU16At(bytes, d1.nextOff) : null;
    return {
      action: "FortitudeBugBountyPayout.cancelTip()",
      contractFamily: "FortitudeBugBountyPayout",
      grantId: tipId,
      label: authLabel,
      summary: `Cancel contributor tip #${tipId.toString()} (${authLabel}${reasonRes?.value ? `: "${reasonRes.value}"` : ""})`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Cancels discretionary contributor tip #${tipId.toString()} via ${authLabel}.`,
      trailingBytes: d2 ? bytes.length - d2.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_CLAIM_TIP && bytes.length >= 12) {
    const tipId = readU64Le(bytes, 4);
    const envRes = readFip4BytesU16At(bytes, 12);
    const proofRes = envRes ? readFip4BytesU16At(bytes, envRes.nextOff) : null;
    return {
      action: "FortitudeBugBountyPayout.claimTip()",
      contractFamily: "FortitudeBugBountyPayout",
      grantId: tipId,
      summary: `Claim shielded contributor tip #${tipId.toString()}`,
      trailingBytes: proofRes ? bytes.length - proofRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_SCHEDULE_REWARD_TABLE && bytes.length >= 6) {
    const bandsRes = readFip4BytesU16At(bytes, 4);
    return {
      action: "FortitudeBugBountyPayout.scheduleRewardTable()",
      contractFamily: "FortitudeBugBountyPayout",
      summary: `Schedule versioned Bug Bounty reward table update (${bandsRes?.len ?? 0}B bands, 30d Mainnet / 1h Maranaia timelock)`,
      isHighRisk: true,
      riskMessage: "HIGH RISK: Schedules new Bug Bounty severity reward table (30d Mainnet / 1h Maranaia timelock).",
      trailingBytes: bandsRes ? bytes.length - bandsRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_REVOKE_REWARD_TABLE && bytes.length >= 6) {
    const reasonRes = readFip4StringAt(bytes, 4);
    const idxRes = reasonRes ? readFip4BytesU16At(bytes, reasonRes.nextOff) : null;
    const sigsRes = idxRes ? readFip4BytesU16At(bytes, idxRes.nextOff) : null;
    return {
      action: "FortitudeBugBountyPayout.revokeRewardTable()",
      contractFamily: "FortitudeBugBountyPayout",
      label: reasonRes?.value,
      summary: `Revoke pending Bug Bounty reward table update${reasonRes?.value ? `: "${reasonRes.value}"` : ""}`,
      isHighRisk: true,
      riskMessage: "HIGH RISK: Revokes pending Bug Bounty reward table update.",
      trailingBytes: sigsRes ? bytes.length - sigsRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_EXECUTE_REWARD_TABLE) {
    return {
      action: "FortitudeBugBountyPayout.executeRewardTable()",
      contractFamily: "FortitudeBugBountyPayout",
      summary: "Activate matured Bug Bounty reward table version",
      isHighRisk: true,
      riskMessage: "HIGH RISK: Activates matured Bug Bounty reward table version for future report anchors.",
      trailingBytes: bytes.length - 4,
    };
  }
  if (sel === BTY_SEL_SCHEDULE_UPGRADE && bytes.length >= 42) {
    const newImpl = encodeFortAddress(bytes.slice(4, 36));
    const srcUrlRes = readFip4StringAt(bytes, 36);
    const sumRes = srcUrlRes ? readFip4StringAt(bytes, srcUrlRes.nextOff) : null;
    const auditRes = sumRes ? readFip4StringAt(bytes, sumRes.nextOff) : null;
    const layoutVer =
      auditRes && auditRes.nextOff + 4 <= bytes.length
        ? readU32Le(bytes, auditRes.nextOff)
        : undefined;
    const banner = `CRITICAL PROXY UPGRADE ALERT: Schedules FortitudeBugBountyProxy upgrade to ${newImpl} (30d Mainnet / 1h Maranaia timelock, layoutVersion=${layoutVer ?? "?"})!`;
    return {
      action: "FortitudeBugBountyPayout.scheduleUpgrade()",
      contractFamily: "FortitudeBugBountyPayout",
      targetAddress: newImpl,
      label: sumRes?.value,
      criticalBanner: banner,
      summary: `Schedule Bug Bounty proxy upgrade to ${newImpl}${sumRes?.value ? `: "${sumRes.value}"` : ""}`,
      isHighRisk: true,
      riskMessage: banner,
      trailingBytes: auditRes && auditRes.nextOff + 4 <= bytes.length ? bytes.length - (auditRes.nextOff + 4) : 0,
    };
  }
  if (sel === BTY_SEL_REVOKE_UPGRADE && bytes.length >= 6) {
    const reasonRes = readFip4StringAt(bytes, 4);
    const idxRes = reasonRes ? readFip4BytesU16At(bytes, reasonRes.nextOff) : null;
    const sigsRes = idxRes ? readFip4BytesU16At(bytes, idxRes.nextOff) : null;
    return {
      action: "FortitudeBugBountyPayout.revokeUpgrade()",
      contractFamily: "FortitudeBugBountyPayout",
      label: reasonRes?.value,
      summary: `Revoke pending Bug Bounty proxy upgrade${reasonRes?.value ? `: "${reasonRes.value}"` : ""}`,
      isHighRisk: true,
      riskMessage: "HIGH RISK: Revokes pending FortitudeBugBountyProxy upgrade.",
      trailingBytes: sigsRes ? bytes.length - sigsRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_EXECUTE_UPGRADE) {
    const banner =
      "CRITICAL PROXY UPGRADE EXECUTION: Applies matured FortitudeBugBountyProxy implementation upgrade!";
    return {
      action: "FortitudeBugBountyPayout.executeUpgrade()",
      contractFamily: "FortitudeBugBountyPayout",
      criticalBanner: banner,
      summary: "Execute matured FortitudeBugBountyProxy implementation upgrade",
      isHighRisk: true,
      riskMessage: banner,
      trailingBytes: bytes.length - 4,
    };
  }
  if (sel === BTY_SEL_SCHEDULE_BACKEND_KEY && bytes.length >= 6) {
    const pkRes = readFip4BytesU16At(bytes, 4);
    return {
      action: "FortitudeBugBountyPayout.scheduleBackendKeyRotation()",
      contractFamily: "FortitudeBugBountyPayout",
      summary: `Schedule Bug Bounty backend ML-DSA-65 signing key rotation (${pkRes?.len ?? 0}B pubkey, 7d Mainnet / 10m Maranaia timelock)`,
      isHighRisk: true,
      riskMessage: "HIGH RISK: Schedules rotation of Bug Bounty backend ML-DSA-65 signing key.",
      trailingBytes: pkRes ? bytes.length - pkRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_CANCEL_BACKEND_KEY && bytes.length >= 6) {
    const reasonRes = readFip4StringAt(bytes, 4);
    const idxRes = reasonRes ? readFip4BytesU16At(bytes, reasonRes.nextOff) : null;
    const sigsRes = idxRes ? readFip4BytesU16At(bytes, idxRes.nextOff) : null;
    return {
      action: "FortitudeBugBountyPayout.cancelBackendKeyRotation()",
      contractFamily: "FortitudeBugBountyPayout",
      label: reasonRes?.value,
      summary: `Cancel pending Bug Bounty backend key rotation${reasonRes?.value ? `: "${reasonRes.value}"` : ""}`,
      isHighRisk: true,
      riskMessage: "HIGH RISK: Cancels pending Bug Bounty backend ML-DSA-65 key rotation.",
      trailingBytes: sigsRes ? bytes.length - sigsRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_EXECUTE_BACKEND_KEY) {
    return {
      action: "FortitudeBugBountyPayout.executeBackendKeyRotation()",
      contractFamily: "FortitudeBugBountyPayout",
      summary: "Activate matured Bug Bounty backend ML-DSA-65 signing key",
      isHighRisk: true,
      riskMessage: "HIGH RISK: Activates rotated Bug Bounty backend ML-DSA-65 signing key.",
      trailingBytes: bytes.length - 4,
    };
  }
  if (sel === BTY_SEL_CLOSE_PRE_REPORT && bytes.length >= 39) {
    const reportCmHex = bytesToHex(bytes.slice(4, 36));
    const resKind = bytes[36];
    const sigRes = readFip4BytesU16At(bytes, 37);
    return {
      action: "FortitudeBugBountyPayout.closePreMainnetReport()",
      contractFamily: "FortitudeBugBountyPayout",
      nodeHashHex: reportCmHex,
      summary: `Close pre-mainnet report 0x${reportCmHex.slice(0, 14)}… (resolutionKind=${resKind}, signed=${sigRes ? `${sigRes.len}B` : "malformed"})`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Permanently closes pre-mainnet bug bounty report 0x${reportCmHex.slice(0, 14)}… (resolutionKind=${resKind}) with backend ML-DSA-65 attestation.`,
      trailingBytes: sigRes ? bytes.length - sigRes.nextOff : 0,
    };
  }
  if (sel === BTY_SEL_ROLLOVER_PRE) {
    return {
      action: "FortitudeBugBountyPayout.rolloverPreMainnet()",
      contractFamily: "FortitudeBugBountyPayout",
      summary: "Roll unreserved Pre-Mainnet Bug Bounty balance into Post-Mainnet bucket",
      trailingBytes: bytes.length - 4,
    };
  }
  // FortitudeBugBountyPayout views
  if (
    sel === BTY_SEL_BUCKET_BALANCES ||
    sel === BTY_SEL_GET_REWARD_BAND ||
    sel === BTY_SEL_GET_ANCHOR ||
    sel === BTY_SEL_GET_ANCHOR_TSA ||
    sel === BTY_SEL_LATEST_AMENDMENT ||
    sel === BTY_SEL_GET_PAYOUT ||
    sel === BTY_SEL_GET_PAYOUT_DISC ||
    sel === BTY_SEL_IS_REPORT_PAID ||
    sel === BTY_SEL_GET_TIP ||
    sel === BTY_SEL_GET_TIP_DISC ||
    sel === BTY_SEL_AUTHORITY_REGISTRY
  ) {
    const btyViewMap: Record<string, string> = {
      [BTY_SEL_BUCKET_BALANCES]: "bucketBalances()",
      [BTY_SEL_GET_REWARD_BAND]: "getRewardBand()",
      [BTY_SEL_GET_ANCHOR]: "getAnchor()",
      [BTY_SEL_GET_ANCHOR_TSA]: "getAnchorBlockTsa()",
      [BTY_SEL_LATEST_AMENDMENT]: "latestPayeeAmendment()",
      [BTY_SEL_GET_PAYOUT]: "getPayout()",
      [BTY_SEL_GET_PAYOUT_DISC]: "getPayoutDisclosure()",
      [BTY_SEL_IS_REPORT_PAID]: "isReportPaid()",
      [BTY_SEL_GET_TIP]: "getTip()",
      [BTY_SEL_GET_TIP_DISC]: "getTipDisclosure()",
      [BTY_SEL_AUTHORITY_REGISTRY]: "authorityRegistry()",
    };
    return {
      action: `FortitudeBugBountyPayout.${btyViewMap[sel]}`,
      contractFamily: "FortitudeBugBountyPayout",
      trailingBytes: 0,
    };
  }
  // FortitudeLiquidityPool view selectors
  if (sel === FLP_SEL_AVAILABLE_FORT) {
    return { action: "FortitudeLiquidityPool.availableFort()", contractFamily: "FortitudeLiquidityPool", trailingBytes: bytes.length - 4 };
  }
  if (sel === FLP_SEL_GET_ISSUANCE && bytes.length >= 12) {
    const id = readU64Le(bytes, 4);
    return { action: "FortitudeLiquidityPool.getIssuance()", contractFamily: "FortitudeLiquidityPool", grantId: id, trailingBytes: bytes.length - 12 };
  }
  if (sel === FLP_SEL_GET_DISCLOSURE && bytes.length >= 12) {
    const id = readU64Le(bytes, 4);
    return { action: "FortitudeLiquidityPool.getIssuanceDisclosure()", contractFamily: "FortitudeLiquidityPool", grantId: id, trailingBytes: bytes.length - 12 };
  }
  if (sel === FLP_SEL_GET_LP_HOLDING && bytes.length >= 44) {
    const id = readU64Le(bytes, 4);
    const targetAddress = encodeFortAddress(bytes.slice(12, 44));
    return { action: "FortitudeLiquidityPool.getIssuanceLpHolding()", contractFamily: "FortitudeLiquidityPool", grantId: id, targetAddress, trailingBytes: bytes.length - 44 };
  }
  if (sel === FLP_SEL_LIST_ISSUANCES && bytes.length >= 20) {
    return { action: "FortitudeLiquidityPool.listIssuances()", contractFamily: "FortitudeLiquidityPool", trailingBytes: bytes.length - 20 };
  }
  if (
    sel === FLP_SEL_CHAIN_ID ||
    sel === FLP_SEL_GENESIS_HASH ||
    sel === FLP_SEL_ISSUER ||
    sel === FLP_SEL_POOL_CAP ||
    sel === FLP_SEL_TOTAL_DISBURSED ||
    sel === FLP_SEL_TOTAL_RESERVED ||
    sel === FLP_SEL_TOTAL_RETURNED ||
    sel === FLP_SEL_TOTAL_CANCELLED ||
    sel === FLP_SEL_ISSUANCE_COUNT
  ) {
    const viewNameMap: Record<string, string> = {
      [FLP_SEL_CHAIN_ID]: "chainId()",
      [FLP_SEL_GENESIS_HASH]: "genesisHash()",
      [FLP_SEL_ISSUER]: "issuer()",
      [FLP_SEL_POOL_CAP]: "poolCap()",
      [FLP_SEL_TOTAL_DISBURSED]: "totalDisbursed()",
      [FLP_SEL_TOTAL_RESERVED]: "totalReserved()",
      [FLP_SEL_TOTAL_RETURNED]: "totalReturnedFort()",
      [FLP_SEL_TOTAL_CANCELLED]: "totalCancelled()",
      [FLP_SEL_ISSUANCE_COUNT]: "issuanceCount()",
    };
    return {
      action: `FortitudeLiquidityPool.${viewNameMap[sel]}`,
      contractFamily: "FortitudeLiquidityPool",
      trailingBytes: bytes.length - 4,
    };
  }

  // --- FortitudeGrantsDAO v0.9.5 (G1) Disclosure-Bearing Scheduled Bootstrap Actions (13 selectors) ---
  if (sel === DAO_SEL_SCHEDULE_BOOTSTRAP) {
    if (bytes.length < 117) {
      return {
        action: "FortitudeGrantsDAO.scheduleBootstrapAction()",
        contractFamily: "FortitudeGrantsDAO",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed or truncated FortitudeGrantsDAO.scheduleBootstrapAction() calldata.",
        trailingBytes: 0,
      };
    }
    const kind = bytes[4];
    const kindLabel = DAO_BOOTSTRAP_KIND_LABELS[kind] ?? `Bootstrap Kind #${kind}`;
    const targetId = readU64Le(bytes, 5);
    const targetTagBytes = bytes.slice(13, 53);
    const amount = readU128Le(bytes, 53);
    const discRes = readDisclosure4At(bytes, 117);
    if (!discRes) {
      return {
        action: "FortitudeGrantsDAO.scheduleBootstrapAction()",
        contractFamily: "FortitudeGrantsDAO",
        label: kindLabel,
        grantId: targetId,
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed or truncated FortitudeGrantsDAO.scheduleBootstrapAction() disclosure.",
        trailingBytes: 0,
      };
    }
    const trailingBytes = bytes.length - discRes.nextOff;
    const hasTag = !isAllZeroBytes(targetTagBytes);
    const tag40 = hasTag ? encodeTag40Base36(targetTagBytes) : undefined;
    const chk = hasTag ? checkTag40Binding([targetTagBytes], ctx) : {};
    const risks = [
      kind === 8
        ? `HIGH RISK (GOVERNANCE AUTHORITY TRANSFER): Schedules 7-day timelocked transfer of Grant Authority to ${tag40 ?? "target"} (subject to >1/3 public veto).`
        : `HIGH RISK: Schedules 7-day timelocked bootstrap action (${kindLabel}) for "${discRes.disclosure.recipientName}". Mandatory GitHub SHA3-256 rationale verification required.`,
      ...(chk.warning ? [chk.warning] : []),
      ...(trailingBytes > 0 ? [`Calldata includes ${trailingBytes} unexpected trailing byte(s).`] : []),
    ];
    return {
      action: "FortitudeGrantsDAO.scheduleBootstrapAction()",
      contractFamily: "FortitudeGrantsDAO",
      tag40,
      tagHex: hasTag ? bytesToHex(targetTagBytes) : undefined,
      grantId: targetId > 0n ? targetId : undefined,
      rawAmount: amount > 0n ? amount : undefined,
      label: kindLabel,
      disclosure: discRes.disclosure,
      summary: `Schedule bootstrap action (${kindLabel}) targeting "${discRes.disclosure.recipientName}"`,
      isHighRisk: true,
      riskMessage: risks.join(" "),
      tag40ChecksumValid: chk.valid,
      trailingBytes,
    };
  }
  if (sel === DAO_SEL_V095_AUTHORITY_AWARD) {
    const id = bytes.length >= 12 ? readU64Le(bytes, 4) : undefined;
    const discRes = bytes.length >= 12 ? readDisclosure4At(bytes, 12) : null;
    if (id === undefined || !discRes) {
      return {
        action: "FortitudeGrantsDAO.authorityAwardGrant()",
        contractFamily: "FortitudeGrantsDAO",
        grantId: id,
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.authorityAwardGrant() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const trailingBytes = bytes.length - discRes.nextOff;
    return {
      action: "FortitudeGrantsDAO.authorityAwardGrant()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: id,
      disclosure: discRes.disclosure,
      summary: `Schedule 7d bootstrap award for grant proposal #${id.toString()} ("${discRes.disclosure.recipientName}")`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Schedules timelocked bootstrap award of grant proposal #${id.toString()} (subject to >1/3 public veto). Mandatory GitHub SHA3-256 rationale verification required.`,
      trailingBytes,
    };
  }
  if (sel === DAO_SEL_V095_REVOKE_GRANT) {
    const id = bytes.length >= 13 ? readU64Le(bytes, 4) : undefined;
    const fs = bytes.length >= 13 ? bytes[12] !== 0 : undefined;
    const discRes = bytes.length >= 13 ? readDisclosure4At(bytes, 13) : null;
    if (id === undefined || !discRes) {
      return {
        action: "FortitudeGrantsDAO.revokeGrant()",
        contractFamily: "FortitudeGrantsDAO",
        grantId: id,
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.revokeGrant() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const trailingBytes = bytes.length - discRes.nextOff;
    return {
      action: "FortitudeGrantsDAO.revokeGrant()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: id,
      boolFlag: fs,
      disclosure: discRes.disclosure,
      summary: `Schedule 7d bootstrap revocation of grant #${id.toString()} (forfeitStaked=${String(fs)}, freezes claims immediately)`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Schedules revocation of grant #${id.toString()} and freezes pending claims. Mandatory GitHub SHA3-256 rationale verification required.`,
      trailingBytes,
    };
  }
  if (sel === DAO_SEL_V095_SET_REPUTATION) {
    if (bytes.length < 56) {
      return {
        action: "FortitudeGrantsDAO.setReputation()",
        contractFamily: "FortitudeGrantsDAO",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.setReputation() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const tagBytes = bytes.slice(4, 44);
    const tag40 = encodeTag40Base36(tagBytes);
    const vb = readU16Le(bytes, 44);
    const su = readU64Le(bytes, 46);
    const rb = readU16Le(bytes, 54);
    const discRes = readDisclosure4At(bytes, 56);
    const chk = checkTag40Binding([tagBytes], ctx);
    if (!discRes) {
      return {
        action: "FortitudeGrantsDAO.setReputation()",
        contractFamily: "FortitudeGrantsDAO",
        tag40,
        tagHex: bytesToHex(tagBytes),
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.setReputation() disclosure calldata.",
        tag40ChecksumValid: chk.valid,
        trailingBytes: 0,
      };
    }
    const trailingBytes = bytes.length - discRes.nextOff;
    return {
      action: "FortitudeGrantsDAO.setReputation()",
      contractFamily: "FortitudeGrantsDAO",
      tag40,
      tagHex: bytesToHex(tagBytes),
      disclosure: discRes.disclosure,
      summary: `Schedule 7d reputation update for ${tag40} (valBps=${vb}, score=${su.toString()}, revBps=${rb})`,
      isHighRisk: true,
      riskMessage: [
        `HIGH RISK: Schedules timelocked Grants DAO reputation update for ${tag40}. Mandatory GitHub SHA3-256 rationale verification required.`,
        ...(chk.warning ? [chk.warning] : []),
      ].join(" "),
      tag40ChecksumValid: chk.valid,
      trailingBytes,
    };
  }
  if (sel === DAO_SEL_V095_SLASH_VALIDATOR) {
    if (bytes.length < 44) {
      return {
        action: "FortitudeGrantsDAO.slashValidatorStanding()",
        contractFamily: "FortitudeGrantsDAO",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.slashValidatorStanding() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const tagBytes = bytes.slice(4, 44);
    const tag40 = encodeTag40Base36(tagBytes);
    const discRes = readDisclosure4At(bytes, 44);
    const chk = checkTag40Binding([tagBytes], ctx);
    if (!discRes) {
      return {
        action: "FortitudeGrantsDAO.slashValidatorStanding()",
        contractFamily: "FortitudeGrantsDAO",
        tag40,
        tagHex: bytesToHex(tagBytes),
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.slashValidatorStanding() disclosure calldata.",
        tag40ChecksumValid: chk.valid,
        trailingBytes: 0,
      };
    }
    const trailingBytes = bytes.length - discRes.nextOff;
    return {
      action: "FortitudeGrantsDAO.slashValidatorStanding()",
      contractFamily: "FortitudeGrantsDAO",
      tag40,
      tagHex: bytesToHex(tagBytes),
      disclosure: discRes.disclosure,
      summary: `Schedule 7d validator standing slash for ${tag40} ("${discRes.disclosure.recipientName}")`,
      isHighRisk: true,
      riskMessage: [
        `HIGH RISK: Schedules slashing of validator standing for ${tag40}. Mandatory GitHub SHA3-256 rationale verification required.`,
        ...(chk.warning ? [chk.warning] : []),
      ].join(" "),
      tag40ChecksumValid: chk.valid,
      trailingBytes,
    };
  }
  if (sel === DAO_SEL_V095_SET_POOL_CAP) {
    if (bytes.length < 21) {
      return {
        action: "FortitudeGrantsDAO.setPoolQuarterlyCap()",
        contractFamily: "FortitudeGrantsDAO",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.setPoolQuarterlyCap() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const poolId = bytes[4];
    const cap = readU128Le(bytes, 5);
    const discRes = readDisclosure4At(bytes, 21);
    if (!discRes) {
      return {
        action: "FortitudeGrantsDAO.setPoolQuarterlyCap()",
        contractFamily: "FortitudeGrantsDAO",
        rawAmount: cap,
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.setPoolQuarterlyCap() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const trailingBytes = bytes.length - discRes.nextOff;
    return {
      action: "FortitudeGrantsDAO.setPoolQuarterlyCap()",
      contractFamily: "FortitudeGrantsDAO",
      rawAmount: cap,
      disclosure: discRes.disclosure,
      summary: `Schedule 7d quarterly cap update for pool #${poolId} to ${cap.toString()} raw FORT`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Schedules quarterly spending cap change for pool #${poolId}. Mandatory GitHub SHA3-256 rationale verification required.`,
      trailingBytes,
    };
  }
  if (sel === DAO_SEL_V095_SET_GOV_PARAMS) {
    if (bytes.length < 24) {
      return {
        action: "FortitudeGrantsDAO.setGovernanceParams()",
        contractFamily: "FortitudeGrantsDAO",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.setGovernanceParams() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const votingPeriodMs = readU64Le(bytes, 4);
    const timelockMs = readU64Le(bytes, 12);
    const quorumBps = readU16Le(bytes, 20);
    const approvalBps = readU16Le(bytes, 22);
    const discRes = readDisclosure4At(bytes, 24);
    if (!discRes) {
      return {
        action: "FortitudeGrantsDAO.setGovernanceParams()",
        contractFamily: "FortitudeGrantsDAO",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.setGovernanceParams() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const trailingBytes = bytes.length - discRes.nextOff;
    return {
      action: "FortitudeGrantsDAO.setGovernanceParams()",
      contractFamily: "FortitudeGrantsDAO",
      disclosure: discRes.disclosure,
      summary: `Schedule 7d governance params (voting=${votingPeriodMs.toString()}ms, timelock=${timelockMs.toString()}ms, quorum=${quorumBps}bps, approval=${approvalBps}bps)`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Schedules changing Grants DAO voting/timelock/quorum governance parameters. Mandatory GitHub SHA3-256 rationale verification required.`,
      trailingBytes,
    };
  }
  if (sel === DAO_SEL_SCHEDULE_SET_MODERATOR) {
    if (bytes.length < 44) {
      return {
        action: "FortitudeGrantsDAO.scheduleSetModerator()",
        contractFamily: "FortitudeGrantsDAO",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.scheduleSetModerator() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const tagBytes = bytes.slice(4, 44);
    const tag40 = encodeTag40Base36(tagBytes);
    const discRes = readDisclosure4At(bytes, 44);
    const chk = checkTag40Binding([tagBytes], ctx);
    if (!discRes) {
      return {
        action: "FortitudeGrantsDAO.scheduleSetModerator()",
        contractFamily: "FortitudeGrantsDAO",
        tag40,
        tagHex: bytesToHex(tagBytes),
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.scheduleSetModerator() disclosure calldata.",
        tag40ChecksumValid: chk.valid,
        trailingBytes: 0,
      };
    }
    const trailingBytes = bytes.length - discRes.nextOff;
    return {
      action: "FortitudeGrantsDAO.scheduleSetModerator()",
      contractFamily: "FortitudeGrantsDAO",
      tag40,
      tagHex: bytesToHex(tagBytes),
      disclosure: discRes.disclosure,
      summary: `Schedule 7d moderator appointment (180d term) for ${tag40}`,
      isHighRisk: true,
      riskMessage: [
        `HIGH RISK: Schedules appointing Grants DAO moderator ${tag40} for a 180-day term. Mandatory GitHub SHA3-256 rationale verification required.`,
        ...(chk.warning ? [chk.warning] : []),
      ].join(" "),
      tag40ChecksumValid: chk.valid,
      trailingBytes,
    };
  }
  if (sel === DAO_SEL_SCHEDULE_UNBLACKLIST) {
    if (bytes.length < 76) {
      return {
        action: "FortitudeGrantsDAO.scheduleUnblacklist()",
        contractFamily: "FortitudeGrantsDAO",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.scheduleUnblacklist() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const tagBytes = bytes.slice(4, 44);
    const dispBytes = bytes.slice(44, 76);
    const hasTag = !isAllZeroBytes(tagBytes);
    const hasDisp = !isAllZeroBytes(dispBytes);
    const tag40 = hasTag ? encodeTag40Base36(tagBytes) : undefined;
    const targetAddress = hasDisp ? encodeFortAddress(dispBytes) : undefined;
    const chk = hasTag ? checkTag40Binding([tagBytes], ctx) : {};
    const discRes = readDisclosure4At(bytes, 76);
    if (!discRes) {
      return {
        action: "FortitudeGrantsDAO.scheduleUnblacklist()",
        contractFamily: "FortitudeGrantsDAO",
        tag40,
        targetAddress,
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.scheduleUnblacklist() disclosure calldata.",
        tag40ChecksumValid: chk.valid,
        trailingBytes: 0,
      };
    }
    const trailingBytes = bytes.length - discRes.nextOff;
    return {
      action: "FortitudeGrantsDAO.scheduleUnblacklist()",
      contractFamily: "FortitudeGrantsDAO",
      tag40,
      tagHex: hasTag ? bytesToHex(tagBytes) : undefined,
      targetAddress,
      disclosure: discRes.disclosure,
      summary: `Schedule 7d unblacklist for ${tag40 ?? targetAddress ?? "account"} ("${discRes.disclosure.recipientName}")`,
      isHighRisk: true,
      riskMessage: [
        `HIGH RISK: Schedules un-blacklisting ${tag40 ?? targetAddress ?? "account"}. Mandatory GitHub SHA3-256 rationale verification required.`,
        ...(chk.warning ? [chk.warning] : []),
      ].join(" "),
      tag40ChecksumValid: chk.valid,
      trailingBytes,
    };
  }
  if (sel === DAO_SEL_SCHEDULE_TRANSFER_AUTH) {
    if (bytes.length < 44) {
      return {
        action: "FortitudeGrantsDAO.scheduleTransferGrantAuthority()",
        contractFamily: "FortitudeGrantsDAO",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.scheduleTransferGrantAuthority() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const tagBytes = bytes.slice(4, 44);
    const tag40 = encodeTag40Base36(tagBytes);
    const chk = checkTag40Binding([tagBytes], ctx);
    const discRes = readDisclosure4At(bytes, 44);
    if (!discRes) {
      return {
        action: "FortitudeGrantsDAO.scheduleTransferGrantAuthority()",
        contractFamily: "FortitudeGrantsDAO",
        tag40,
        tagHex: bytesToHex(tagBytes),
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.scheduleTransferGrantAuthority() disclosure calldata.",
        tag40ChecksumValid: chk.valid,
        trailingBytes: 0,
      };
    }
    const trailingBytes = bytes.length - discRes.nextOff;
    return {
      action: "FortitudeGrantsDAO.scheduleTransferGrantAuthority()",
      contractFamily: "FortitudeGrantsDAO",
      tag40,
      tagHex: bytesToHex(tagBytes),
      disclosure: discRes.disclosure,
      summary: `Schedule 7d transfer of Grants DAO Grant Authority to ${tag40} (requires 2-step acceptance)`,
      isHighRisk: true,
      riskMessage: [
        `CRITICAL GOVERNANCE ACTION: Schedules transferring FortitudeGrantsDAO Grant Authority to ${tag40} (7-day timelock, >1/3 public veto, 2-step acceptGrantAuthority). Mandatory GitHub SHA3-256 rationale verification required.`,
        ...(chk.warning ? [chk.warning] : []),
      ].join(" "),
      tag40ChecksumValid: chk.valid,
      trailingBytes,
    };
  }
  if (sel === DAO_SEL_SCHEDULE_BRIDGE_POOL4) {
    if (bytes.length < 68) {
      return {
        action: "FortitudeGrantsDAO.scheduleBridgePool4ToL1()",
        contractFamily: "FortitudeGrantsDAO",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.scheduleBridgePool4ToL1() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const targetAddress = encodeFortAddress(bytes.slice(4, 36));
    const sponsorIdHex = bytesToHex(bytes.slice(36, 68));
    const spkRes = readFip4BytesU16At(bytes, 68);
    const ssigRes = spkRes ? readFip4BytesU16At(bytes, spkRes.nextOff) : null;
    const discRes = ssigRes ? readDisclosure4At(bytes, ssigRes.nextOff) : null;
    if (!discRes) {
      return {
        action: "FortitudeGrantsDAO.scheduleBridgePool4ToL1()",
        contractFamily: "FortitudeGrantsDAO",
        targetAddress,
        nodeHashHex: sponsorIdHex,
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.scheduleBridgePool4ToL1() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const trailingBytes = bytes.length - discRes.nextOff;
    return {
      action: "FortitudeGrantsDAO.scheduleBridgePool4ToL1()",
      contractFamily: "FortitudeGrantsDAO",
      targetAddress,
      nodeHashHex: sponsorIdHex,
      disclosure: discRes.disclosure,
      summary: `Schedule 7d Pool 4 sponsorship bridge to L1 target ${targetAddress} (sponsorId 0x${sponsorIdHex.slice(0, 12)}…)`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Schedules bridging Pool 4 treasury funds to L1 target ${targetAddress}. Mandatory GitHub SHA3-256 rationale verification required.`,
      trailingBytes,
    };
  }
  if (sel === DAO_SEL_RECORD_SPONSORED_USAGE) {
    if (bytes.length < 52) {
      return {
        action: "FortitudeGrantsDAO.recordSponsoredUsage()",
        contractFamily: "FortitudeGrantsDAO",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.recordSponsoredUsage() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const targetAddress = encodeFortAddress(bytes.slice(4, 36));
    const rawAmount = readU128Le(bytes, 36);
    const discRes = readDisclosure4At(bytes, 52);
    if (!discRes) {
      return {
        action: "FortitudeGrantsDAO.recordSponsoredUsage()",
        contractFamily: "FortitudeGrantsDAO",
        targetAddress,
        rawAmount,
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.recordSponsoredUsage() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const trailingBytes = bytes.length - discRes.nextOff;
    return {
      action: "FortitudeGrantsDAO.recordSponsoredUsage()",
      contractFamily: "FortitudeGrantsDAO",
      targetAddress,
      rawAmount,
      disclosure: discRes.disclosure,
      summary: `Schedule 7d sponsored usage accounting (${rawAmount.toString()} raw FORT) for ${targetAddress}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Schedules recording Pool 4 sponsored usage (${rawAmount.toString()} raw FORT) for ${targetAddress}. Mandatory GitHub SHA3-256 rationale verification required.`,
      trailingBytes,
    };
  }
  if (sel === DAO_SEL_SCHEDULE_SET_ALIAS_REG) {
    if (bytes.length < 36) {
      return {
        action: "FortitudeGrantsDAO.scheduleSetAliasRegistry()",
        contractFamily: "FortitudeGrantsDAO",
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.scheduleSetAliasRegistry() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const targetAddress = encodeFortAddress(bytes.slice(4, 36));
    const discRes = readDisclosure4At(bytes, 36);
    if (!discRes) {
      return {
        action: "FortitudeGrantsDAO.scheduleSetAliasRegistry()",
        contractFamily: "FortitudeGrantsDAO",
        targetAddress,
        disclosure: malformedDisclosure(),
        isHighRisk: true,
        riskMessage: "HIGH RISK: Malformed FortitudeGrantsDAO.scheduleSetAliasRegistry() disclosure calldata.",
        trailingBytes: 0,
      };
    }
    const trailingBytes = bytes.length - discRes.nextOff;
    return {
      action: "FortitudeGrantsDAO.scheduleSetAliasRegistry()",
      contractFamily: "FortitudeGrantsDAO",
      targetAddress,
      disclosure: discRes.disclosure,
      summary: `Schedule 7d FRC-135 alias registry update to ${targetAddress}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Schedules updating Grants DAO aliasRegistry contract to ${targetAddress}. Mandatory GitHub SHA3-256 rationale verification required.`,
      trailingBytes,
    };
  }

  // --- FortitudeGrantsDAO v0.9.5 Bootstrap, Veto, Paged Tally & Milestone Lifecycle Selectors ---
  if (sel === DAO_SEL_AUTHORITY_VETO_PROPOSAL && bytes.length >= 14) {
    const id = readU64Le(bytes, 4);
    const reasonRes = readFip4StringAt(bytes, 12);
    return {
      action: "FortitudeGrantsDAO.authorityVetoProposal()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: id,
      label: reasonRes?.value,
      summary: `Authority-veto proposal #${id.toString()}${reasonRes?.value ? `: "${reasonRes.value}"` : ""}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Immediately vetoes Grants DAO proposal #${id.toString()} during bootstrap.`,
      trailingBytes: reasonRes ? bytes.length - reasonRes.nextOff : 0,
    };
  }
  if (sel === DAO_SEL_AUTHORITY_VETO_BOOTSTRAP && bytes.length >= 14) {
    const actionId = readU64Le(bytes, 4);
    const reasonRes = readFip4StringAt(bytes, 12);
    return {
      action: "FortitudeGrantsDAO.authorityVetoBootstrapAction()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: actionId,
      label: reasonRes?.value,
      summary: `Authority-veto scheduled bootstrap action #${actionId.toString()}${reasonRes?.value ? `: "${reasonRes.value}"` : ""}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Immediately vetoes scheduled bootstrap action #${actionId.toString()}.`,
      trailingBytes: reasonRes ? bytes.length - reasonRes.nextOff : 0,
    };
  }
  if (sel === DAO_SEL_CANCEL_BOOTSTRAP && bytes.length >= 12) {
    const actionId = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.cancelBootstrapAction()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: actionId,
      summary: `Cancel pending bootstrap action #${actionId.toString()}`,
      isHighRisk: true,
      riskMessage: `Cancels pending Grants DAO bootstrap action #${actionId.toString()}.`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === DAO_SEL_PUBLIC_VETO_BOOTSTRAP && bytes.length >= 12) {
    const actionId = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.publicVetoBootstrapAction()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: actionId,
      summary: `Cast public veto against scheduled bootstrap action #${actionId.toString()} (>1/3 threshold triggers 30d cooldown)`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === DAO_SEL_EXECUTE_BOOTSTRAP && bytes.length >= 12) {
    const actionId = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.executeBootstrapAction()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: actionId,
      summary: `Execute timelocked bootstrap action #${actionId.toString()}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Executes matured Grants DAO bootstrap action #${actionId.toString()}.`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === DAO_SEL_EXPIRE_BOOTSTRAP && bytes.length >= 12) {
    const actionId = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.expireBootstrapAction()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: actionId,
      summary: `Expire unexecuted bootstrap action #${actionId.toString()}`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === DAO_SEL_ACCEPT_GRANT_AUTH && bytes.length >= 12) {
    const actionId = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.acceptGrantAuthority()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: actionId,
      summary: `Accept pending FortitudeGrantsDAO Grant Authority transfer (action #${actionId.toString()})`,
      isHighRisk: true,
      riskMessage: `CRITICAL GOVERNANCE ACTION: Completes 2-step Grant Authority transfer for bootstrap action #${actionId.toString()}.`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === DAO_SEL_EXPIRE_PROPOSAL && bytes.length >= 12) {
    const id = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.expireProposal()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: id,
      summary: `Expire unqueued/unexecuted Grants DAO proposal #${id.toString()}`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === DAO_SEL_FINALIZE_MILESTONE && bytes.length >= 12) {
    const id = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.finalizeMilestone()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: id,
      summary: `Finalize pending milestone outcome for grant #${id.toString()}`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === DAO_SEL_RECLAIM_EXPIRED_GRANT && bytes.length >= 12) {
    const id = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.reclaimExpiredGrant()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: id,
      summary: `Reclaim unclaimed escrow from 180-day expired grant #${id.toString()} back to pool`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Claws back remaining unvested escrow from expired grant #${id.toString()} to the treasury pool.`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === DAO_SEL_CLAIM_CHALLENGE_BOND_REFUND && bytes.length >= 13) {
    const grantId = readU64Le(bytes, 4);
    const milestoneIdx = bytes[12];
    const envRes = readFip4BytesU16At(bytes, 13);
    return {
      action: "FortitudeGrantsDAO.claimChallengeBondRefund()",
      contractFamily: "FortitudeGrantsDAO",
      grantId,
      summary: `Claim milestone #${milestoneIdx} challenger bond refund for grant #${grantId.toString()}`,
      trailingBytes: envRes ? bytes.length - envRes.nextOff : 0,
    };
  }
  if (sel === DAO_SEL_LINK_ALIAS && bytes.length >= 36) {
    const shortAddrHex = bytesToHex(bytes.slice(4, 36));
    const pkRes = readFip4BytesU16At(bytes, 36);
    const sigRes = pkRes ? readFip4BytesU16At(bytes, pkRes.nextOff) : null;
    return {
      action: "FortitudeGrantsDAO.linkAlias()",
      contractFamily: "FortitudeGrantsDAO",
      nodeHashHex: shortAddrHex,
      summary: `Link FRC-135 alias 0x${shortAddrHex.slice(0, 12)}… to your Grants DAO participant record`,
      trailingBytes: sigRes ? bytes.length - sigRes.nextOff : 0,
    };
  }
  if (
    (sel === DAO_SEL_ADVANCE_PROPOSAL_SNAPSHOT ||
      sel === DAO_SEL_ADVANCE_PROPOSAL_TALLY ||
      sel === DAO_SEL_ADVANCE_BOOTSTRAP_SNAPSHOT ||
      sel === DAO_SEL_ADVANCE_MILESTONE_SNAPSHOT) &&
    bytes.length >= 20
  ) {
    const id = readU64Le(bytes, 4);
    const maxSteps = readU64Le(bytes, 12);
    const labelMap: Record<string, [string, string]> = {
      [DAO_SEL_ADVANCE_PROPOSAL_SNAPSHOT]: ["FortitudeGrantsDAO.advanceProposalSnapshot()", `Advance proposal #${id.toString()} voter snapshot (maxSteps=${maxSteps.toString()})`],
      [DAO_SEL_ADVANCE_PROPOSAL_TALLY]: ["FortitudeGrantsDAO.advanceProposalTally()", `Advance proposal #${id.toString()} water-filling tally (maxSteps=${maxSteps.toString()})`],
      [DAO_SEL_ADVANCE_BOOTSTRAP_SNAPSHOT]: ["FortitudeGrantsDAO.advanceBootstrapSnapshot()", `Advance bootstrap action #${id.toString()} veto snapshot (maxSteps=${maxSteps.toString()})`],
      [DAO_SEL_ADVANCE_MILESTONE_SNAPSHOT]: ["FortitudeGrantsDAO.advanceMilestoneSnapshot()", `Advance grant #${id.toString()} milestone snapshot (maxSteps=${maxSteps.toString()})`],
    };
    const [action, summary] = labelMap[sel];
    return {
      action,
      contractFamily: "FortitudeGrantsDAO",
      grantId: id,
      summary,
      trailingBytes: bytes.length - 20,
    };
  }
  if (sel === DAO_SEL_FUND_POOL && bytes.length >= 5) {
    const poolId = bytes[4];
    return {
      action: "FortitudeGrantsDAO.fundPool()",
      contractFamily: "FortitudeGrantsDAO",
      summary: `Fund Grants DAO treasury pool #${poolId} with attached FORT`,
      trailingBytes: bytes.length - 5,
    };
  }
  if (sel === DAO_SEL_QUEUE_PROPOSAL && bytes.length >= 12) {
    const id = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.queueProposal()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: id,
      summary: `Queue approved Grants DAO proposal #${id.toString()} for timelock`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === DAO_SEL_FINALIZE_AND_AWARD && bytes.length >= 12) {
    const id = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.finalizeAndAward()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: id,
      summary: `Finalize timelock and award Grants DAO proposal #${id.toString()}`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === DAO_SEL_APPROVE_MILESTONE && bytes.length >= 12) {
    const id = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.approveMilestone()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: id,
      summary: `Approve next milestone for grant #${id.toString()}`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === DAO_SEL_CHALLENGE_MILESTONE && bytes.length >= 12) {
    const id = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.challengeMilestone()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: id,
      summary: `Challenge pending milestone for grant #${id.toString()} (attaches refundable 2% bond)`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === DAO_SEL_RECLAIM_EXPIRED_SPONSORSHIP && bytes.length >= 36) {
    const targetAddress = encodeFortAddress(bytes.slice(4, 36));
    return {
      action: "FortitudeGrantsDAO.reclaimExpiredSponsorship()",
      contractFamily: "FortitudeGrantsDAO",
      targetAddress,
      summary: `Reclaim expired Pool 4 sponsorship allocation for ${targetAddress}`,
      trailingBytes: bytes.length - 36,
    };
  }
  if (sel === DAO_SEL_REFRESH_MY_ACTIVITY) {
    return {
      action: "FortitudeGrantsDAO.refreshMyActivity()",
      contractFamily: "FortitudeGrantsDAO",
      summary: "Refresh participant activity timestamp in FortitudeGrantsDAO",
      trailingBytes: bytes.length - 4,
    };
  }
  if (sel === DAO_SEL_LINK_DISPLAY_ADDR && bytes.length >= 36) {
    const targetAddress = encodeFortAddress(bytes.slice(4, 36));
    const pkRes = readFip4BytesU16At(bytes, 36);
    const sigRes = pkRes ? readFip4BytesU16At(bytes, pkRes.nextOff) : null;
    return {
      action: "FortitudeGrantsDAO.linkDisplayAddress()",
      contractFamily: "FortitudeGrantsDAO",
      targetAddress,
      summary: `Link display address ${targetAddress} to your Grants DAO participant record`,
      trailingBytes: sigRes ? bytes.length - sigRes.nextOff : 0,
    };
  }
  if (sel === DAO_SEL_SUBMIT_PROPOSAL && bytes.length >= 9) {
    const poolId = bytes[4];
    const titleRes = readFip4StringAt(bytes, 5);
    const uriRes = titleRes ? readFip4StringAt(bytes, titleRes.nextOff) : null;
    const rawAmount =
      uriRes && uriRes.nextOff + 48 <= bytes.length
        ? readU128Le(bytes, uriRes.nextOff + 32)
        : undefined;
    return {
      action: "FortitudeGrantsDAO.submitProposal()",
      contractFamily: "FortitudeGrantsDAO",
      rawAmount,
      label: titleRes?.value,
      summary: `Submit grant proposal to pool #${poolId}${titleRes?.value ? `: "${titleRes.value}"` : ""}`,
      trailingBytes: 0,
    };
  }
  if (sel === DAO_SEL_PROPOSE_BOUNTY_TOP_UP && bytes.length >= 22) {
    const rawPoolId = bytes[4];
    const effectivePool = rawPoolId === 0 ? 3 : rawPoolId;
    const amount = readU128Le(bytes, 5);
    const bucket = bytes[21];
    const bucketLabel = BTY_BUCKET_LABELS[bucket] ?? `Bucket #${bucket}`;
    return {
      action: "FortitudeGrantsDAO.proposeBountyTopUp()",
      contractFamily: "FortitudeGrantsDAO",
      rawAmount: amount,
      label: `Bug Bounty Top-Up (k == 8 · Pool #${effectivePool} -> ${bucketLabel})`,
      summary: `Propose governance action (k == 8) topping up FortitudeBugBountyProxy ${bucketLabel} with ${amount.toString()} raw FORT from DAO Pool #${effectivePool}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Proposes transferring ${amount.toString()} raw FORT from Grants DAO Pool #${effectivePool} to FortitudeBugBountyProxy (${bucketLabel}).`,
      trailingBytes: bytes.length - 22,
    };
  }
  if (sel === DAO_SEL_SUBMIT_PROPOSAL_WITH_SPLIT && bytes.length >= 9) {
    const poolId = bytes[4];
    const titleRes = readFip4StringAt(bytes, 5);
    const uriRes = titleRes ? readFip4StringAt(bytes, titleRes.nextOff) : null;
    if (uriRes && uriRes.nextOff + 165 <= bytes.length) {
      const base = uriRes.nextOff;
      const rawAmount = readU128Le(bytes, base + 32);
      const contractRecipient = encodeFortAddress(bytes.slice(base + 131, base + 163));
      const contractShareBps = readU16Le(bytes, base + 163);
      const walletShareBps = Math.max(0, 10_000 - contractShareBps);
      const contractPct = (contractShareBps / 100).toFixed(2);
      const walletPct = (walletShareBps / 100).toFixed(2);
      const cbRes = readFip4BytesU16At(bytes, base + 165);
      const splitInvalid = contractShareBps > 10_000;
      return {
        action: "FortitudeGrantsDAO.submitProposalWithSplit()",
        contractFamily: "FortitudeGrantsDAO",
        targetAddress: contractRecipient,
        rawAmount,
        label: titleRes?.value,
        summary: `Submit split grant proposal to pool #${poolId}${titleRes?.value ? ` ("${titleRes.value}")` : ""}: ${walletPct}% applicant wallet / ${contractPct}% smart contract ${contractRecipient}${cbRes ? ` (${cbRes.len}B calldata)` : ""}`,
        isHighRisk: splitInvalid || contractShareBps > 0,
        riskMessage: splitInvalid
          ? `HIGH RISK: Invalid contractShareBps (${contractShareBps} > 10000).`
          : `Grant payout split: ${walletPct}% to applicant wallet, ${contractPct}% routed directly to smart contract ${contractRecipient}. Verify recipient contract address carefully!`,
        trailingBytes: cbRes ? bytes.length - cbRes.nextOff : 0,
      };
    }
    return {
      action: "FortitudeGrantsDAO.submitProposalWithSplit()",
      contractFamily: "FortitudeGrantsDAO",
      label: titleRes?.value,
      summary: `Submit split grant proposal to pool #${poolId}${titleRes?.value ? `: "${titleRes.value}"` : ""} (truncated split payload)`,
      isHighRisk: true,
      riskMessage: "HIGH RISK: Truncated or malformed submitProposalWithSplit() calldata.",
      trailingBytes: 0,
    };
  }
  if (sel === DAO_SEL_GET_PROPOSAL_SPLIT && bytes.length >= 12) {
    const id = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.getProposalContractSplit()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: id,
      trailingBytes: bytes.length - 12,
    };
  }

  // --- FortitudeGrantsDAO (pre-v0.9.5 / shared selectors) ---
  if (sel === DAO_SEL_TRANSFER_AUTHORITY && bytes.length >= 44) {
    const tagBytes = bytes.slice(4, 44);
    const tag40 = encodeTag40Base36(tagBytes);
    const chk = checkTag40Binding([tagBytes], ctx);
    const risks = [
      `HIGH RISK: Transfers FortitudeGrantsDAO grant authority to ${tag40}.`,
      ...(chk.warning ? [chk.warning] : []),
    ];
    return {
      action: "FortitudeGrantsDAO.transferGrantAuthority()",
      contractFamily: "FortitudeGrantsDAO",
      tag40,
      tagHex: bytesToHex(tagBytes),
      isHighRisk: true,
      riskMessage: risks.join(" "),
      tag40ChecksumValid: chk.valid,
      trailingBytes: bytes.length - 44,
    };
  }
  if (sel === DAO_SEL_SET_REPUTATION && bytes.length >= 56) {
    const tagBytes = bytes.slice(4, 44);
    const tag40 = encodeTag40Base36(tagBytes);
    const repTier = readU16Le(bytes, 44);
    const baseScore = readU64Le(bytes, 46);
    const multiplier = readU16Le(bytes, 54);
    const chk = checkTag40Binding([tagBytes], ctx);
    return {
      action: "FortitudeGrantsDAO.setReputation()",
      contractFamily: "FortitudeGrantsDAO",
      tag40,
      tagHex: bytesToHex(tagBytes),
      summary: `Set reputation for ${tag40} (tier=${repTier}, score=${baseScore.toString()}, mult=${multiplier})`,
      isHighRisk: true,
      riskMessage: [
        `Authority call: sets Grants DAO reputation for ${tag40} (tier=${repTier}, score=${baseScore.toString()}).`,
        ...(chk.warning ? [chk.warning] : []),
      ].join(" "),
      tag40ChecksumValid: chk.valid,
      trailingBytes: bytes.length - 56,
    };
  }
  if (sel === DAO_SEL_SLASH_VALIDATOR && bytes.length >= 44) {
    const tagBytes = bytes.slice(4, 44);
    const tag40 = encodeTag40Base36(tagBytes);
    const chk = checkTag40Binding([tagBytes], ctx);
    return {
      action: "FortitudeGrantsDAO.slashValidatorStanding()",
      contractFamily: "FortitudeGrantsDAO",
      tag40,
      tagHex: bytesToHex(tagBytes),
      isHighRisk: true,
      riskMessage: [
        `HIGH RISK: Slashes validator standing in Grants DAO for ${tag40}.`,
        ...(chk.warning ? [chk.warning] : []),
      ].join(" "),
      tag40ChecksumValid: chk.valid,
      trailingBytes: bytes.length - 44,
    };
  }
  if (sel === DAO_SEL_SYNC_DECAYED && bytes.length >= 44) {
    const tagBytes = bytes.slice(4, 44);
    const tag40 = encodeTag40Base36(tagBytes);
    const chk = checkTag40Binding([tagBytes], ctx);
    return {
      action: "FortitudeGrantsDAO.syncDecayedReputation()",
      contractFamily: "FortitudeGrantsDAO",
      tag40,
      tagHex: bytesToHex(tagBytes),
      isHighRisk: chk.valid === false || bytes.length > 44,
      riskMessage: chk.warning,
      tag40ChecksumValid: chk.valid,
      trailingBytes: bytes.length - 44,
    };
  }
  if (sel === DAO_SEL_PROPOSE_GOV && bytes.length >= 57) {
    const actionKind = bytes[4];
    const tagBytes = bytes.slice(5, 45);
    const p1 = readU16Le(bytes, 45);
    const p2 = readU64Le(bytes, 47);
    const p3 = readU16Le(bytes, 55);
    const trailingBytes = bytes.length - 57;
    const actionLabels: Record<number, string> = {
      1: "Update Reputation",
      2: "Update Moderator / Standing",
      5: "UUPS Proxy Upgrade",
      6: "Freeze Implementation (Irreversible)",
      8: "Bug Bounty Top-Up",
    };
    const kindLabel = actionLabels[actionKind] ?? `Unknown Governance Action #${actionKind}`;

    // Re-audit fix + Wave 3: actionKind 5 (DAO UUPS Proxy Upgrade — 30d Mainnet / 1h Maranaia
    // timelock, > 1/3 public veto) and 6 (DAO Permanent Freeze — IRREVERSIBLE) pack the 32-byte
    // implementation address in `bytes32(t)` rather than a user `tag40`, and MUST be flagged high risk!
    if (actionKind === 5 || actionKind === 6) {
      const implAddr = encodeFortAddress(tagBytes.slice(0, 32));
      const risks = [
        actionKind === 5
          ? `CRITICAL GOVERNANCE ACTION: Proposes DAO UUPS Proxy Upgrade to implementation ${implAddr} (30-day Mainnet / 1-hour Maranaia timelock, >1/3 public veto)!`
          : `CRITICAL IRREVERSIBLE Freeze: Proposes Permanent DAO Proxy Freeze on implementation ${implAddr} (disables all future upgrades forever)!`,
      ];
      if (trailingBytes > 0) {
        risks.push(`Calldata includes ${trailingBytes} unexpected trailing byte(s).`);
      }
      return {
        action: "FortitudeGrantsDAO.proposeGovAction()",
        contractFamily: "FortitudeGrantsDAO",
        targetAddress: implAddr,
        label: kindLabel,
        summary: `Propose governance action #${actionKind} (${kindLabel}) targeting implementation ${implAddr}`,
        isHighRisk: true,
        riskMessage: risks.join(" "),
        trailingBytes,
      };
    }

    const tag40 = encodeTag40Base36(tagBytes);
    const chk = checkTag40Binding([tagBytes], ctx);
    const risks: string[] = [];
    if (chk.warning) risks.push(chk.warning);
    if (trailingBytes > 0) {
      risks.push(`Calldata includes ${trailingBytes} unexpected trailing byte(s).`);
    }
    return {
      action: "FortitudeGrantsDAO.proposeGovAction()",
      contractFamily: "FortitudeGrantsDAO",
      tag40,
      tagHex: bytesToHex(tagBytes),
      label: kindLabel,
      summary: `Propose governance action #${actionKind} (${kindLabel}) targeting ${tag40} (${p1}, ${p2.toString()}, ${p3})`,
      isHighRisk: chk.valid === false || trailingBytes > 0,
      riskMessage: risks.length ? risks.join(" ") : undefined,
      tag40ChecksumValid: chk.valid,
      trailingBytes,
    };
  }
  if (sel === DAO_SEL_EXEC_GOV && bytes.length >= 12) {
    const govId = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.govUpdateReputation()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: govId,
      summary: `Execute queued governance action #${govId.toString()} (may include UUPS upgrade or implementation freeze)`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Executes queued Grants DAO governance action #${govId.toString()}.`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === DAO_SEL_ENABLE_PERMISSIONLESS) {
    return {
      action: "FortitudeGrantsDAO.enablePermissionlessDaoMode()",
      contractFamily: "FortitudeGrantsDAO",
      summary: "Irreversibly transition FortitudeGrantsDAO to permissionless DAO mode",
      isHighRisk: true,
      riskMessage: "HIGH RISK: Irreversibly enables permissionless DAO mode and ends bootstrap authority.",
      trailingBytes: bytes.length - 4,
    };
  }
  if (sel === DAO_SEL_RENOUNCE_AUTHORITY) {
    return {
      action: "FortitudeGrantsDAO.renounceGrantAuthority()",
      contractFamily: "FortitudeGrantsDAO",
      summary: "Irreversibly renounce FortitudeGrantsDAO grant authority",
      isHighRisk: true,
      riskMessage: "HIGH RISK: Permanently renounces Grants DAO grantAuthority.",
      trailingBytes: bytes.length - 4,
    };
  }
  if (sel === DAO_SEL_SET_GOV_PARAMS && bytes.length >= 24) {
    const votingPeriodMs = readU64Le(bytes, 4);
    const timelockMs = readU64Le(bytes, 12);
    const quorumBps = readU16Le(bytes, 20);
    const approvalBps = readU16Le(bytes, 22);
    return {
      action: "FortitudeGrantsDAO.setGovernanceParams()",
      contractFamily: "FortitudeGrantsDAO",
      summary: `Queue governance params (voting=${votingPeriodMs.toString()}ms, timelock=${timelockMs.toString()}ms, quorum=${quorumBps}bps, approval=${approvalBps}bps)`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Proposes changing Grants DAO voting/timelock/quorum governance parameters.`,
      trailingBytes: bytes.length - 24,
    };
  }
  if (sel === DAO_SEL_EXEC_GOV_PARAMS) {
    return {
      action: "FortitudeGrantsDAO.executeGovernanceParams()",
      contractFamily: "FortitudeGrantsDAO",
      summary: "Execute queued Grants DAO governance parameter update",
      isHighRisk: true,
      riskMessage: "HIGH RISK: Applies queued Grants DAO governance parameter changes.",
      trailingBytes: bytes.length - 4,
    };
  }
  if (sel === DAO_SEL_SET_POOL_CAP && bytes.length >= 21) {
    const poolId = bytes[4];
    const cap = readU128Le(bytes, 5);
    return {
      action: "FortitudeGrantsDAO.setPoolQuarterlyCap()",
      contractFamily: "FortitudeGrantsDAO",
      rawAmount: cap,
      summary: `Set quarterly cap for Grants DAO pool #${poolId} to ${cap.toString()} raw FORT`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Modifies quarterly spending cap for Grants DAO pool #${poolId}.`,
      trailingBytes: bytes.length - 21,
    };
  }
  if (sel === DAO_SEL_SET_DISPLAY_BLACKLIST && bytes.length >= 37) {
    const dispBytes = bytes.slice(4, 36);
    const targetAddress = encodeFortAddress(dispBytes);
    const boolFlag = bytes[36] !== 0;
    return {
      action: "FortitudeGrantsDAO.setDisplayAddrProposalBlacklist()",
      contractFamily: "FortitudeGrantsDAO",
      targetAddress,
      boolFlag,
      isHighRisk: true,
      riskMessage: `HIGH RISK: ${boolFlag ? "Blacklists" : "Un-blacklists"} display address ${targetAddress} from Grants DAO proposals.`,
      trailingBytes: bytes.length - 37,
    };
  }
  if (sel === DAO_SEL_VETO_PROPOSAL && bytes.length >= 12) {
    const proposalId = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.vetoProposal()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: proposalId,
      summary: `Veto Grants DAO proposal #${proposalId.toString()}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Vetoes Grants DAO proposal #${proposalId.toString()}.`,
      trailingBytes: bytes.length - 12,
    };
  }
  if (sel === DAO_SEL_AUTHORITY_AWARD && bytes.length >= 12) {
    const proposalId = readU64Le(bytes, 4);
    return {
      action: "FortitudeGrantsDAO.authorityAwardGrant()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: proposalId,
      summary: `Authority-award grant proposal #${proposalId.toString()}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Directly awards Grants DAO grant #${proposalId.toString()} via grant authority.`,
      trailingBytes: bytes.length - 12,
    };
  }
  if ((sel === DAO_SEL_REVOKE_GRANT || sel === DAO_SEL_VOTE_REVOKE_GRANT) && bytes.length >= 13) {
    const grantId = readU64Le(bytes, 4);
    const boolFlag = bytes[12] !== 0;
    const isDirect = sel === DAO_SEL_REVOKE_GRANT;
    return {
      action: isDirect
        ? "FortitudeGrantsDAO.revokeGrant()"
        : "FortitudeGrantsDAO.voteRevokeGrant()",
      contractFamily: "FortitudeGrantsDAO",
      grantId,
      boolFlag,
      summary: `${isDirect ? "Revoke" : "Vote to revoke"} grant #${grantId.toString()} (forfeitStaked=${String(boolFlag)})`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: ${isDirect ? "Revokes" : "Votes to revoke"} grant #${grantId.toString()}.`,
      trailingBytes: bytes.length - 13,
    };
  }
  if (sel === DAO_SEL_CAST_VOTE && bytes.length >= 13) {
    const proposalId = readU64Le(bytes, 4);
    const choice = bytes[12];
    return {
      action: "FortitudeGrantsDAO.castVote()",
      contractFamily: "FortitudeGrantsDAO",
      grantId: proposalId,
      summary: `Cast vote (choice=${choice}) on Grants DAO proposal #${proposalId.toString()}`,
      trailingBytes: bytes.length - 13,
    };
  }
  if (sel === DAO_SEL_CLAIM_GRANT_VESTED && bytes.length >= 28) {
    const grantId = readU64Le(bytes, 4);
    const rawAmount = readU128Le(bytes, 12);
    return {
      action: "FortitudeGrantsDAO.claimGrantVested()",
      contractFamily: "FortitudeGrantsDAO",
      grantId,
      rawAmount,
      summary: `Claim ${rawAmount.toString()} raw vested FORT from grant #${grantId.toString()}`,
      trailingBytes: 0,
    };
  }
  if (sel === DAO_SEL_BRIDGE_POOL4 && bytes.length >= 68) {
    const targetAddress = encodeFortAddress(bytes.slice(4, 36));
    return {
      action: "FortitudeGrantsDAO.bridgePool4ToL1()",
      contractFamily: "FortitudeGrantsDAO",
      targetAddress,
      summary: `Bridge Pool 4 sponsorship funds to L1 target ${targetAddress}`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Bridges Pool 4 treasury funds to L1 target ${targetAddress}.`,
      trailingBytes: 0,
    };
  }
  if ((sel === DAO_SEL_SET_MODERATOR || sel === DAO_SEL_SET_BLACKLIST) && bytes.length >= 45) {
    const tagBytes = bytes.slice(4, 44);
    const tag40 = encodeTag40Base36(tagBytes);
    const boolFlag = bytes[44] !== 0;
    const chk = checkTag40Binding([tagBytes], ctx);
    const isMod = sel === DAO_SEL_SET_MODERATOR;
    return {
      action: isMod
        ? "FortitudeGrantsDAO.setModerator()"
        : "FortitudeGrantsDAO.setProposalBlacklist()",
      contractFamily: "FortitudeGrantsDAO",
      tag40,
      tagHex: bytesToHex(tagBytes),
      boolFlag,
      isHighRisk: true,
      riskMessage: [
        isMod
          ? `HIGH RISK: ${boolFlag ? "Grants" : "Revokes"} Grants DAO moderator permissions for ${tag40}.`
          : `HIGH RISK: ${boolFlag ? "Blacklists" : "Un-blacklists"} ${tag40} from Grants DAO proposals.`,
        ...(chk.warning ? [chk.warning] : []),
      ].join(" "),
      tag40ChecksumValid: chk.valid,
      trailingBytes: bytes.length - 45,
    };
  }
  if (sel === DAO_SEL_EFFECTIVE_VOTING_POWER && bytes.length >= 44) {
    const tagBytes = bytes.slice(4, 44);
    const chk = checkTag40Binding([tagBytes], ctx);
    return {
      action: "FortitudeGrantsDAO.effectiveVotingPower()",
      contractFamily: "FortitudeGrantsDAO",
      tag40: encodeTag40Base36(tagBytes),
      tagHex: bytesToHex(tagBytes),
      isHighRisk: chk.valid === false || bytes.length > 44,
      riskMessage: chk.warning,
      tag40ChecksumValid: chk.valid,
      trailingBytes: bytes.length - 44,
    };
  }

  // --- FRC135AliasRegistry ---
  if (sel === ALIAS_SEL_PROPOSE_OWNERSHIP && bytes.length >= 76) {
    const nodeHashHex = bytesToHex(bytes.slice(4, 36));
    const tagBytes = bytes.slice(36, 76);
    const tag40 = encodeTag40Base36(tagBytes);
    const chk = checkTag40Binding([tagBytes], ctx);
    return {
      action: "FRC135AliasRegistry.proposeOwnership()",
      contractFamily: "FRC135AliasRegistry",
      nodeHashHex,
      tag40,
      tagHex: bytesToHex(tagBytes),
      isHighRisk: true,
      riskMessage: [
        `HIGH RISK: Proposes transferring FRC-135 alias node 0x${nodeHashHex.slice(0, 12)}… ownership to ${tag40}.`,
        ...(chk.warning ? [chk.warning] : []),
      ].join(" "),
      tag40ChecksumValid: chk.valid,
      trailingBytes: bytes.length - 76,
    };
  }
  if (sel === ALIAS_SEL_ACCEPT_OWNERSHIP && bytes.length >= 36) {
    const nodeHashHex = bytesToHex(bytes.slice(4, 36));
    return {
      action: "FRC135AliasRegistry.acceptOwnership()",
      contractFamily: "FRC135AliasRegistry",
      nodeHashHex,
      summary: `Accept ownership of FRC-135 alias 0x${nodeHashHex.slice(0, 12)}…`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Accepts ownership of FRC-135 alias 0x${nodeHashHex.slice(0, 12)}….`,
      trailingBytes: bytes.length - 36,
    };
  }
  if ((sel === ALIAS_SEL_ROTATE || sel === ALIAS_SEL_ROTATE_SIGNED) && bytes.length >= 36) {
    const nodeHashHex = bytesToHex(bytes.slice(4, 36));
    const isSigned = sel === ALIAS_SEL_ROTATE_SIGNED;
    return {
      action: isSigned ? "FRC135AliasRegistry.rotateSigned()" : "FRC135AliasRegistry.rotate()",
      contractFamily: "FRC135AliasRegistry",
      nodeHashHex,
      summary: `Rotate shielded destination of FRC-135 alias 0x${nodeHashHex.slice(0, 12)}…`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Changes the receiving forts3 address for FRC-135 alias 0x${nodeHashHex.slice(0, 12)}….`,
      trailingBytes: 0,
    };
  }
  if ((sel === ALIAS_SEL_REVOKE || sel === ALIAS_SEL_REVOKE_SIGNED) && bytes.length >= 36) {
    const nodeHashHex = bytesToHex(bytes.slice(4, 36));
    const isSigned = sel === ALIAS_SEL_REVOKE_SIGNED;
    return {
      action: isSigned ? "FRC135AliasRegistry.revokeSigned()" : "FRC135AliasRegistry.revoke()",
      contractFamily: "FRC135AliasRegistry",
      nodeHashHex,
      summary: `Permanently revoke FRC-135 alias 0x${nodeHashHex.slice(0, 12)}…`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Permanently revokes FRC-135 alias 0x${nodeHashHex.slice(0, 12)}….`,
      trailingBytes: isSigned ? 0 : bytes.length - 36,
    };
  }
  if (sel === ALIAS_SEL_ROTATE_OWNER_PK && bytes.length >= 36) {
    const nodeHashHex = bytesToHex(bytes.slice(4, 36));
    return {
      action: "FRC135AliasRegistry.rotateOwnerPk()",
      contractFamily: "FRC135AliasRegistry",
      nodeHashHex,
      summary: `Rotate ML-DSA-65 owner public key for FRC-135 alias 0x${nodeHashHex.slice(0, 12)}…`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Transfers ML-DSA-65 signing ownership of FRC-135 alias 0x${nodeHashHex.slice(0, 12)}….`,
      trailingBytes: 0,
    };
  }
  if (sel === ALIAS_SEL_CLAIM_CALLER_TAG && bytes.length >= 36) {
    const nodeHashHex = bytesToHex(bytes.slice(4, 36));
    return {
      action: "FRC135AliasRegistry.claimCallerTagOwnership()",
      contractFamily: "FRC135AliasRegistry",
      nodeHashHex,
      summary: `Migrate FRC-135 alias 0x${nodeHashHex.slice(0, 12)}… to caller-tag ownership`,
      isHighRisk: true,
      riskMessage: `HIGH RISK: Migrates FRC-135 alias 0x${nodeHashHex.slice(0, 12)}… ownership model to caller-tag.`,
      trailingBytes: 0,
    };
  }

  // --- Legacy pre-v0.9.4 FRC-20 (tag32) fallback ---
  if (
    (sel === FRC20_SEL_TRANSFER_32 || sel === FRC20_SEL_APPROVE_32 || sel === FRC20_SEL_MINT_32) &&
    bytes.length >= 68
  ) {
    const tagHex = bytesToHex(bytes.slice(4, 36));
    const rawAmount = decodeU256Le(bytes.slice(36, 68));
    const action =
      sel === FRC20_SEL_TRANSFER_32
        ? "FRC-20 transfer()"
        : sel === FRC20_SEL_APPROVE_32
          ? "FRC-20 approve()"
          : "FRC-20 mint()";
    return {
      action,
      contractFamily: "FRC-20",
      tagHex,
      rawAmount,
      isUnlimited: sel === FRC20_SEL_APPROVE_32 && rawAmount >= 1n << 255n,
      trailingBytes: bytes.length - 68,
    };
  }
  if (sel === FRC20_SEL_TRANSFER_FROM_32 && bytes.length >= 100) {
    return {
      action: "FRC-20 transferFrom()",
      contractFamily: "FRC-20",
      fromTagHex: bytesToHex(bytes.slice(4, 36)),
      tagHex: bytesToHex(bytes.slice(36, 68)),
      rawAmount: decodeU256Le(bytes.slice(68, 100)),
      trailingBytes: bytes.length - 100,
    };
  }
  return null;
}
