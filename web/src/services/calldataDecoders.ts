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

import { bytesToHex, hexToBytes } from "../crypto/bip";
import {
  decodeU256Le,
  encodeFortAddress,
  encodeTag40Base36,
  fip4Selector,
  verifyTag40Bytes,
} from "../crypto/fortitude";

const td = new TextDecoder();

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

  return null;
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

// FortitudeGrantsDAO
const DAO_SEL_TRANSFER_AUTHORITY = bytesToHex(fip4Selector("transferGrantAuthority(tag40)")); // b8e1ea4e
const DAO_SEL_SET_REPUTATION = bytesToHex(fip4Selector("setReputation(tag40,u16,u64,u16)")); // c5191f97
const DAO_SEL_SLASH_VALIDATOR = bytesToHex(fip4Selector("slashValidatorStanding(tag40)")); // 39beeb69
const DAO_SEL_SYNC_DECAYED = bytesToHex(fip4Selector("syncDecayedReputation(tag40)")); // 987e3d74
const DAO_SEL_PROPOSE_GOV = bytesToHex(fip4Selector("proposeGovAction(u8,tag40,u16,u64,u16)")); // db64b790
const DAO_SEL_SET_MODERATOR = bytesToHex(fip4Selector("setModerator(tag40,bool)")); // 730e879e
const DAO_SEL_SET_BLACKLIST = bytesToHex(fip4Selector("setProposalBlacklist(tag40,bool)")); // d5da03cb
const DAO_SEL_EFFECTIVE_VOTING_POWER = bytesToHex(fip4Selector("effectiveVotingPower(tag40)")); // ee3cc61a

// FRC135AliasRegistry
const ALIAS_SEL_PROPOSE_OWNERSHIP = bytesToHex(fip4Selector("proposeOwnership(bytes32,tag40)")); // d314cbd8

function readU16Le(bytes: Uint8Array, off: number): number {
  return bytes[off] | (bytes[off + 1] << 8);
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

export interface FortitudeCallDecodeContext {
  chainId?: number;
  contractAddress?: string;
}

export interface DecodedFrc20Call {
  action: string;
  contractFamily?: "FRC-20" | "GrexieVestingPool" | "FortitudeGrantsDAO" | "FRC135AliasRegistry";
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
    return {
      action: "GrexieVestingPool.poolInfo()",
      contractFamily: "GrexieVestingPool",
      trailingBytes: bytes.length - 4,
    };
  }
  if (sel === VEST_SEL_BOUND_TAG_OF && bytes.length >= 36) {
    const targetAddress = encodeFortAddress(bytes.slice(4, 36));
    return {
      action: "GrexieVestingPool.boundTagOf()",
      contractFamily: "GrexieVestingPool",
      targetAddress,
      trailingBytes: bytes.length - 36,
    };
  }

  // --- FortitudeGrantsDAO ---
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
    const tag40 = encodeTag40Base36(tagBytes);
    const p1 = readU16Le(bytes, 45);
    const p2 = readU64Le(bytes, 47);
    const p3 = readU16Le(bytes, 55);
    const chk = checkTag40Binding([tagBytes], ctx);
    return {
      action: "FortitudeGrantsDAO.proposeGovAction()",
      contractFamily: "FortitudeGrantsDAO",
      tag40,
      tagHex: bytesToHex(tagBytes),
      summary: `Propose governance action #${actionKind} targeting ${tag40} (${p1}, ${p2.toString()}, ${p3})`,
      isHighRisk: chk.valid === false || bytes.length > 57,
      riskMessage: chk.warning,
      tag40ChecksumValid: chk.valid,
      trailingBytes: bytes.length - 57,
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
