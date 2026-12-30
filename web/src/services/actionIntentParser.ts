/**
 * Honeypot — Single Canonical Action & Permit Intent Parser (`Grok WALLET-002`, `Grok WALLET-001`)
 *
 * Pure, zero-DOM/React parser producing deeply frozen `NormalizedActionRequest` and
 * `NormalizedScopedPermitRequest` objects consumed identically by BOTH confirmation UIs
 * (`WalletConnectModal.tsx`, `ActionIntentPanel.tsx`) AND executors (`App.tsx`, `ActionIntentPanel.tsx`).
 *
 * Security invariants:
 * - Fail closed on untrimmed / whitespace-padded `action_type` (e.g. `"frc34_transfer "` is REJECTED).
 * - Fail closed on unknown / unexpected fields at top-level or inside `params`.
 * - Fail closed on ambiguous dual-field alias conflicts (e.g. passing BOTH `amount` and `amount_base_units`).
 * - Single normalized extraction of `amount`, `recipient`, `token`, `attachedValue`, `target`, `calldata`
 *   so confirmation UI and transaction executor can NEVER diverge.
 * - Enforces `WALLET-001` fail-closed guards on `verified_l2_call`: unconditionally rejects global
 *   `$wallet.spendSk` and cross-contract `$wallet.scopedTag:<other>`.
 */

import {
  extractCrossContractTagTargets,
  inspectL2RequestForSpendAuthority,
  type CalldataSlotSpec,
} from "./l2Prover";

export const SHIELDED_L2_ACTION_TYPES = [
  "frc34_transfer",
  "frc34_mint",
  "frc34_deposit_to_escrow",
  "frc34_claim_from_escrow",
  "fortswap_claim_to_vault_note",
  "fortswap_vault_withdraw",
  "fortswap_redeem_claim",
  "verified_l2_call",
] as const;

export type ShieldedL2ActionType = (typeof SHIELDED_L2_ACTION_TYPES)[number];

const ACTION_TYPE_SET = new Set<string>(SHIELDED_L2_ACTION_TYPES);
const FORT1_RE = /^fort1[a-z0-9]{58}$/;
const HEX64_RE = /^(?:0x)?[0-9a-fA-F]{64}$/;
const MAX_U128 = (1n << 128n) - 1n;
const MIN_GAS_LIMIT = 100_000;
const MAX_GAS_LIMIT = 10_000_000;
const DEFAULT_L2_GAS_LIMIT = 6_000_000;

interface NormalizedActionBase {
  readonly actionType: ShieldedL2ActionType;
  readonly contractAddress: string;
  readonly token: string | null;
  readonly target: string;
  readonly recipient: string | null;
  readonly amount: bigint | null;
  readonly attachedValue: bigint;
  readonly calldata: string | null;
  readonly gasLimit: number;
  readonly description: string | null;
  readonly rawJson: string;
}

export interface NormalizedFrc34TransferAction extends NormalizedActionBase {
  readonly actionType: "frc34_transfer";
  readonly token: string;
  readonly recipient: string;
  readonly amount: bigint;
}

export interface NormalizedFrc34MintAction extends NormalizedActionBase {
  readonly actionType: "frc34_mint";
  readonly token: string;
  readonly recipient: string | null;
  readonly amount: bigint | null;
  readonly testnetMinterSeedHex: string | null;
}

export interface NormalizedFrc34DepositToEscrowAction extends NormalizedActionBase {
  readonly actionType: "frc34_deposit_to_escrow";
  readonly token: string;
  readonly targetContract: string;
  readonly depositCommitmentHex: string;
  readonly amount: bigint;
}

export interface NormalizedFrc34ClaimFromEscrowAction extends NormalizedActionBase {
  readonly actionType: "frc34_claim_from_escrow";
  readonly token: string;
  readonly fromContract: string;
  readonly claimLabel: string | null;
  readonly claimSecretHex: string | null;
  readonly claimNonceHex: string | null;
  readonly amount: bigint | null;
}

export interface NormalizedFortswapClaimToVaultNoteAction extends NormalizedActionBase {
  readonly actionType: "fortswap_claim_to_vault_note";
  readonly fromPool: string;
  readonly claimLabel: string | null;
  readonly claimSecretHex: string | null;
  readonly claimNonceHex: string | null;
}

export interface NormalizedFortswapVaultWithdrawAction extends NormalizedActionBase {
  readonly actionType: "fortswap_vault_withdraw";
  readonly token: string;
  readonly asset: string;
  readonly amount: bigint;
  readonly recipientOrClaimHex: string | null;
  readonly settleToWallet: boolean;
  readonly fromContract: string | null;
}

export interface NormalizedFortswapRedeemClaimAction extends NormalizedActionBase {
  readonly actionType: "fortswap_redeem_claim";
  readonly fromPool: string;
  readonly claimLabel: string | null;
  readonly claimSecretHex: string | null;
  readonly claimNonceHex: string | null;
}

export interface NormalizedVerifiedL2CallAction extends NormalizedActionBase {
  readonly actionType: "verified_l2_call";
  readonly functionName: string;
  readonly scoped: boolean;
  readonly args?: Readonly<Record<string, unknown>>;
  readonly calldataPrefixHex?: string;
  readonly calldataSlots?: readonly Readonly<CalldataSlotSpec>[];
  readonly privateDigests?: Readonly<Record<string, string>>;
  readonly privateU128s?: Readonly<Record<string, string>>;
  readonly privateBools?: Readonly<Record<string, boolean>>;
  readonly privateMerklePaths?: Readonly<Record<string, readonly (readonly [boolean, string])[]>>;
  readonly publicBytes32?: Readonly<Record<string, string>>;
  readonly publicU128s?: Readonly<Record<string, string>>;
  readonly publicU64s?: Readonly<Record<string, string | number>>;
  readonly spendAuthorityReasons: readonly string[];
}

export type NormalizedActionRequest =
  | NormalizedFrc34TransferAction
  | NormalizedFrc34MintAction
  | NormalizedFrc34DepositToEscrowAction
  | NormalizedFrc34ClaimFromEscrowAction
  | NormalizedFortswapClaimToVaultNoteAction
  | NormalizedFortswapVaultWithdrawAction
  | NormalizedFortswapRedeemClaimAction
  | NormalizedVerifiedL2CallAction;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function assertAllowedKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  label: string
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new Error(`Unexpected/unknown field "${key}" in ${label}.`);
    }
  }
}

function readExclusiveAlias(
  obj: Record<string, unknown>,
  keys: readonly string[],
  label: string
): { key: string; value: unknown } | null {
  let found: { key: string; value: unknown } | null = null;
  for (const k of keys) {
    if (Object.prototype.hasOwnProperty.call(obj, k) && obj[k] !== undefined) {
      if (found !== null) {
        throw new Error(
          `Ambiguous duplicate alias fields "${found.key}" and "${k}" in ${label}; provide only one.`
        );
      }
      found = { key: k, value: obj[k] };
    }
  }
  return found;
}

function parseExactTrimmedString(raw: unknown, label: string): string {
  if (typeof raw !== "string") {
    throw new Error(`${label} must be a string.`);
  }
  if (raw.length === 0) {
    throw new Error(`${label} must be a non-empty string.`);
  }
  if (raw !== raw.trim()) {
    throw new Error(`${label} must not contain leading or trailing whitespace.`);
  }
  return raw;
}

function parseFort1Address(raw: unknown, label: string): string {
  const s = parseExactTrimmedString(raw, label);
  if (!FORT1_RE.test(s)) {
    throw new Error(`${label} must be a valid canonical lowercase fort1... Bech32m address.`);
  }
  return s;
}

function parseShieldedAddress(raw: unknown, label: string): string {
  const s = parseExactTrimmedString(raw, label);
  if (!s.startsWith("forts3:")) {
    throw new Error(`${label} must be a valid FIP-118 ML-KEM-1024 forts3:... shielded address (legacy forts2:/forts1: addresses are rejected on Protocol V16+).`);
  }
  if (/\s/.test(s) || s.length < 20 || s.length > 4096) {
    throw new Error(`${label} is malformed.`);
  }
  return s;
}

function parseHex32(raw: unknown, label: string): string {
  const s = parseExactTrimmedString(raw, label);
  if (!HEX64_RE.test(s)) {
    throw new Error(`${label} must be a 32-byte (64-char) hex string.`);
  }
  return s.replace(/^0x/i, "").toLowerCase();
}

function parseEvenHex(raw: unknown, label: string, minBytes = 0): string {
  const s = parseExactTrimmedString(raw, label);
  const clean = s.replace(/^0x/i, "").toLowerCase();
  if (clean.length % 2 !== 0 || (clean.length > 0 && !/^[0-9a-f]+$/.test(clean))) {
    throw new Error(`${label} must be a valid even-length hex string.`);
  }
  if (clean.length / 2 < minBytes) {
    throw new Error(`${label} must be at least ${minBytes} bytes.`);
  }
  return clean;
}

function parseU128Amount(raw: unknown, label: string, requirePositive: boolean): bigint {
  let bi: bigint;
  if (typeof raw === "bigint") {
    bi = raw;
  } else if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw < 0) {
      throw new Error(`${label} must be a non-negative safe integer.`);
    }
    bi = BigInt(raw);
  } else if (typeof raw === "string") {
    if (raw !== raw.trim() || !/^\d+$/.test(raw)) {
      throw new Error(`${label} must be an untrimmed base-10 non-negative integer string.`);
    }
    bi = BigInt(raw);
  } else {
    throw new Error(`${label} must be a non-negative u128 integer.`);
  }
  if (bi < 0n || bi > MAX_U128) {
    throw new Error(`${label} is out of uint128 range.`);
  }
  if (requirePositive && bi <= 0n) {
    throw new Error(`${label} must be greater than zero.`);
  }
  return bi;
}

function parseGasLimit(raw: unknown, fallback = DEFAULT_L2_GAS_LIMIT): number {
  if (raw === undefined || raw === null) return fallback;
  let n: number;
  if (typeof raw === "number") {
    n = raw;
  } else if (typeof raw === "string" && raw === raw.trim() && /^\d+$/.test(raw)) {
    n = Number(raw);
  } else {
    throw new Error("gas_limit must be an integer between 100,000 and 10,000,000.");
  }
  if (!Number.isSafeInteger(n) || n < MIN_GAS_LIMIT || n > MAX_GAS_LIMIT) {
    throw new Error("gas_limit must be an integer between 100,000 and 10,000,000.");
  }
  return n;
}

function parseOptionalBool(raw: unknown, label: string, defaultValue: boolean): boolean {
  if (raw === undefined || raw === null) return defaultValue;
  if (typeof raw !== "boolean") {
    throw new Error(`${label} must be a boolean.`);
  }
  return raw;
}

function parseClaimCredentials(
  sp: Record<string, unknown>,
  actionLabel: string
): {
  claimLabel: string | null;
  claimSecretHex: string | null;
  claimNonceHex: string | null;
} {
  const labelAlias = readExclusiveAlias(sp, ["claim_label", "claimLabel"], `${actionLabel}.params`);
  const secretAlias = readExclusiveAlias(
    sp,
    ["claim_secret_hex", "claimSecretHex"],
    `${actionLabel}.params`
  );
  const nonceAlias = readExclusiveAlias(
    sp,
    ["claim_nonce_hex", "claimNonceHex"],
    `${actionLabel}.params`
  );

  const claimLabel =
    labelAlias !== null && labelAlias.value !== null
      ? parseExactTrimmedString(labelAlias.value, `${actionLabel}.params.${labelAlias.key}`)
      : null;
  if (claimLabel !== null) {
    if (claimLabel.length > 128 || /^origin:/i.test(claimLabel) || claimLabel.includes("|")) {
      throw new Error(
        `${actionLabel}.params.claim_label must be 1..=128 chars and must not start with 'origin:' or contain '|'.`
      );
    }
  }
  const claimSecretHex =
    secretAlias !== null && secretAlias.value !== null
      ? parseHex32(secretAlias.value, `${actionLabel}.params.${secretAlias.key}`)
      : null;
  const claimNonceHex =
    nonceAlias !== null && nonceAlias.value !== null
      ? parseHex32(nonceAlias.value, `${actionLabel}.params.${nonceAlias.key}`)
      : null;

  if (!claimLabel && !(claimSecretHex && claimNonceHex)) {
    throw new Error(
      `${actionLabel} requires claim_label (or legacy claim_secret_hex + claim_nonce_hex).`
    );
  }
  return { claimLabel, claimSecretHex, claimNonceHex };
}

function parseStringRecord(
  raw: unknown,
  label: string
): Readonly<Record<string, string>> | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (!isPlainObject(raw)) {
    throw new Error(`${label} must be a plain object.`);
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v !== "string") {
      throw new Error(`${label}.${k} must be a string.`);
    }
    out[k] = v;
  }
  return Object.freeze(out);
}

function parseBoolRecord(
  raw: unknown,
  label: string
): Readonly<Record<string, boolean>> | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (!isPlainObject(raw)) {
    throw new Error(`${label} must be a plain object.`);
  }
  const out: Record<string, boolean> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v !== "boolean") {
      throw new Error(`${label}.${k} must be a boolean.`);
    }
    out[k] = v;
  }
  return Object.freeze(out);
}

function parseU64Record(
  raw: unknown,
  label: string
): Readonly<Record<string, string | number>> | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (!isPlainObject(raw)) {
    throw new Error(`${label} must be a plain object.`);
  }
  const out: Record<string, string | number> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === "string") {
      if (v !== v.trim() || !/^\d+$/.test(v)) {
        throw new Error(`${label}.${k} must be a non-negative integer.`);
      }
      out[k] = v;
    } else if (typeof v === "number") {
      if (!Number.isSafeInteger(v) || v < 0) {
        throw new Error(`${label}.${k} must be a non-negative safe integer.`);
      }
      out[k] = v;
    } else {
      throw new Error(`${label}.${k} must be a non-negative integer string or number.`);
    }
  }
  return Object.freeze(out);
}

function parseMerklePathsRecord(
  raw: unknown,
  label: string
): Readonly<Record<string, readonly (readonly [boolean, string])[]>> | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (!isPlainObject(raw)) {
    throw new Error(`${label} must be a plain object.`);
  }
  const out: Record<string, readonly (readonly [boolean, string])[]> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (!Array.isArray(v)) {
      throw new Error(`${label}.${k} must be an array of [boolean, hex32] steps.`);
    }
    const steps: (readonly [boolean, string])[] = [];
    for (let i = 0; i < v.length; i++) {
      const step = v[i];
      if (!Array.isArray(step) || step.length !== 2 || typeof step[0] !== "boolean") {
        throw new Error(`${label}.${k}[${i}] must be [boolean, hex32].`);
      }
      const sib = parseHex32(step[1], `${label}.${k}[${i}][1]`);
      steps.push(Object.freeze([step[0], sib] as const));
    }
    out[k] = Object.freeze(steps);
  }
  return Object.freeze(out);
}

function parseCalldataSlots(
  raw: unknown,
  label: string
): readonly Readonly<CalldataSlotSpec>[] | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (!Array.isArray(raw) || raw.length > 32) {
    throw new Error(`${label} must be an array of at most 32 slot specs.`);
  }
  const allowedSlotKeys = new Set(["byte_offset", "public_input"]);
  const out: Readonly<CalldataSlotSpec>[] = [];
  for (let i = 0; i < raw.length; i++) {
    const slot = raw[i];
    if (!isPlainObject(slot)) {
      throw new Error(`${label}[${i}] must be an object.`);
    }
    assertAllowedKeys(slot, allowedSlotKeys, `${label}[${i}]`);
    if (
      typeof slot.byte_offset !== "number" ||
      !Number.isSafeInteger(slot.byte_offset) ||
      slot.byte_offset < 4
    ) {
      throw new Error(`${label}[${i}].byte_offset must be an integer >= 4.`);
    }
    const pubInput = parseExactTrimmedString(slot.public_input, `${label}[${i}].public_input`);
    out.push(Object.freeze({ byte_offset: slot.byte_offset, public_input: pubInput }));
  }
  return Object.freeze(out);
}

function parseArgsRecord(raw: unknown, label: string): Readonly<Record<string, unknown>> | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (!isPlainObject(raw)) {
    throw new Error(`${label} must be a plain object.`);
  }
  return Object.freeze({ ...raw });
}

function safeStableJson(raw: unknown): string {
  try {
    return JSON.stringify(
      raw,
      (_k, v) => (typeof v === "bigint" ? v.toString() : v),
      2
    );
  } catch {
    return String(raw);
  }
}

const TOP_LEVEL_ACTION_KEYS = new Set([
  "action_type",
  "actionType",
  "contract_address",
  "contractAddress",
  "params",
  "description",
  "gas_limit",
  "gasLimit",
]);

const FRC34_TRANSFER_PARAM_KEYS = new Set([
  "recipient",
  "recipient_shielded_address",
  "amount_base_units",
  "amountBaseUnits",
  "amount",
]);

const FRC34_MINT_PARAM_KEYS = new Set([
  "amount_base_units",
  "amountBaseUnits",
  "amount",
  "testnet_minter_seed_hex",
  "testnetMinterSeedHex",
  "recipient",
  "recipient_shielded_address",
]);

const FRC34_DEPOSIT_ESCROW_PARAM_KEYS = new Set([
  "target_contract",
  "targetContract",
  "deposit_commitment_hex",
  "depositCommitmentHex",
  "amount_base_units",
  "amountBaseUnits",
  "amount",
]);

const FRC34_CLAIM_ESCROW_PARAM_KEYS = new Set([
  "from_contract",
  "fromContract",
  "from_pool",
  "fromPool",
  "claim_label",
  "claimLabel",
  "claim_secret_hex",
  "claimSecretHex",
  "claim_nonce_hex",
  "claimNonceHex",
  "amount_base_units",
  "amountBaseUnits",
  "amount",
]);

const FORTSWAP_CLAIM_TO_NOTE_PARAM_KEYS = new Set([
  "from_pool",
  "fromPool",
  "from_contract",
  "fromContract",
  "claim_label",
  "claimLabel",
  "claim_secret_hex",
  "claimSecretHex",
  "claim_nonce_hex",
  "claimNonceHex",
]);

const FORTSWAP_VAULT_WITHDRAW_PARAM_KEYS = new Set([
  "asset",
  "amount_base_units",
  "amountBaseUnits",
  "amount",
  "recipient_or_claim_hex",
  "recipientOrClaimHex",
  "settle_to_wallet",
  "settleToWallet",
  "from_contract",
  "fromContract",
]);

const FORTSWAP_REDEEM_CLAIM_PARAM_KEYS = new Set([
  "from_pool",
  "fromPool",
  "from_contract",
  "fromContract",
  "claim_label",
  "claimLabel",
  "claim_secret_hex",
  "claimSecretHex",
  "claim_nonce_hex",
  "claimNonceHex",
]);

const VERIFIED_L2_CALL_PARAM_KEYS = new Set([
  "function_name",
  "functionName",
  "args",
  "calldata_prefix_hex",
  "calldataPrefixHex",
  "calldata_slots",
  "calldataSlots",
  "private_digests",
  "privateDigests",
  "private_u128s",
  "privateU128s",
  "private_bools",
  "privateBools",
  "private_merkle_paths",
  "privateMerklePaths",
  "public_bytes32",
  "publicBytes32",
  "public_u128s",
  "publicU128s",
  "public_u64s",
  "publicU64s",
  "scoped",
  "attached_value_base_units",
  "attachedValueBaseUnits",
]);

/**
 * Single canonical parser for BOTH `fort_proveAndCallL2` (WalletConnect) AND `shielded_action` (MCP).
 * Rejects untrimmed `action_type`, unknown fields, ambiguous dual aliases, global `$wallet.spendSk`,
 * and cross-contract `$wallet.scopedTag` on generic `verified_l2_call`.
 */
export function parseShieldedL2ActionRequest(
  raw: unknown,
  opts?: { fallbackContractAddress?: string; fallbackGasLimit?: number }
): NormalizedActionRequest {
  if (!isPlainObject(raw)) {
    throw new Error("Shielded L2 action request must be a JSON object.");
  }
  assertAllowedKeys(raw, TOP_LEVEL_ACTION_KEYS, "shielded L2 action request");

  const actionTypeAlias = readExclusiveAlias(raw, ["action_type", "actionType"], "shielded L2 action request");
  if (!actionTypeAlias) {
    throw new Error("Shielded L2 action request requires action_type.");
  }
  // Fail closed on untrimmed / whitespace-padded action_type (`Grok WALLET-002`)!
  const actionTypeRaw = parseExactTrimmedString(actionTypeAlias.value, actionTypeAlias.key);
  if (!ACTION_TYPE_SET.has(actionTypeRaw)) {
    throw new Error(`Unsupported shielded L2 action_type: "${actionTypeRaw}".`);
  }
  const actionType = actionTypeRaw as ShieldedL2ActionType;

  const contractAlias = readExclusiveAlias(
    raw,
    ["contract_address", "contractAddress"],
    "shielded L2 action request"
  );
  const contractAddress = parseFort1Address(
    contractAlias ? contractAlias.value : opts?.fallbackContractAddress,
    "contract_address"
  );

  const gasAlias = readExclusiveAlias(raw, ["gas_limit", "gasLimit"], "shielded L2 action request");
  const gasLimit = parseGasLimit(gasAlias?.value, opts?.fallbackGasLimit ?? DEFAULT_L2_GAS_LIMIT);

  let description: string | null = null;
  if (raw.description !== undefined && raw.description !== null) {
    if (typeof raw.description !== "string") {
      throw new Error("description must be a string.");
    }
    description = raw.description.trim() || null;
  }

  if (!isPlainObject(raw.params)) {
    throw new Error(`${actionType} requires a params object.`);
  }
  const sp = raw.params;
  const rawJson = safeStableJson(raw);

  switch (actionType) {
    case "frc34_transfer": {
      assertAllowedKeys(sp, FRC34_TRANSFER_PARAM_KEYS, "frc34_transfer.params");
      const recAlias = readExclusiveAlias(
        sp,
        ["recipient", "recipient_shielded_address"],
        "frc34_transfer.params"
      );
      if (!recAlias) {
        throw new Error("frc34_transfer requires params.recipient.");
      }
      const recipient = parseShieldedAddress(recAlias.value, `frc34_transfer.params.${recAlias.key}`);
      const amtAlias = readExclusiveAlias(
        sp,
        ["amount_base_units", "amountBaseUnits", "amount"],
        "frc34_transfer.params"
      );
      if (!amtAlias) {
        throw new Error("frc34_transfer requires params.amount_base_units.");
      }
      const amount = parseU128Amount(amtAlias.value, `frc34_transfer.params.${amtAlias.key}`, true);
      return Object.freeze({
        actionType,
        contractAddress,
        token: contractAddress,
        target: contractAddress,
        recipient,
        amount,
        attachedValue: 0n,
        calldata: null,
        gasLimit,
        description,
        rawJson,
      });
    }

    case "frc34_mint": {
      assertAllowedKeys(sp, FRC34_MINT_PARAM_KEYS, "frc34_mint.params");
      const amtAlias = readExclusiveAlias(
        sp,
        ["amount_base_units", "amountBaseUnits", "amount"],
        "frc34_mint.params"
      );
      const amount =
        amtAlias && amtAlias.value !== null
          ? parseU128Amount(amtAlias.value, `frc34_mint.params.${amtAlias.key}`, true)
          : null;
      const seedAlias = readExclusiveAlias(
        sp,
        ["testnet_minter_seed_hex", "testnetMinterSeedHex"],
        "frc34_mint.params"
      );
      const testnetMinterSeedHex =
        seedAlias && seedAlias.value !== null
          ? parseHex32(seedAlias.value, `frc34_mint.params.${seedAlias.key}`)
          : null;
      const recAlias = readExclusiveAlias(
        sp,
        ["recipient", "recipient_shielded_address"],
        "frc34_mint.params"
      );
      const recipient =
        recAlias && recAlias.value !== null
          ? parseShieldedAddress(recAlias.value, `frc34_mint.params.${recAlias.key}`)
          : null;
      return Object.freeze({
        actionType,
        contractAddress,
        token: contractAddress,
        target: contractAddress,
        recipient,
        amount,
        testnetMinterSeedHex,
        attachedValue: 0n,
        calldata: null,
        gasLimit,
        description,
        rawJson,
      });
    }

    case "frc34_deposit_to_escrow": {
      assertAllowedKeys(sp, FRC34_DEPOSIT_ESCROW_PARAM_KEYS, "frc34_deposit_to_escrow.params");
      const targetAlias = readExclusiveAlias(
        sp,
        ["target_contract", "targetContract"],
        "frc34_deposit_to_escrow.params"
      );
      if (!targetAlias) {
        throw new Error("frc34_deposit_to_escrow requires params.target_contract.");
      }
      const targetContract = parseFort1Address(
        targetAlias.value,
        `frc34_deposit_to_escrow.params.${targetAlias.key}`
      );
      const commAlias = readExclusiveAlias(
        sp,
        ["deposit_commitment_hex", "depositCommitmentHex"],
        "frc34_deposit_to_escrow.params"
      );
      if (!commAlias) {
        throw new Error("frc34_deposit_to_escrow requires params.deposit_commitment_hex.");
      }
      const depositCommitmentHex = parseHex32(
        commAlias.value,
        `frc34_deposit_to_escrow.params.${commAlias.key}`
      );
      const amtAlias = readExclusiveAlias(
        sp,
        ["amount_base_units", "amountBaseUnits", "amount"],
        "frc34_deposit_to_escrow.params"
      );
      if (!amtAlias) {
        throw new Error("frc34_deposit_to_escrow requires params.amount_base_units.");
      }
      const amount = parseU128Amount(
        amtAlias.value,
        `frc34_deposit_to_escrow.params.${amtAlias.key}`,
        true
      );
      return Object.freeze({
        actionType,
        contractAddress,
        token: contractAddress,
        target: targetContract,
        targetContract,
        depositCommitmentHex,
        recipient: targetContract,
        amount,
        attachedValue: 0n,
        calldata: null,
        gasLimit,
        description,
        rawJson,
      });
    }

    case "frc34_claim_from_escrow": {
      assertAllowedKeys(sp, FRC34_CLAIM_ESCROW_PARAM_KEYS, "frc34_claim_from_escrow.params");
      const fromAlias = readExclusiveAlias(
        sp,
        ["from_contract", "fromContract", "from_pool", "fromPool"],
        "frc34_claim_from_escrow.params"
      );
      if (!fromAlias) {
        throw new Error("frc34_claim_from_escrow requires params.from_contract (or params.from_pool).");
      }
      const fromContract = parseFort1Address(
        fromAlias.value,
        `frc34_claim_from_escrow.params.${fromAlias.key}`
      );
      const creds = parseClaimCredentials(sp, "frc34_claim_from_escrow");
      const amtAlias = readExclusiveAlias(
        sp,
        ["amount_base_units", "amountBaseUnits", "amount"],
        "frc34_claim_from_escrow.params"
      );
      const amount =
        amtAlias && amtAlias.value !== null
          ? parseU128Amount(amtAlias.value, `frc34_claim_from_escrow.params.${amtAlias.key}`, true)
          : null;
      return Object.freeze({
        actionType,
        contractAddress,
        token: contractAddress,
        target: contractAddress,
        recipient: null,
        fromContract,
        ...creds,
        amount,
        attachedValue: 0n,
        calldata: null,
        gasLimit,
        description,
        rawJson,
      });
    }

    case "fortswap_claim_to_vault_note": {
      assertAllowedKeys(
        sp,
        FORTSWAP_CLAIM_TO_NOTE_PARAM_KEYS,
        "fortswap_claim_to_vault_note.params"
      );
      const poolAlias = readExclusiveAlias(
        sp,
        ["from_pool", "fromPool", "from_contract", "fromContract"],
        "fortswap_claim_to_vault_note.params"
      );
      if (!poolAlias) {
        throw new Error("fortswap_claim_to_vault_note requires params.from_pool (or params.from_contract).");
      }
      const fromPool = parseFort1Address(
        poolAlias.value,
        `fortswap_claim_to_vault_note.params.${poolAlias.key}`
      );
      const creds = parseClaimCredentials(sp, "fortswap_claim_to_vault_note");
      return Object.freeze({
        actionType,
        contractAddress,
        token: null,
        target: contractAddress,
        recipient: null,
        fromPool,
        ...creds,
        amount: null,
        attachedValue: 0n,
        calldata: null,
        gasLimit,
        description,
        rawJson,
      });
    }

    case "fortswap_vault_withdraw": {
      assertAllowedKeys(
        sp,
        FORTSWAP_VAULT_WITHDRAW_PARAM_KEYS,
        "fortswap_vault_withdraw.params"
      );
      const asset = parseFort1Address(sp.asset, "fortswap_vault_withdraw.params.asset");
      const amtAlias = readExclusiveAlias(
        sp,
        ["amount_base_units", "amountBaseUnits", "amount"],
        "fortswap_vault_withdraw.params"
      );
      if (!amtAlias) {
        throw new Error("fortswap_vault_withdraw requires params.amount_base_units.");
      }
      const amount = parseU128Amount(
        amtAlias.value,
        `fortswap_vault_withdraw.params.${amtAlias.key}`,
        true
      );
      const recAlias = readExclusiveAlias(
        sp,
        ["recipient_or_claim_hex", "recipientOrClaimHex"],
        "fortswap_vault_withdraw.params"
      );
      const recipientOrClaimHex =
        recAlias && recAlias.value !== null
          ? parseHex32(recAlias.value, `fortswap_vault_withdraw.params.${recAlias.key}`)
          : null;
      const settleAlias = readExclusiveAlias(
        sp,
        ["settle_to_wallet", "settleToWallet"],
        "fortswap_vault_withdraw.params"
      );
      const settleToWallet = parseOptionalBool(
        settleAlias?.value,
        "fortswap_vault_withdraw.params.settle_to_wallet",
        false
      );
      const fromAlias = readExclusiveAlias(
        sp,
        ["from_contract", "fromContract"],
        "fortswap_vault_withdraw.params"
      );
      const fromContract =
        fromAlias && fromAlias.value !== null
          ? parseFort1Address(fromAlias.value, `fortswap_vault_withdraw.params.${fromAlias.key}`)
          : null;
      return Object.freeze({
        actionType,
        contractAddress,
        token: asset,
        asset,
        target: contractAddress,
        recipient: recipientOrClaimHex ? `0x${recipientOrClaimHex}` : null,
        recipientOrClaimHex,
        settleToWallet,
        fromContract,
        amount,
        attachedValue: 0n,
        calldata: null,
        gasLimit,
        description,
        rawJson,
      });
    }

    case "fortswap_redeem_claim": {
      assertAllowedKeys(sp, FORTSWAP_REDEEM_CLAIM_PARAM_KEYS, "fortswap_redeem_claim.params");
      const poolAlias = readExclusiveAlias(
        sp,
        ["from_pool", "fromPool", "from_contract", "fromContract"],
        "fortswap_redeem_claim.params"
      );
      if (!poolAlias) {
        throw new Error("fortswap_redeem_claim requires params.from_pool (or params.from_contract).");
      }
      const fromPool = parseFort1Address(
        poolAlias.value,
        `fortswap_redeem_claim.params.${poolAlias.key}`
      );
      const creds = parseClaimCredentials(sp, "fortswap_redeem_claim");
      return Object.freeze({
        actionType,
        contractAddress,
        token: null,
        target: contractAddress,
        recipient: null,
        fromPool,
        ...creds,
        amount: null,
        attachedValue: 0n,
        calldata: null,
        gasLimit,
        description,
        rawJson,
      });
    }

    case "verified_l2_call": {
      assertAllowedKeys(sp, VERIFIED_L2_CALL_PARAM_KEYS, "verified_l2_call.params");
      const fnAlias = readExclusiveAlias(
        sp,
        ["function_name", "functionName"],
        "verified_l2_call.params"
      );
      if (!fnAlias) {
        throw new Error("verified_l2_call requires params.function_name.");
      }
      const functionName = parseExactTrimmedString(
        fnAlias.value,
        `verified_l2_call.params.${fnAlias.key}`
      );
      const argsObj = parseArgsRecord(sp.args, "verified_l2_call.params.args");
      const prefixAlias = readExclusiveAlias(
        sp,
        ["calldata_prefix_hex", "calldataPrefixHex"],
        "verified_l2_call.params"
      );
      const calldataPrefixHex =
        prefixAlias && prefixAlias.value !== null
          ? parseEvenHex(prefixAlias.value, `verified_l2_call.params.${prefixAlias.key}`, 4)
          : undefined;
      const slotsAlias = readExclusiveAlias(
        sp,
        ["calldata_slots", "calldataSlots"],
        "verified_l2_call.params"
      );
      const calldataSlots = parseCalldataSlots(
        slotsAlias?.value,
        "verified_l2_call.params.calldata_slots"
      );
      const privDigestsAlias = readExclusiveAlias(
        sp,
        ["private_digests", "privateDigests"],
        "verified_l2_call.params"
      );
      const privateDigests = parseStringRecord(
        privDigestsAlias?.value,
        "verified_l2_call.params.private_digests"
      );
      const privU128Alias = readExclusiveAlias(
        sp,
        ["private_u128s", "privateU128s"],
        "verified_l2_call.params"
      );
      const privateU128s = parseStringRecord(
        privU128Alias?.value,
        "verified_l2_call.params.private_u128s"
      );
      const privBoolsAlias = readExclusiveAlias(
        sp,
        ["private_bools", "privateBools"],
        "verified_l2_call.params"
      );
      const privateBools = parseBoolRecord(
        privBoolsAlias?.value,
        "verified_l2_call.params.private_bools"
      );
      const privMerkleAlias = readExclusiveAlias(
        sp,
        ["private_merkle_paths", "privateMerklePaths"],
        "verified_l2_call.params"
      );
      const privateMerklePaths = parseMerklePathsRecord(
        privMerkleAlias?.value,
        "verified_l2_call.params.private_merkle_paths"
      );
      const pubB32Alias = readExclusiveAlias(
        sp,
        ["public_bytes32", "publicBytes32"],
        "verified_l2_call.params"
      );
      const publicBytes32 = parseStringRecord(
        pubB32Alias?.value,
        "verified_l2_call.params.public_bytes32"
      );
      const pubU128Alias = readExclusiveAlias(
        sp,
        ["public_u128s", "publicU128s"],
        "verified_l2_call.params"
      );
      const publicU128s = parseStringRecord(
        pubU128Alias?.value,
        "verified_l2_call.params.public_u128s"
      );
      const pubU64Alias = readExclusiveAlias(
        sp,
        ["public_u64s", "publicU64s"],
        "verified_l2_call.params"
      );
      const publicU64s = parseU64Record(pubU64Alias?.value, "verified_l2_call.params.public_u64s");
      const scoped = parseOptionalBool(sp.scoped, "verified_l2_call.params.scoped", true);
      const attachedAlias = readExclusiveAlias(
        sp,
        ["attached_value_base_units", "attachedValueBaseUnits"],
        "verified_l2_call.params"
      );
      const attachedValue =
        attachedAlias && attachedAlias.value !== null
          ? parseU128Amount(
              attachedAlias.value,
              `verified_l2_call.params.${attachedAlias.key}`,
              false
            )
          : 0n;

      // WALLET-001: Unconditionally reject global $wallet.spendSk and cross-contract $wallet.scopedTag!
      const normalizedInspectionMap = {
        private_digests: privateDigests,
        public_bytes32: publicBytes32,
        args: argsObj,
      };
      const authCheck = inspectL2RequestForSpendAuthority(normalizedInspectionMap);
      if (authCheck.usesGlobalSpendSk) {
        throw new Error(
          "Security block: generic verified_l2_call is unconditionally forbidden from using global $wallet.spendSk; use contract-scoped $wallet.contractSpendSk."
        );
      }
      const foreignTags = extractCrossContractTagTargets(normalizedInspectionMap, contractAddress);
      if (foreignTags.length > 0) {
        throw new Error(
          `Security block: generic verified_l2_call cannot access cross-contract $wallet.scopedTag targets (${foreignTags.join(", ")}).`
        );
      }

      return Object.freeze({
        actionType,
        contractAddress,
        token: null,
        target: contractAddress,
        recipient: null,
        amount: null,
        attachedValue,
        calldata: calldataPrefixHex ? `0x${calldataPrefixHex}` : null,
        gasLimit,
        description,
        rawJson,
        functionName,
        scoped,
        ...(argsObj ? { args: argsObj } : {}),
        ...(calldataPrefixHex ? { calldataPrefixHex } : {}),
        ...(calldataSlots ? { calldataSlots } : {}),
        ...(privateDigests ? { privateDigests } : {}),
        ...(privateU128s ? { privateU128s } : {}),
        ...(privateBools ? { privateBools } : {}),
        ...(privateMerklePaths ? { privateMerklePaths } : {}),
        ...(publicBytes32 ? { publicBytes32 } : {}),
        ...(publicU128s ? { publicU128s } : {}),
        ...(publicU64s ? { publicU64s } : {}),
        spendAuthorityReasons: Object.freeze([...authCheck.reasons]),
      });
    }
  }
}

export function tryParseShieldedL2ActionRequest(
  raw: unknown,
  opts?: { fallbackContractAddress?: string; fallbackGasLimit?: number }
): { ok: true; value: NormalizedActionRequest } | { ok: false; error: string } {
  try {
    return { ok: true, value: parseShieldedL2ActionRequest(raw, opts) };
  } catch (err: any) {
    return { ok: false, error: err?.message || "Invalid shielded L2 action request." };
  }
}

export interface NormalizedScopedPermitRequest {
  readonly tokenAddress: string;
  readonly spenderAddress: string;
  readonly maxAmount: bigint;
  readonly amount: bigint;
  readonly expiryMs: number | null;
  readonly callbackDataHex: string | null;
  readonly operationHashHex: string | null;
  readonly derivedSlots?: readonly unknown[];
  readonly payoutSlots?: readonly unknown[];
  readonly scopedTagSlots?: readonly unknown[];
  readonly submit: boolean;
  readonly gasLimit: number;
  readonly description: string | null;
  readonly rawJson: string;
}

const SCOPED_PERMIT_KEYS = new Set([
  "token_address",
  "tokenAddress",
  "spender_address",
  "spenderAddress",
  "max_amount",
  "maxAmount",
  "max_amount_base_units",
  "amount",
  "amount_base_units",
  "amountBaseUnits",
  "expiry_ms",
  "expiryMs",
  "callback_data_hex",
  "callbackDataHex",
  "operation_hash_hex",
  "operationHashHex",
  "derived_slots",
  "derivedSlots",
  "payout_slots",
  "payoutSlots",
  "scoped_tag_slots",
  "scopedTagSlots",
  "description",
  "submit",
  "auto_submit",
  "gas_limit",
  "gasLimit",
]);

export function parseScopedPermitRequest(
  raw: unknown,
  opts?: {
    fallbackTokenAddress?: string;
    fallbackGasLimit?: number;
    defaultSubmit?: boolean;
  }
): NormalizedScopedPermitRequest {
  if (!isPlainObject(raw)) {
    throw new Error("Scoped permit request must be a JSON object.");
  }
  assertAllowedKeys(raw, SCOPED_PERMIT_KEYS, "scoped permit request");

  const tokAlias = readExclusiveAlias(raw, ["token_address", "tokenAddress"], "scoped permit request");
  const tokenAddress = parseFort1Address(
    tokAlias ? tokAlias.value : opts?.fallbackTokenAddress,
    "token_address"
  );

  const spenderAlias = readExclusiveAlias(
    raw,
    ["spender_address", "spenderAddress"],
    "scoped permit request"
  );
  if (!spenderAlias) {
    throw new Error("Scoped permit request requires spender_address.");
  }
  const spenderAddress = parseFort1Address(spenderAlias.value, spenderAlias.key);

  const maxAlias = readExclusiveAlias(
    raw,
    ["max_amount", "maxAmount", "max_amount_base_units"],
    "scoped permit request"
  );
  if (!maxAlias) {
    throw new Error("Scoped permit request requires max_amount.");
  }
  const maxAmount = parseU128Amount(maxAlias.value, maxAlias.key, true);

  const amtAlias = readExclusiveAlias(
    raw,
    ["amount", "amount_base_units", "amountBaseUnits"],
    "scoped permit request"
  );
  const amount =
    amtAlias && amtAlias.value !== null ? parseU128Amount(amtAlias.value, amtAlias.key, true) : maxAmount;
  if (amount > maxAmount) {
    throw new Error("Scoped permit amount cannot exceed max_amount.");
  }

  const expiryAlias = readExclusiveAlias(raw, ["expiry_ms", "expiryMs"], "scoped permit request");
  let expiryMs: number | null = null;
  if (expiryAlias && expiryAlias.value !== null) {
    const n =
      typeof expiryAlias.value === "number"
        ? expiryAlias.value
        : typeof expiryAlias.value === "string" &&
            expiryAlias.value === expiryAlias.value.trim() &&
            /^\d+$/.test(expiryAlias.value)
          ? Number(expiryAlias.value)
          : NaN;
    if (!Number.isSafeInteger(n) || n <= 0) {
      throw new Error("expiry_ms must be a positive integer timestamp in milliseconds.");
    }
    expiryMs = n;
  }

  const cbAlias = readExclusiveAlias(
    raw,
    ["callback_data_hex", "callbackDataHex"],
    "scoped permit request"
  );
  const callbackDataHex =
    cbAlias && cbAlias.value !== null && cbAlias.value !== ""
      ? parseEvenHex(cbAlias.value, cbAlias.key, 0)
      : null;

  const opAlias = readExclusiveAlias(
    raw,
    ["operation_hash_hex", "operationHashHex"],
    "scoped permit request"
  );
  const operationHashHex =
    opAlias && opAlias.value !== null && opAlias.value !== ""
      ? parseHex32(opAlias.value, opAlias.key)
      : null;

  const derivedAlias = readExclusiveAlias(
    raw,
    ["derived_slots", "derivedSlots"],
    "scoped permit request"
  );
  const payoutAlias = readExclusiveAlias(
    raw,
    ["payout_slots", "payoutSlots"],
    "scoped permit request"
  );
  const scopedTagAlias = readExclusiveAlias(
    raw,
    ["scoped_tag_slots", "scopedTagSlots"],
    "scoped permit request"
  );

  const submitAlias = readExclusiveAlias(raw, ["submit", "auto_submit"], "scoped permit request");
  const submit = parseOptionalBool(
    submitAlias?.value,
    submitAlias?.key ?? "submit",
    opts?.defaultSubmit ?? false
  );

  const gasAlias = readExclusiveAlias(raw, ["gas_limit", "gasLimit"], "scoped permit request");
  const gasLimit = parseGasLimit(gasAlias?.value, opts?.fallbackGasLimit ?? DEFAULT_L2_GAS_LIMIT);

  let description: string | null = null;
  if (raw.description !== undefined && raw.description !== null) {
    if (typeof raw.description !== "string") {
      throw new Error("description must be a string.");
    }
    description = raw.description.trim() || null;
  }

  return Object.freeze({
    tokenAddress,
    spenderAddress,
    maxAmount,
    amount,
    expiryMs,
    callbackDataHex,
    operationHashHex,
    ...(Array.isArray(derivedAlias?.value) ? { derivedSlots: Object.freeze([...derivedAlias.value]) } : {}),
    ...(Array.isArray(payoutAlias?.value) ? { payoutSlots: Object.freeze([...payoutAlias.value]) } : {}),
    ...(Array.isArray(scopedTagAlias?.value)
      ? { scopedTagSlots: Object.freeze([...scopedTagAlias.value]) }
      : {}),
    submit,
    gasLimit,
    description,
    rawJson: safeStableJson(raw),
  });
}

export function tryParseScopedPermitRequest(
  raw: unknown,
  opts?: {
    fallbackTokenAddress?: string;
    fallbackGasLimit?: number;
    defaultSubmit?: boolean;
  }
): { ok: true; value: NormalizedScopedPermitRequest } | { ok: false; error: string } {
  try {
    return { ok: true, value: parseScopedPermitRequest(raw, opts) };
  } catch (err: any) {
    return { ok: false, error: err?.message || "Invalid scoped permit request." };
  }
}
