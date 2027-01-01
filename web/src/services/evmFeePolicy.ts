/**
 * Honeypot — Shared EVM Fee Policy, Per-Chain Hard Caps & Pre-Sign Confirmation Guard (`H2` / `P1-5`)
 *
 * Enforces deterministic per-chain maxFeePerGas, maxPriorityFeePerGas, maxTotalFee, and per-tx-type
 * gas limit ceilings across all EVM signing callers.
 *
 * Security invariants:
 * - Unsupported EVM chains ALWAYS fail closed (never sign without an explicit fee cap).
 * - Above-cap fees are ALWAYS BLOCKED — NEVER silently clamped and signed.
 * - Direct calls to `signEvmTransaction` without a valid user-confirmed `feeConfirmation` or where
 *   the final transaction fee exceeds `feeConfirmation.confirmedMaxFeeWei` MUST throw.
 * - Per-chain Settings overrides are scoped to a single chain and persisted only in the encrypted
 *   vault after explicit warning + Passkey confirmation.
 */

export type EvmTxCategory =
  | "native_transfer"
  | "erc20_transfer"
  | "erc20_approve"
  | "swap"
  | "bridge"
  | "wc_contract_call"
  | "sweep";

export interface EvmChainFeeCap {
  chainId: number;
  chainName: string;
  symbol: string;
  maxFeePerGasWei: bigint;
  maxPriorityFeePerGasWei: bigint;
  maxTotalFeeWei: bigint;
  defaultPriorityFeePerGasWei: bigint;
  /** Chains where EIP-1559 baseFeePerGas may be absent or 0 (use legacy Type-0 gasPrice). */
  supportsLegacyFallback?: boolean;
  /** OP-Stack rollups (Base, Optimism, Base Sepolia) that also charge an L1 data posting fee. */
  isOpStack?: boolean;
}

export interface EvmChainFeeCapOverride {
  chainId: number;
  maxFeePerGasWei: string;
  maxPriorityFeePerGasWei: string;
  maxTotalFeeWei: string;
  updatedAt: number;
}

export interface EvmFeeConfirmation {
  confirmedMaxFeeWei: bigint;
  chainId: number;
  confirmedAtMs: number;
  txType?: EvmTxCategory;
  overrideAllowed?: boolean;
}

export interface EvmFeeCheckResult {
  ok: boolean;
  chainId: number;
  txType: EvmTxCategory;
  gas: bigint;
  maxGasLimit: bigint;
  feeType: "eip1559" | "legacy";
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  estimatedFeeWei: bigint;
  maxFeeWei: bigint;
  l1DataFeeWei: bigint;
  l1DataFeeNote?: string;
  cap: EvmChainFeeCap | null;
  overrideUsed: boolean;
  violations: string[];
  warnings: string[];
}

const GWEI = 1_000_000_000n;
const ETH = 1_000_000_000_000_000_000n;

/** Max age of a pre-sign fee confirmation before re-confirmation is mandatory (5 minutes). */
export const MAX_FEE_CONFIRMATION_AGE_MS = 5 * 60_000;

/** Hard upper ceiling for user-configured Settings overrides so typos cannot set infinite fees. */
export const MAX_OVERRIDE_FEE_PER_GAS_WEI = 50_000n * GWEI;
export const MAX_OVERRIDE_TOTAL_FEE_WEI = 50n * ETH;

export const EVM_GAS_LIMIT_CAPS: Readonly<Record<EvmTxCategory, bigint>> = {
  native_transfer: 65_000n,
  sweep: 65_000n,
  erc20_transfer: 250_000n,
  erc20_approve: 250_000n,
  swap: 1_500_000n,
  bridge: 3_000_000n,
  wc_contract_call: 5_000_000n,
};

export const DEFAULT_EVM_FEE_CAPS: Readonly<Record<number, EvmChainFeeCap>> = {
  // Ethereum Mainnet & Sepolia: 150 gwei / 10 gwei / 0.02 ETH
  1: {
    chainId: 1,
    chainName: "Ethereum Mainnet",
    symbol: "ETH",
    maxFeePerGasWei: 150n * GWEI,
    maxPriorityFeePerGasWei: 10n * GWEI,
    maxTotalFeeWei: 20_000_000_000_000_000n, // 0.02 ETH
    defaultPriorityFeePerGasWei: 1n * GWEI,
  },
  11155111: {
    chainId: 11155111,
    chainName: "Ethereum Sepolia",
    symbol: "SepoliaETH",
    maxFeePerGasWei: 150n * GWEI,
    maxPriorityFeePerGasWei: 10n * GWEI,
    maxTotalFeeWei: 20_000_000_000_000_000n, // 0.02 ETH
    defaultPriorityFeePerGasWei: 1n * GWEI,
  },
  // Base, Base Sepolia, Optimism, Arbitrum: 20 gwei / 5 gwei / 0.005 ETH
  8453: {
    chainId: 8453,
    chainName: "Base",
    symbol: "ETH",
    maxFeePerGasWei: 20n * GWEI,
    maxPriorityFeePerGasWei: 5n * GWEI,
    maxTotalFeeWei: 5_000_000_000_000_000n, // 0.005 ETH
    defaultPriorityFeePerGasWei: 10_000_000n, // 0.01 gwei (avoid 1 gwei L2 overpayment)
    isOpStack: true,
  },
  84532: {
    chainId: 84532,
    chainName: "Base Sepolia",
    symbol: "ETH",
    maxFeePerGasWei: 20n * GWEI,
    maxPriorityFeePerGasWei: 5n * GWEI,
    maxTotalFeeWei: 5_000_000_000_000_000n, // 0.005 ETH
    defaultPriorityFeePerGasWei: 10_000_000n,
    isOpStack: true,
  },
  10: {
    chainId: 10,
    chainName: "OP Mainnet",
    symbol: "ETH",
    maxFeePerGasWei: 20n * GWEI,
    maxPriorityFeePerGasWei: 5n * GWEI,
    maxTotalFeeWei: 5_000_000_000_000_000n, // 0.005 ETH
    defaultPriorityFeePerGasWei: 10_000_000n,
    isOpStack: true,
  },
  42161: {
    chainId: 42161,
    chainName: "Arbitrum One",
    symbol: "ETH",
    maxFeePerGasWei: 20n * GWEI,
    maxPriorityFeePerGasWei: 5n * GWEI,
    maxTotalFeeWei: 5_000_000_000_000_000n, // 0.005 ETH
    defaultPriorityFeePerGasWei: 10_000_000n,
  },
  // BSC & BSC Testnet: 20 gwei / 5 gwei / 0.02 BNB
  56: {
    chainId: 56,
    chainName: "BNB Smart Chain",
    symbol: "BNB",
    maxFeePerGasWei: 20n * GWEI,
    maxPriorityFeePerGasWei: 5n * GWEI,
    maxTotalFeeWei: 20_000_000_000_000_000n, // 0.02 BNB
    defaultPriorityFeePerGasWei: 1n * GWEI,
    supportsLegacyFallback: true,
  },
  97: {
    chainId: 97,
    chainName: "BSC Testnet",
    symbol: "tBNB",
    maxFeePerGasWei: 20n * GWEI,
    maxPriorityFeePerGasWei: 5n * GWEI,
    maxTotalFeeWei: 20_000_000_000_000_000n, // 0.02 tBNB
    defaultPriorityFeePerGasWei: 1n * GWEI,
    supportsLegacyFallback: true,
  },
  // Polygon PoS & Amoy: 1000 gwei / 500 gwei / 10 POL
  137: {
    chainId: 137,
    chainName: "Polygon PoS",
    symbol: "POL",
    maxFeePerGasWei: 1000n * GWEI,
    maxPriorityFeePerGasWei: 500n * GWEI,
    maxTotalFeeWei: 10n * ETH, // 10 POL
    defaultPriorityFeePerGasWei: 30n * GWEI, // Polygon PoS requires >=25-30 gwei tip
  },
  80002: {
    chainId: 80002,
    chainName: "Polygon Amoy",
    symbol: "POL",
    maxFeePerGasWei: 1000n * GWEI,
    maxPriorityFeePerGasWei: 500n * GWEI,
    maxTotalFeeWei: 10n * ETH, // 10 POL
    defaultPriorityFeePerGasWei: 30n * GWEI,
  },
  // Avalanche C-Chain: 500 gwei / 100 gwei / 0.2 AVAX
  43114: {
    chainId: 43114,
    chainName: "Avalanche C-Chain",
    symbol: "AVAX",
    maxFeePerGasWei: 500n * GWEI,
    maxPriorityFeePerGasWei: 100n * GWEI,
    maxTotalFeeWei: 200_000_000_000_000_000n, // 0.2 AVAX
    defaultPriorityFeePerGasWei: 2n * GWEI,
  },
};

// In-memory active overrides synchronized from decrypted VaultPayload (cleared on wallet lock).
let activeVaultOverrides: Record<number, EvmChainFeeCapOverride> = {};

export function setActiveEvmFeeCapOverrides(
  overrides: Record<number, EvmChainFeeCapOverride> | undefined | null
): void {
  activeVaultOverrides = {};
  if (!overrides || typeof overrides !== "object") return;
  for (const [k, v] of Object.entries(overrides)) {
    const cid = Number(k);
    if (!Number.isSafeInteger(cid) || !DEFAULT_EVM_FEE_CAPS[cid] || !v) continue;
    try {
      const checked = parseAndValidateFeeCapOverride(cid, v);
      activeVaultOverrides[cid] = checked;
    } catch {
      // Ignore malformed persisted override entries — fall back to safe defaults
    }
  }
}

export function getActiveEvmFeeCapOverrides(): Record<number, EvmChainFeeCapOverride> {
  return { ...activeVaultOverrides };
}

export function parseStrictPositiveBigInt(raw: unknown, label: string): bigint {
  if (typeof raw === "bigint") {
    if (raw <= 0n) throw new Error(`${label} must be greater than zero.`);
    return raw;
  }
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || !Number.isSafeInteger(raw) || raw <= 0) {
      throw new Error(`${label} must be a positive safe integer.`);
    }
    return BigInt(raw);
  }
  if (typeof raw === "string") {
    const clean = raw.trim();
    if (!clean) throw new Error(`${label} is missing.`);
    if (/^\d+$/.test(clean) || /^0x[0-9a-fA-F]+$/.test(clean)) {
      const v = BigInt(clean);
      if (v <= 0n) throw new Error(`${label} must be greater than zero.`);
      return v;
    }
  }
  throw new Error(`${label} is malformed (${String(raw)}).`);
}

export function parseStrictNonNegativeBigInt(raw: unknown, label: string): bigint {
  if (typeof raw === "bigint") {
    if (raw < 0n) throw new Error(`${label} cannot be negative.`);
    return raw;
  }
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || !Number.isSafeInteger(raw) || raw < 0) {
      throw new Error(`${label} must be a non-negative safe integer.`);
    }
    return BigInt(raw);
  }
  if (typeof raw === "string") {
    const clean = raw.trim();
    if (!clean) throw new Error(`${label} is missing.`);
    if (/^\d+$/.test(clean) || /^0x[0-9a-fA-F]+$/.test(clean)) {
      const v = BigInt(clean);
      if (v < 0n) throw new Error(`${label} cannot be negative.`);
      return v;
    }
  }
  throw new Error(`${label} is malformed (${String(raw)}).`);
}

export function parseAndValidateFeeCapOverride(
  chainId: number,
  input: {
    maxFeePerGasWei: string | bigint;
    maxPriorityFeePerGasWei: string | bigint;
    maxTotalFeeWei: string | bigint;
    updatedAt?: number;
  }
): EvmChainFeeCapOverride {
  const baseCap = DEFAULT_EVM_FEE_CAPS[chainId];
  if (!baseCap) {
    throw new Error(`Unsupported EVM chain ${chainId}: cannot set fee cap override.`);
  }
  const maxFeePerGas = parseStrictPositiveBigInt(input.maxFeePerGasWei, "maxFeePerGasWei");
  const maxPriority = parseStrictNonNegativeBigInt(
    input.maxPriorityFeePerGasWei,
    "maxPriorityFeePerGasWei"
  );
  const maxTotal = parseStrictPositiveBigInt(input.maxTotalFeeWei, "maxTotalFeeWei");
  if (maxPriority > maxFeePerGas) {
    throw new Error("Override maxPriorityFeePerGas cannot exceed maxFeePerGas.");
  }
  if (maxFeePerGas > MAX_OVERRIDE_FEE_PER_GAS_WEI) {
    throw new Error(
      `Override maxFeePerGas exceeds absolute safety ceiling (${(MAX_OVERRIDE_FEE_PER_GAS_WEI / GWEI).toString()} gwei).`
    );
  }
  if (maxTotal > MAX_OVERRIDE_TOTAL_FEE_WEI) {
    throw new Error(
      `Override maxTotalFee exceeds absolute safety ceiling (${(MAX_OVERRIDE_TOTAL_FEE_WEI / ETH).toString()} ${baseCap.symbol}).`
    );
  }
  return {
    chainId,
    maxFeePerGasWei: maxFeePerGas.toString(),
    maxPriorityFeePerGasWei: maxPriority.toString(),
    maxTotalFeeWei: maxTotal.toString(),
    updatedAt: typeof input.updatedAt === "number" && Number.isFinite(input.updatedAt) ? input.updatedAt : Date.now(),
  };
}

export function getEffectiveEvmFeeCap(
  chainId: number,
  overrides?: Record<number, EvmChainFeeCapOverride> | null,
  allowOverride = true
): { cap: EvmChainFeeCap | null; overrideUsed: boolean } {
  const base = DEFAULT_EVM_FEE_CAPS[chainId];
  if (!base) return { cap: null, overrideUsed: false };
  if (!allowOverride) return { cap: base, overrideUsed: false };
  const map = overrides ?? activeVaultOverrides;
  const ov = map?.[chainId];
  if (!ov) return { cap: base, overrideUsed: false };
  try {
    const valid = parseAndValidateFeeCapOverride(chainId, ov);
    return {
      cap: {
        ...base,
        maxFeePerGasWei: BigInt(valid.maxFeePerGasWei),
        maxPriorityFeePerGasWei: BigInt(valid.maxPriorityFeePerGasWei),
        maxTotalFeeWei: BigInt(valid.maxTotalFeeWei),
      },
      overrideUsed: true,
    };
  } catch {
    return { cap: base, overrideUsed: false };
  }
}

export function formatGwei(wei: bigint): string {
  const whole = wei / GWEI;
  const frac = (wei % GWEI).toString().padStart(9, "0").slice(0, 3).replace(/0+$/, "");
  return frac ? `${whole}.${frac} gwei` : `${whole} gwei`;
}

export function formatNativeWei(wei: bigint, symbol: string): string {
  const whole = wei / ETH;
  const frac = (wei % ETH).toString().padStart(18, "0").slice(0, 6).replace(/0+$/, "");
  if (whole === 0n && !frac && wei > 0n) {
    return `<0.000001 ${symbol}`;
  }
  return frac ? `${whole}.${frac} ${symbol}` : `${whole} ${symbol}`;
}

/**
 * Validates EVM transaction fee parameters against per-chain and per-tx-type hard caps.
 * NEVER silently clamps above-cap values — always returns `ok: false` with explicit `violations`.
 */
export function validateEvmFeeParams(args: {
  chainId: number;
  txType: EvmTxCategory;
  gas: bigint;
  feeType: "eip1559" | "legacy";
  maxFeePerGas?: bigint;
  maxPriorityFeePerGas?: bigint;
  gasPrice?: bigint;
  estimatedFeePerGas?: bigint;
  l1DataFeeWei?: bigint;
  l1DataFeeNote?: string;
  transferValueWei?: bigint;
  overrides?: Record<number, EvmChainFeeCapOverride> | null;
  allowOverride?: boolean;
}): EvmFeeCheckResult {
  const violations: string[] = [];
  const warnings: string[] = [];
  const maxGasLimit = EVM_GAS_LIMIT_CAPS[args.txType] ?? EVM_GAS_LIMIT_CAPS.wc_contract_call;

  const { cap, overrideUsed } = getEffectiveEvmFeeCap(
    args.chainId,
    args.overrides,
    args.allowOverride ?? true
  );

  const l1DataFeeWei =
    typeof args.l1DataFeeWei === "bigint" && args.l1DataFeeWei >= 0n ? args.l1DataFeeWei : 0n;

  let gas = 0n;
  if (typeof args.gas !== "bigint" || args.gas <= 0n) {
    violations.push("Gas limit must be a positive integer.");
  } else {
    gas = args.gas;
    if (gas > maxGasLimit) {
      violations.push(
        `Gas limit ${gas.toLocaleString()} exceeds ${args.txType} ceiling (${maxGasLimit.toLocaleString()}).`
      );
    }
  }

  let effectiveMaxFeePerGas = 0n;
  let effectivePriority = 0n;

  if (args.feeType === "eip1559") {
    if (typeof args.maxFeePerGas !== "bigint" || args.maxFeePerGas <= 0n) {
      violations.push("EIP-1559 maxFeePerGas must be positive.");
    } else {
      effectiveMaxFeePerGas = args.maxFeePerGas;
    }
    if (typeof args.maxPriorityFeePerGas !== "bigint" || args.maxPriorityFeePerGas < 0n) {
      violations.push("EIP-1559 maxPriorityFeePerGas must be non-negative.");
    } else {
      effectivePriority = args.maxPriorityFeePerGas;
    }
    if (effectiveMaxFeePerGas > 0n && effectivePriority > effectiveMaxFeePerGas) {
      violations.push(
        `maxPriorityFeePerGas (${formatGwei(effectivePriority)}) exceeds maxFeePerGas (${formatGwei(effectiveMaxFeePerGas)}).`
      );
    }
  } else {
    const gp = args.gasPrice ?? args.maxFeePerGas;
    if (typeof gp !== "bigint" || gp <= 0n) {
      violations.push("Legacy gasPrice must be positive.");
    } else {
      effectiveMaxFeePerGas = gp;
      effectivePriority = 0n;
    }
  }

  const estPerGas =
    typeof args.estimatedFeePerGas === "bigint" && args.estimatedFeePerGas > 0n
      ? args.estimatedFeePerGas > effectiveMaxFeePerGas && effectiveMaxFeePerGas > 0n
        ? effectiveMaxFeePerGas
        : args.estimatedFeePerGas
      : effectiveMaxFeePerGas;

  const executionMaxFeeWei = gas > 0n && effectiveMaxFeePerGas > 0n ? gas * effectiveMaxFeePerGas : 0n;
  const maxFeeWei = executionMaxFeeWei + l1DataFeeWei;
  const estimatedFeeWei = (gas > 0n && estPerGas > 0n ? gas * estPerGas : 0n) + l1DataFeeWei;

  if (!cap) {
    violations.push(
      `Unsupported EVM chainId ${args.chainId}: no fee cap policy is defined (fail-closed).`
    );
  } else {
    if (effectiveMaxFeePerGas > cap.maxFeePerGasWei) {
      violations.push(
        `Max gas price (${formatGwei(effectiveMaxFeePerGas)}) exceeds ${cap.chainName} safety cap (${formatGwei(cap.maxFeePerGasWei)}).`
      );
    }
    if (args.feeType === "eip1559" && effectivePriority > cap.maxPriorityFeePerGasWei) {
      violations.push(
        `Priority fee (${formatGwei(effectivePriority)}) exceeds ${cap.chainName} safety cap (${formatGwei(cap.maxPriorityFeePerGasWei)}).`
      );
    }
    if (maxFeeWei > cap.maxTotalFeeWei) {
      violations.push(
        `Max network fee (${formatNativeWei(maxFeeWei, cap.symbol)}) exceeds ${cap.chainName} safety cap (${formatNativeWei(cap.maxTotalFeeWei, cap.symbol)}).`
      );
    }
    if (
      typeof args.transferValueWei === "bigint" &&
      args.transferValueWei > 0n &&
      maxFeeWei * 10n > args.transferValueWei
    ) {
      const pct = Number((maxFeeWei * 10_000n) / args.transferValueWei) / 100;
      warnings.push(
        `High fee warning: max network fee (${formatNativeWei(maxFeeWei, cap.symbol)}) is ${pct.toFixed(1)}% of the transfer value (>10%).`
      );
    }
  }

  return {
    ok: violations.length === 0,
    chainId: args.chainId,
    txType: args.txType,
    gas,
    maxGasLimit,
    feeType: args.feeType,
    maxFeePerGas: effectiveMaxFeePerGas,
    maxPriorityFeePerGas: effectivePriority,
    estimatedFeeWei,
    maxFeeWei,
    l1DataFeeWei,
    l1DataFeeNote: args.l1DataFeeNote,
    cap,
    overrideUsed,
    violations,
    warnings,
  };
}

/**
 * Mandatory pre-sign invariant verifier invoked directly inside `signEvmTransaction`.
 * Throws if ANY fee confirmation, gas cap, chain cap, or EIP-1559 invariant is violated.
 */
export function assertEvmTxFeeAllowed(
  tx: {
    chainId: number;
    nonce: number;
    gas: bigint;
    value?: bigint;
    maxFeePerGas?: bigint;
    maxPriorityFeePerGas?: bigint;
    gasPrice?: bigint;
    l1DataFeeWei?: bigint;
  },
  feeConfirmation: EvmFeeConfirmation | undefined | null,
  overrides?: Record<number, EvmChainFeeCapOverride> | null
): EvmFeeCheckResult {
  if (!feeConfirmation || typeof feeConfirmation !== "object") {
    throw new Error(
      "Security block: signEvmTransaction requires a pre-sign feeConfirmation object (blind fee signing disallowed)."
    );
  }
  if (!Number.isSafeInteger(tx.chainId) || tx.chainId <= 0) {
    throw new Error(`Security block: invalid EVM chainId (${String(tx.chainId)}).`);
  }
  if (!Number.isSafeInteger(tx.nonce) || tx.nonce < 0) {
    throw new Error(`Security block: invalid EVM nonce (${String(tx.nonce)}).`);
  }
  if (tx.value !== undefined && (typeof tx.value !== "bigint" || tx.value < 0n)) {
    throw new Error("Security block: EVM transaction value must be a non-negative bigint.");
  }
  if (feeConfirmation.chainId !== tx.chainId) {
    throw new Error(
      `Security block: feeConfirmation chainId (${feeConfirmation.chainId}) does not match transaction chainId (${tx.chainId}).`
    );
  }
  if (
    typeof feeConfirmation.confirmedMaxFeeWei !== "bigint" ||
    feeConfirmation.confirmedMaxFeeWei <= 0n
  ) {
    throw new Error("Security block: feeConfirmation.confirmedMaxFeeWei must be a positive bigint.");
  }
  if (
    typeof feeConfirmation.confirmedAtMs !== "number" ||
    !Number.isFinite(feeConfirmation.confirmedAtMs)
  ) {
    throw new Error("Security block: feeConfirmation.confirmedAtMs is invalid.");
  }
  const ageMs = Date.now() - feeConfirmation.confirmedAtMs;
  if (ageMs > MAX_FEE_CONFIRMATION_AGE_MS || ageMs < -60_000) {
    throw new Error(
      "Security block: EVM fee confirmation expired (>5 minutes old). Refresh network fees and confirm again."
    );
  }

  const isEip1559 = tx.maxFeePerGas !== undefined;
  const txType: EvmTxCategory = feeConfirmation.txType ?? "wc_contract_call";

  const check = validateEvmFeeParams({
    chainId: tx.chainId,
    txType,
    gas: tx.gas,
    feeType: isEip1559 ? "eip1559" : "legacy",
    maxFeePerGas: tx.maxFeePerGas,
    maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
    gasPrice: tx.gasPrice,
    l1DataFeeWei: tx.l1DataFeeWei,
    overrides,
    allowOverride: feeConfirmation.overrideAllowed ?? true,
  });

  if (!check.ok) {
    throw new Error(`Security block (EVM fee policy): ${check.violations.join(" ")}`);
  }

  if (check.maxFeeWei > feeConfirmation.confirmedMaxFeeWei) {
    const sym = check.cap?.symbol ?? "ETH";
    throw new Error(
      `Security block: refetched EVM max fee (${formatNativeWei(check.maxFeeWei, sym)}) exceeds user-confirmed maximum (${formatNativeWei(feeConfirmation.confirmedMaxFeeWei, sym)}). Review updated fees and re-confirm.`
    );
  }

  return check;
}
