import type { DerivedWalletAccount } from "../crypto/bip";
import type { WcActiveSession } from "./walletConnect";

export type RequestedAccountResolution =
  | { ok: true; account: DerivedWalletAccount }
  | { ok: false; error: string };

/**
 * Resolves an explicit account reference supplied by an MCP tool (`account`, `account_id`,
 * `from_account`, or `?account=...`) against the unlocked vault's derived accounts.
 *
 * Matches (in priority order):
 * 1. Exact account `id` (e.g. `acc_0`)
 * 2. Case-insensitive Fortitude `fort1...` address
 * 3. Case-insensitive EVM `0x...` address
 * 4. Case-insensitive trimmed account `label` (only if unique)
 *
 * Fails closed if the requested account cannot be matched so Honeypot never silently
 * substitutes a different wallet account when MCP explicitly requested one.
 */
export function resolveRequestedAccount(
  accounts: DerivedWalletAccount[],
  requestedRef: string
): RequestedAccountResolution {
  const clean = requestedRef.trim();
  if (!clean) {
    return { ok: false, error: "Requested account reference is empty." };
  }
  const lower = clean.toLowerCase();

  const byId = accounts.find((a) => a.id === clean || a.id.toLowerCase() === lower);
  if (byId) return { ok: true, account: byId };

  const byFort = accounts.find(
    (a) => a.fortitude?.address && a.fortitude.address.toLowerCase() === lower
  );
  if (byFort) return { ok: true, account: byFort };

  const byEvm = accounts.find(
    (a) => a.evmAddress && a.evmAddress.toLowerCase() === lower
  );
  if (byEvm) return { ok: true, account: byEvm };

  const byLabel = accounts.filter((a) => a.label.trim().toLowerCase() === lower);
  if (byLabel.length === 1) {
    return { ok: true, account: byLabel[0] };
  }
  if (byLabel.length > 1) {
    return {
      ok: false,
      error: `Requested account label "${clean}" matches multiple accounts in this vault. Ask MCP to specify the account ID or address instead.`,
    };
  }

  return {
    ok: false,
    error: `Requested account "${clean}" was not found in this Honeypot vault.`,
  };
}

export interface WcSessionAccountMatch {
  account: DerivedWalletAccount;
  isDifferentFromActive: boolean;
}

/**
 * Resolves which vault account is authorized to handle a WalletConnect request for
 * `(session, chainId)` WITHOUT requiring that account to be Honeypot's globally selected
 * active account.
 *
 * Prefers `activeAccount` if it is explicitly authorized in `session.accounts` for `chainId`;
 * otherwise locates the vault account whose CAIP-10 address matches `session.accounts`.
 */
export function resolveWcSessionAccount(
  session: Pick<WcActiveSession, "accounts"> | null | undefined,
  chainId: string,
  accounts: DerivedWalletAccount[],
  activeAccount: DerivedWalletAccount | null
): WcSessionAccountMatch | null {
  if (!session || accounts.length === 0) return null;

  const prefix = `${chainId.toLowerCase()}:`;
  const authorizedAddrs = new Set(
    session.accounts
      .map((entry) => entry.toLowerCase())
      .filter((entry) => entry.startsWith(prefix))
      .map((entry) => entry.slice(prefix.length))
  );

  // If chainId had no exact prefix match (e.g. wallet_switchEthereumChain across eip155),
  // fall back to matching any authorized address in the same namespace.
  const namespace = chainId.split(":")[0]?.toLowerCase() || "";
  if (authorizedAddrs.size === 0 && namespace) {
    for (const entry of session.accounts) {
      const lower = entry.toLowerCase();
      if (lower.startsWith(`${namespace}:`)) {
        const parts = lower.split(":");
        if (parts.length >= 3 && parts[2]) authorizedAddrs.add(parts.slice(2).join(":"));
      }
    }
  }

  if (authorizedAddrs.size === 0) return null;

  const matchesAccount = (acct: DerivedWalletAccount): boolean => {
    if (namespace === "fortitude") {
      return Boolean(
        acct.fortitude?.address && authorizedAddrs.has(acct.fortitude.address.toLowerCase())
      );
    }
    if (namespace === "eip155") {
      return Boolean(acct.evmAddress && authorizedAddrs.has(acct.evmAddress.toLowerCase()));
    }
    return Boolean(
      (acct.fortitude?.address && authorizedAddrs.has(acct.fortitude.address.toLowerCase())) ||
        (acct.evmAddress && authorizedAddrs.has(acct.evmAddress.toLowerCase()))
    );
  };

  if (activeAccount && matchesAccount(activeAccount)) {
    return { account: activeAccount, isDifferentFromActive: false };
  }

  const found = accounts.find(matchesAccount);
  if (!found) return null;
  return {
    account: found,
    isDifferentFromActive: !activeAccount || found.id !== activeAccount.id,
  };
}

/**
 * Returns unique human-readable labels for the vault account(s) connected to a WalletConnect session.
 */
export function describeSessionAccounts(
  session: Pick<WcActiveSession, "accounts">,
  accounts: DerivedWalletAccount[]
): string[] {
  const addrSet = new Set(
    session.accounts
      .map((entry) => {
        const parts = entry.split(":");
        return parts.length >= 3 ? parts.slice(2).join(":").toLowerCase() : "";
      })
      .filter(Boolean)
  );
  const labels: string[] = [];
  for (const acct of accounts) {
    const matched =
      (acct.fortitude?.address && addrSet.has(acct.fortitude.address.toLowerCase())) ||
      (acct.evmAddress && addrSet.has(acct.evmAddress.toLowerCase()));
    if (matched && !labels.includes(acct.label)) {
      labels.push(acct.label);
    }
  }
  return labels;
}

export function shortAddressPreview(addr?: string): string {
  if (!addr) return "";
  if (addr.length <= 16) return addr;
  return `${addr.slice(0, 10)}…${addr.slice(-4)}`;
}

/**
 * Formats a concise, unambiguous dropdown option label for account pickers.
 */
export function formatAccountOptionLabel(
  acct: DerivedWalletAccount,
  activeAccountId?: string | null,
  mode: "all" | "fortitude" | "evm" = "all"
): string {
  const currentTag = activeAccountId && acct.id === activeAccountId ? " (Current)" : "";
  if (mode === "fortitude") {
    const fort = acct.fortitude ? shortAddressPreview(acct.fortitude.address) : "EVM-only";
    return `${acct.label}${currentTag} (${fort})`;
  }
  if (mode === "evm") {
    const evm = acct.evmAddress ? shortAddressPreview(acct.evmAddress) : "Fortitude-only";
    return `${acct.label}${currentTag} (${evm})`;
  }
  const parts: string[] = [];
  if (acct.fortitude) parts.push(shortAddressPreview(acct.fortitude.address));
  if (acct.evmAddress) parts.push(shortAddressPreview(acct.evmAddress));
  return parts.length > 0
    ? `${acct.label}${currentTag} · ${parts.join(" / ")}`
    : `${acct.label}${currentTag}`;
}
