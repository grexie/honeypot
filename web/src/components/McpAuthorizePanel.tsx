import React, { useEffect, useMemo, useState } from "react";
import { Fingerprint, Lock, ShieldCheck } from "lucide-react";
import type { DerivedWalletAccount } from "../crypto/bip";
import { sanitizePublicP256Jwk } from "../crypto/contactCrypto";
import { getFortShieldedAddressString } from "../crypto/fortitude";
import type { VaultPayload } from "../crypto/passkey";
import type { NetworkConfig } from "../services/networks";

export interface McpAuthorizePanelProps {
  unlocked: boolean;
  vaultId: string;
  authToken: string;
  payload: VaultPayload | null;
  activeAccount: DerivedWalletAccount | null;
  derivedAccounts: DerivedWalletAccount[];
  activeNetwork: NetworkConfig;
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onMcpLinked?: (sharedAccountIds: string[]) => Promise<void>;
  onLock: () => void;
  children?: React.ReactNode;
}

export async function buildPublicMcpProfile(params: {
  payload: VaultPayload;
  activeAccount: DerivedWalletAccount | null;
  derivedAccounts: DerivedWalletAccount[];
  activeNetwork: NetworkConfig;
  /** Explicit per-account opt-in IDs (`PRIVACY-004`). Defaults strictly to `[activeAccount.id]` only. */
  sharedAccountIds?: string[];
}) {
  const defaultId = params.activeAccount?.id ?? params.payload.activeAccountId;
  const optedInSet = new Set(
    params.sharedAccountIds && params.sharedAccountIds.length > 0
      ? params.sharedAccountIds
      : params.payload.mcpSharedAccountIds && params.payload.mcpSharedAccountIds.length > 0
        ? params.payload.mcpSharedAccountIds
        : defaultId
          ? [defaultId]
          : []
  );
  const filteredAccounts = params.derivedAccounts.filter((a) => optedInSet.has(a.id));
  const accountsToShare =
    filteredAccounts.length > 0
      ? filteredAccounts
      : params.activeAccount
        ? [params.activeAccount]
        : params.derivedAccounts.slice(0, 1);

  const accounts = await Promise.all(
    accountsToShare.map(async (a) => {
      let shieldedAddress: string | undefined;
      if (a.fortitude) {
        try {
          shieldedAddress = await getFortShieldedAddressString(a.fortitude);
        } catch {
          shieldedAddress = undefined;
        }
      }
      return {
        id: a.id,
        label: a.label,
        source: a.source,
        fortitudeAddress: a.fortitude?.address,
        shieldedAddress,
        evmAddress: a.evmAddress,
      };
    })
  );
  const activeEntry =
    accounts.find((a) => a.id === params.activeAccount?.id) ?? accounts[0] ?? null;

  let inboxPubKeyJwk: JsonWebKey | undefined;
  if (params.payload.mcpShareContacts && params.payload.contactInboxKey?.publicJwk) {
    try {
      inboxPubKeyJwk = sanitizePublicP256Jwk(params.payload.contactInboxKey.publicJwk);
    } catch {
      inboxPubKeyJwk = undefined;
    }
  }

  const contacts = params.payload.mcpShareContacts
    ? (params.payload.contacts ?? []).map((c) => ({
        id: c.id,
        name: c.name,
        ...(c.email ? { email: c.email } : {}),
        ...(c.evmAddress ? { evmAddress: c.evmAddress } : {}),
        ...(c.fortitudeForts3 ? { fortitudeForts3: c.fortitudeForts3 } : {}),
        fortitudeTags: (c.fortitudeTags ?? []).map((t) => ({
          chainId: t.chainId,
          contract: t.contract,
          ...(t.symbol ? { symbol: t.symbol } : {}),
          ...(t.label ? { label: t.label } : {}),
          tag40: t.tag40,
        })),
        status: c.status ?? "active",
      }))
    : undefined;

  return {
    activeAccountId: params.payload.activeAccountId,
    activeChainKey: params.activeNetwork.key,
    activeChainId: params.activeNetwork.chainId,
    activeAccount: activeEntry,
    accounts,
    ...(contacts !== undefined ? { contacts } : {}),
    ...(inboxPubKeyJwk ? { inboxPubKeyJwk } : {}),
    customTokens: (params.payload.customTokens ?? []).map((t) => ({
      chainKey: t.chainKey,
      address: t.address,
      symbol: t.symbol,
      name: t.name,
      decimals: t.decimals,
      kind: t.kind,
    })),
    updatedAt: Date.now(),
  };
}

export const McpAuthorizePanel: React.FC<McpAuthorizePanelProps> = ({
  unlocked,
  vaultId,
  authToken,
  payload,
  activeAccount,
  derivedAccounts,
  activeNetwork,
  onAuthorizeAction,
  onMcpLinked,
  onLock,
  children,
}) => {
  const qs = useMemo(() => new URLSearchParams(window.location.search), []);
  const clientId = qs.get("client_id") || "";
  const redirectUri = qs.get("redirect_uri") || "";
  const state = qs.get("state") || "";
  const codeChallenge = qs.get("code_challenge") || "";
  const codeChallengeMethod = qs.get("code_challenge_method") || "S256";
  const requestedScopeTokens = useMemo(() => {
    const raw = (
      qs.get("scope") ||
      "accounts:read actions:send actions:contract actions:deploy actions:requests actions:link"
    ).trim();
    return new Set(raw.split(/\s+/).filter(Boolean));
  }, [qs]);

  const noExplicitScope = !qs.get("scope") || requestedScopeTokens.has("actions:link");
  const [grantSend, setGrantSend] = useState(
    () => noExplicitScope || requestedScopeTokens.has("actions:send")
  );
  const [grantContract, setGrantContract] = useState(
    () => noExplicitScope || requestedScopeTokens.has("actions:contract")
  );
  const [grantDeploy, setGrantDeploy] = useState(
    () => noExplicitScope || requestedScopeTokens.has("actions:deploy")
  );
  const [grantRequests, setGrantRequests] = useState(
    () => noExplicitScope || requestedScopeTokens.has("actions:requests")
  );
  const allActionScopesChecked = grantSend && grantContract && grantDeploy && grantRequests;
  const [sharedAccountIds, setSharedAccountIds] = useState<string[]>(() => {
    const activeId = activeAccount?.id ?? payload?.activeAccountId;
    return activeId ? [activeId] : [];
  });
  useEffect(() => {
    const activeId = activeAccount?.id ?? payload?.activeAccountId;
    if (activeId && sharedAccountIds.length === 0) {
      setSharedAccountIds([activeId]);
    }
  }, [activeAccount?.id, payload?.activeAccountId, sharedAccountIds.length]);

  const [clientName, setClientName] = useState("MCP Client");
  const [clientLookup, setClientLookup] = useState<"loading" | "found" | "not_found">(
    clientId ? "loading" : "not_found"
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!clientId) {
      setClientLookup("not_found");
      return;
    }
    let cancelled = false;
    setClientLookup("loading");
    fetch(`/api/oauth/client/${encodeURIComponent(clientId)}`)
      .then((r) => (r.ok ? r.json() : { found: false }))
      .then((d) => {
        if (cancelled) return;
        if (d?.found === true) {
          setClientName(d.client_name || clientId);
          setClientLookup("found");
        } else {
          setClientLookup("not_found");
        }
      })
      .catch(() => {
        if (!cancelled) setClientLookup("not_found");
      });
    return () => {
      cancelled = true;
    };
  }, [clientId]);

  if (!unlocked || !payload) {
    return <>{children}</>;
  }

  const missingParams = !clientId || !redirectUri || !codeChallenge;
  const unregisteredClient = !missingParams && clientLookup === "not_found";

  const handleApprove = async () => {
    if (clientLookup !== "found") {
      setError("Unregistered or unknown OAuth client — authorization blocked.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const grantedTokens = ["accounts:read"];
      if (grantSend) grantedTokens.push("actions:send");
      if (grantContract) grantedTokens.push("actions:contract");
      if (grantDeploy) grantedTokens.push("actions:deploy");
      if (grantRequests) grantedTokens.push("actions:requests");
      if (grantSend && grantContract && grantDeploy && grantRequests) {
        grantedTokens.push("actions:link");
      }
      const grantedScope = grantedTokens.join(" ");
      const finalSharedIds =
        sharedAccountIds.length > 0
          ? sharedAccountIds
          : activeAccount?.id
            ? [activeAccount.id]
            : [];
      await onAuthorizeAction(
        `Authorize MCP client "${clientName}" (${grantedScope}, ${finalSharedIds.length} account(s))`
      );
      const publicProfile = await buildPublicMcpProfile({
        payload,
        activeAccount,
        derivedAccounts,
        activeNetwork,
        sharedAccountIds: finalSharedIds,
      });
      const res = await fetch("/oauth/approve", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({
          vaultId,
          authToken,
          client_id: clientId,
          redirect_uri: redirectUri,
          state,
          code_challenge: codeChallenge,
          code_challenge_method: codeChallengeMethod,
          scope: grantedScope,
          publicProfile,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.redirect_to) {
        throw new Error(data?.error || `OAuth approval failed (HTTP ${res.status})`);
      }
      // Persist MCP opt-in strictly inside THIS vault's encrypted payload (`WALLET-015`, `PRIVACY-004`)
      if (onMcpLinked) {
        await onMcpLinked(finalSharedIds);
      }
      window.location.assign(data.redirect_to);
    } catch (err: any) {
      setError(err?.message || "MCP authorization failed.");
      setBusy(false);
    }
  };

  return (
    <div className="hp-shell">
      <header className="hp-site-header">
        <div className="hp-site-header-inner">
          <div className="hp-header-left">
            <a className="hp-brand" href="/">
              <img src="/logo.png" alt="Honeypot" />
              <span className="hp-brand-name">Honeypot</span>
            </a>
          </div>
          <div className="hp-header-right">
            <button className="hp-icon-btn" title="Lock Honeypot" onClick={onLock}>
              <Lock size={15} />
            </button>
          </div>
        </div>
      </header>

      <main className="hp-main">
        <div className="hp-wallet-card ph-no-capture" data-pii="true" style={{ padding: 22 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 14 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 700, fontSize: "1.05rem" }}>
              <ShieldCheck size={18} color="#9340ff" />
              Connect {clientName} to Honeypot MCP
            </div>
            <span className="hp-badge green">Zero Keys Shared</span>
          </div>

          {error && <div className="hp-alert error" style={{ marginBottom: 12 }}>{error}</div>}

          {missingParams ? (
            <div className="hp-alert error">
              Missing OAuth <code>client_id</code>, <code>redirect_uri</code>, or PKCE{" "}
              <code>code_challenge</code>. Launch authentication from a registered MCP client.
            </div>
          ) : unregisteredClient ? (
            <div className="hp-alert error">
              <strong>Unregistered OAuth Client:</strong> Client ID <code>{clientId}</code> is not
              registered with Honeypot. Authorization is blocked to prevent unauthorized redirects.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="hp-alert">
                <strong>Privacy-Minimized Public Account Sync.</strong>{" "}
                By default only your active account&apos;s public label and addresses are shared
                with <strong>{clientName}</strong> ({sharedAccountIds.length} of{" "}
                {derivedAccounts.length} accounts selected). Private keys, viewing keys, and spend
                keys <strong>never</strong> leave Honeypot; every destructive action redirects back
                to Honeypot for your Passkey confirmation.
              </div>

              <div className="hp-card-box" style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <div className="hp-row">
                  <div style={{ fontWeight: 650, fontSize: "0.84rem" }}>Requested OAuth Scopes</div>
                  <button
                    type="button"
                    className="hp-btn-secondary"
                    style={{ width: "auto", padding: "3px 8px", fontSize: "0.7rem" }}
                    onClick={() => {
                      const next = !allActionScopesChecked;
                      setGrantSend(next);
                      setGrantContract(next);
                      setGrantDeploy(next);
                      setGrantRequests(next);
                    }}
                  >
                    {allActionScopesChecked ? "Read-Only" : "Select All"}
                  </button>
                </div>
                <label style={{ display: "flex", alignItems: "flex-start", gap: 6, fontSize: "0.79rem" }}>
                  <input type="checkbox" checked readOnly style={{ marginTop: 2 }} />
                  <span>
                    <code>accounts:read</code> — Read approved public account labels, addresses (
                    <code>fort1…</code>, <code>forts3:…</code>, <code>0x…</code>) &amp; opt-in contacts
                  </span>
                </label>
                <label style={{ display: "flex", alignItems: "flex-start", gap: 6, fontSize: "0.79rem", cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={grantSend}
                    onChange={(e) => setGrantSend(e.target.checked)}
                    style={{ marginTop: 2 }}
                  />
                  <span>
                    <code>actions:send</code> — Prepare Passkey-gated transfer / send links (FORT &amp; EVM tokens)
                  </span>
                </label>
                <label style={{ display: "flex", alignItems: "flex-start", gap: 6, fontSize: "0.79rem", cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={grantContract}
                    onChange={(e) => setGrantContract(e.target.checked)}
                    style={{ marginTop: 2 }}
                  />
                  <span>
                    <code>actions:contract</code> — Prepare Passkey-gated contract calls, scoped permits &amp; shielded L2 actions
                  </span>
                </label>
                <label style={{ display: "flex", alignItems: "flex-start", gap: 6, fontSize: "0.79rem", cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={grantDeploy}
                    onChange={(e) => setGrantDeploy(e.target.checked)}
                    style={{ marginTop: 2 }}
                  />
                  <span>
                    <code>actions:deploy</code> — Prepare Passkey-gated contract creation / deployment links
                  </span>
                </label>
                <label style={{ display: "flex", alignItems: "flex-start", gap: 6, fontSize: "0.79rem", cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={grantRequests}
                    onChange={(e) => setGrantRequests(e.target.checked)}
                    style={{ marginTop: 2 }}
                  />
                  <span>
                    <code>actions:requests</code> — Prepare Passkey-gated address book requests, Tag40 &amp; shielded balance consent links
                  </span>
                </label>
                <div style={{ fontWeight: 650, fontSize: "0.82rem", marginTop: 6 }}>
                  Accounts to Share (Active Only by Default)
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 4, maxHeight: 140, overflowY: "auto" }}>
                  {derivedAccounts.map((acc) => {
                    const checked = sharedAccountIds.includes(acc.id);
                    const isActive = acc.id === activeAccount?.id;
                    return (
                      <label
                        key={acc.id}
                        style={{ display: "flex", alignItems: "center", gap: 6, fontSize: "0.78rem", cursor: "pointer" }}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) => {
                            if (e.target.checked) {
                              setSharedAccountIds((prev) =>
                                prev.includes(acc.id) ? prev : [...prev, acc.id]
                              );
                            } else if (sharedAccountIds.length > 1) {
                              setSharedAccountIds((prev) => prev.filter((x) => x !== acc.id));
                            }
                          }}
                        />
                        <span>
                          {acc.label}
                          {isActive ? " (Active)" : ""}
                        </span>
                      </label>
                    );
                  })}
                </div>
                <div className="hp-muted hp-mono" style={{ fontSize: "0.71rem", marginTop: 4, wordBreak: "break-all" }}>
                  Callback: {redirectUri}
                </div>
              </div>

              <button
                className="hp-btn-primary"
                disabled={busy || clientLookup !== "found"}
                onClick={() => void handleApprove()}
              >
                <Fingerprint size={16} />
                {busy
                  ? "Authorizing..."
                  : clientLookup === "loading"
                    ? "Verifying Registered Client..."
                    : "Confirm with Passkey & Authorize MCP"}
              </button>
            </div>
          )}
        </div>
      </main>
    </div>
  );
};
