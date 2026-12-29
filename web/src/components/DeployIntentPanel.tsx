import React, { useEffect, useMemo, useState } from "react";
import { sha3_256 } from "@noble/hashes/sha3";
import {
  AlertTriangle,
  Check,
  Copy,
  ExternalLink,
  Fingerprint,
  Lock,
  Rocket,
  ShieldCheck,
} from "lucide-react";
import { bytesToHex, hexToBytes, type DerivedWalletAccount } from "../crypto/bip";
import { formatTokenBalance } from "../crypto/evm";
import {
  buildFortShieldedContractCall,
  buildFortShieldedDeploy,
  ensureFortZkReady,
  fortShieldedCallFee,
  fortShieldedDeployFee,
} from "../crypto/fortitude";
import type { NetworkConfig } from "../services/networks";
import {
  fetchFortConsistentMerklePaths,
  getFortitudeFinalityLatest,
  getFortitudeStatus,
  getFortitudeUnspentNotes,
  selectFortNotesForSpend,
  submitFortitudeTx,
} from "../services/rpc";
import { normalizeGenesisHash, resolveLiveFortitudeIdentity } from "../services/wcGuard";

interface StagedDeployIntent {
  intent_id: string;
  status: string;
  chain_id: number;
  name: string;
  symbol?: string | null;
  description?: string | null;
  code_hash: string;
  code_size: number;
  estimated_fee_base_units: string;
  gas_limit: number;
  deploy_salt_hex?: string | null;
  init_calldata_hex?: string | null;
  creator_only_init?: boolean;
  compiled_wasm_base64?: string;
  expires_at?: string;
  tx_hash?: string | null;
  contract_address?: string | null;
  tx_url?: string | null;
  contract_url?: string | null;
}

export interface DeployIntentPanelProps {
  unlocked: boolean;
  activeAccount: DerivedWalletAccount | null;
  derivedAccounts: DerivedWalletAccount[];
  allNetworks: NetworkConfig[];
  onSelectAccount: (accountId: string) => void;
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onLock: () => void;
  onRecordActivity?: (entry: {
    chainKey: string;
    chainName: string;
    summary: string;
    amount: string;
    symbol: string;
    from: string;
    txHash?: string;
  }) => void;
  children?: React.ReactNode;
}

const ALLOWED_INTENT_SOURCES = new Set([
  "https://fortscan.grexie.com",
  "https://fortscan.grexie.dev",
  "http://127.0.0.1:18089",
  "http://localhost:8080",
]);

function resolveIntentSource(): string {
  const qs = new URLSearchParams(window.location.search);
  const raw = (qs.get("source") || "").trim().replace(/\/+$/, "");
  if (raw && ALLOWED_INTENT_SOURCES.has(raw)) return raw;
  return "https://fortscan.grexie.com";
}

function decodeBase64Bytes(b64: string): Uint8Array {
  const bin = atob(b64.trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export const DeployIntentPanel: React.FC<DeployIntentPanelProps> = ({
  unlocked,
  activeAccount,
  derivedAccounts,
  allNetworks,
  onSelectAccount,
  onAuthorizeAction,
  onLock,
  onRecordActivity,
  children,
}) => {
  const intentId = useMemo(
    () => (new URLSearchParams(window.location.search).get("intent") || "").trim(),
    []
  );
  const sourceOrigin = useMemo(() => resolveIntentSource(), []);

  const [intent, setIntent] = useState<StagedDeployIntent | null>(null);
  const [bytecode, setBytecode] = useState<Uint8Array | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [stepMsg, setStepMsg] = useState<string | null>(null);
  const [deployResult, setDeployResult] = useState<{
    txHash: string;
    contractAddress: string;
    initTxHash?: string;
  } | null>(null);
  const [initBusy, setInitBusy] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);

  const fortAccounts = useMemo(
    () => derivedAccounts.filter((a) => Boolean(a.fortitude)),
    [derivedAccounts]
  );

  useEffect(() => {
    let active = true;
    if (!intentId || !/^dep_[0-9a-fA-F]{16,48}$/.test(intentId)) {
      setError("Invalid or missing Fortscan deploy intent ID (?intent=dep_...).");
      setLoading(false);
      return;
    }
    (async () => {
      setLoading(true);
      setError(null);
      try {
        const res = await fetch(`${sourceOrigin}/api/v1/deploy-intents/${encodeURIComponent(intentId)}`, {
          headers: { accept: "application/json" },
        });
        const data = (await res.json().catch(() => ({}))) as StagedDeployIntent & { error?: string };
        if (!res.ok) {
          throw new Error(data.error || `Failed to load deploy intent (HTTP ${res.status})`);
        }
        if (!active) return;
        setIntent(data);
        if (data.status === "deployed" && data.tx_hash && data.contract_address) {
          setDeployResult({
            txHash: data.tx_hash,
            contractAddress: data.contract_address,
          });
        }
        if (data.compiled_wasm_base64) {
          const bytes = decodeBase64Bytes(data.compiled_wasm_base64);
          const computedHash = bytesToHex(sha3_256(bytes));
          if (computedHash.toLowerCase() !== data.code_hash.toLowerCase()) {
            throw new Error(
              `Bytecode integrity check failed! SHA3-256(${computedHash.slice(0, 12)}…) != expected (${data.code_hash.slice(0, 12)}…).`
            );
          }
          setBytecode(bytes);
        }
      } catch (err: any) {
        if (active) setError(err?.message || "Failed to load staged contract deployment.");
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [intentId, sourceOrigin]);

  const targetNetwork = useMemo(() => {
    if (!intent) return null;
    return (
      allNetworks.find((n) => n.kind === "fortitude" && n.chainId === intent.chain_id && !n.isComingSoon) ??
      allNetworks.find((n) => n.kind === "fortitude" && n.chainId === intent.chain_id) ??
      null
    );
  }, [allNetworks, intent]);

  const handleDeploy = async () => {
    if (!intent || !bytecode || !activeAccount?.fortitude || !targetNetwork) return;
    if (targetNetwork.isComingSoon) {
      setError("Fortitude Mainnet (Chain 4134) is coming soon — deploy on Maranaia Testnet (4314).");
      return;
    }
    setBusy(true);
    setError(null);
    setStepMsg("Waiting for Passkey confirmation...");
    try {
      await onAuthorizeAction(`Deploy contract "${intent.name}" on ${targetNetwork.name}`);
      setStepMsg("Initializing post-quantum ZK-STARK prover...");
      await ensureFortZkReady();

      setStepMsg("Scanning shielded FORT notes...");
      const [{ notes, commitments }, status, finality] = await Promise.all([
        getFortitudeUnspentNotes(targetNetwork, activeAccount.fortitude),
        getFortitudeStatus(targetNetwork),
        getFortitudeFinalityLatest(targetNetwork),
      ]);
      const identity = resolveLiveFortitudeIdentity(status, finality);
      if (!identity.ok) throw new Error(identity.error);
      if (identity.chainId !== intent.chain_id) {
        throw new Error(
          `RPC chain_id (${identity.chainId}) does not match requested chain_id (${intent.chain_id}).`
        );
      }
      if (targetNetwork.genesisHash) {
        const pinned = normalizeGenesisHash(targetNetwork.genesisHash);
        if (!pinned || pinned !== identity.genesisHash) {
          throw new Error("RPC genesis_hash mismatch with Honeypot pinned network.");
        }
      }

      const fee = fortShieldedDeployFee(bytecode.length);
      const selected = selectFortNotesForSpend(notes, fee);
      setStepMsg("Fetching Merkle note proofs...");
      const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
        targetNetwork,
        selected,
        finality,
        commitments
      );

      setStepMsg("Proving Plonky3 KoalaBear ZK-STARK anonymous deployment...");
      const { tx, contractAddress: predictedContractAddr } = buildFortShieldedDeploy({
        account: activeAccount.fortitude,
        spends,
        bytecode,
        deploySalt: intent.deploy_salt_hex || undefined,
        creatorOnlyInit: Boolean(intent.creator_only_init),
        fee,
        gasLimit: intent.gas_limit || 5_000_000,
        anchorRoot,
        chainId: identity.chainId,
        genesisHash: identity.genesisHash,
      });

      setStepMsg("Broadcasting deployment transaction...");
      const submitRes = await submitFortitudeTx(targetNetwork, tx);
      const deployedAddr =
        (submitRes as { tx_hash: string; deployed_contract?: string }).deployed_contract ||
        predictedContractAddr;
      if (!submitRes.tx_hash || !deployedAddr) {
        throw new Error("Deployment submitted, but RPC did not return tx_hash & deployed_contract.");
      }

      // Report completion back to Fortscan so the AI agent can retrieve tx_hash & contract_address!
      setStepMsg("Reporting deployment receipt to Fortscan...");
      await fetch(`${sourceOrigin}/api/v1/deploy-intents/${encodeURIComponent(intent.intent_id)}/complete`, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({
          tx_hash: submitRes.tx_hash,
          contract_address: deployedAddr,
        }),
      }).catch(() => {});

      setDeployResult({
        txHash: submitRes.tx_hash,
        contractAddress: deployedAddr,
      });
      onRecordActivity?.({
        chainKey: targetNetwork.key,
        chainName: targetNetwork.shortName,
        summary: `Deployed ${intent.name}`,
        amount: formatTokenBalance(fee, 18, 6),
        symbol: "FORT",
        from: activeAccount.fortitude.address,
        txHash: submitRes.tx_hash,
      });
    } catch (err: any) {
      setError(err?.message || "Contract deployment failed.");
    } finally {
      setBusy(false);
      setStepMsg(null);
    }
  };

  const handleRunConstructorInit = async () => {
    if (!intent?.init_calldata_hex || !deployResult || !activeAccount?.fortitude || !targetNetwork) {
      return;
    }
    setInitBusy(true);
    setError(null);
    try {
      await onAuthorizeAction(`Run constructor init on "${intent.name}"`);
      await ensureFortZkReady();
      const [{ notes, commitments }, status, finality] = await Promise.all([
        getFortitudeUnspentNotes(targetNetwork, activeAccount.fortitude),
        getFortitudeStatus(targetNetwork),
        getFortitudeFinalityLatest(targetNetwork),
      ]);
      const identity = resolveLiveFortitudeIdentity(status, finality);
      if (!identity.ok) throw new Error(identity.error);
      const gasLimit = 2_000_000;
      const fee = fortShieldedCallFee(gasLimit);
      const selected = selectFortNotesForSpend(notes, fee);
      const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
        targetNetwork,
        selected,
        finality,
        commitments
      );
      const payload = hexToBytes(intent.init_calldata_hex);
      const tx = buildFortShieldedContractCall({
        account: activeAccount.fortitude,
        spends,
        contractAddress: deployResult.contractAddress,
        payload,
        fee,
        gasLimit,
        scoped: true,
        anchorRoot,
        chainId: identity.chainId,
        genesisHash: identity.genesisHash,
      });
      const res = await submitFortitudeTx(targetNetwork, tx);
      setDeployResult((prev) => (prev ? { ...prev, initTxHash: res.tx_hash } : prev));
      await fetch(`${sourceOrigin}/api/v1/deploy-intents/${encodeURIComponent(intent.intent_id)}/complete`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          tx_hash: deployResult.txHash,
          contract_address: deployResult.contractAddress,
          init_tx_hash: res.tx_hash,
        }),
      }).catch(() => {});
    } catch (err: any) {
      setError(err?.message || "Constructor init call failed.");
    } finally {
      setInitBusy(false);
    }
  };

  const copyVal = async (key: string, val: string) => {
    await navigator.clipboard.writeText(val);
    setCopied(key);
    setTimeout(() => setCopied(null), 1800);
  };

  if (!unlocked) {
    return <>{children}</>;
  }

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
            <a className="hp-pill-btn" href="/">
              Open Wallet
            </a>
            <button className="hp-icon-btn" title="Lock Honeypot" onClick={onLock}>
              <Lock size={15} />
            </button>
          </div>
        </div>
      </header>

      <main className="hp-main">
        <div className="hp-wallet-card" style={{ padding: 22 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 14 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 700, fontSize: "1.05rem" }}>
              <Rocket size={18} color="#9340ff" />
              Authorize Contract Deployment
            </div>
            <span className="hp-badge purple">ZK-STARK Shielded</span>
          </div>

          {error && (
            <div className="hp-alert error" style={{ marginBottom: 12 }}>
              <AlertTriangle size={14} style={{ display: "inline", marginRight: 6 }} />
              {error}
            </div>
          )}

          {loading ? (
            <div className="hp-muted" style={{ padding: "28px 0", textAlign: "center" }}>
              Loading &amp; verifying staged contract bytecode...
            </div>
          ) : !intent ? (
            <div className="hp-muted" style={{ padding: "20px 0", textAlign: "center" }}>
              No staged deployment found for this link.
            </div>
          ) : deployResult ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="hp-alert success">
                <strong>
                  <ShieldCheck size={15} style={{ display: "inline", marginRight: 6 }} />
                  Contract Deployed On-Chain!
                </strong>
                <div style={{ marginTop: 4, fontSize: "0.82rem" }}>
                  Your shielded deployment transaction was broadcast and reported back to Fortscan.
                </div>
              </div>

              <div className="hp-card-box">
                <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Contract Address</div>
                <div className="hp-row" style={{ marginTop: 4, gap: 8 }}>
                  <code className="hp-mono" style={{ fontSize: "0.78rem", wordBreak: "break-all" }}>
                    {deployResult.contractAddress}
                  </code>
                  <button
                    className="hp-icon-btn"
                    onClick={() => void copyVal("addr", deployResult.contractAddress)}
                    title="Copy contract address"
                  >
                    {copied === "addr" ? <Check size={14} color="var(--success)" /> : <Copy size={14} />}
                  </button>
                </div>

                <div className="hp-muted" style={{ fontSize: "0.74rem", marginTop: 10 }}>
                  Deployment Transaction Hash
                </div>
                <div className="hp-row" style={{ marginTop: 4, gap: 8 }}>
                  <code className="hp-mono" style={{ fontSize: "0.78rem", wordBreak: "break-all" }}>
                    0x{deployResult.txHash.replace(/^0x/i, "")}
                  </code>
                  <button
                    className="hp-icon-btn"
                    onClick={() => void copyVal("tx", deployResult.txHash)}
                    title="Copy tx hash"
                  >
                    {copied === "tx" ? <Check size={14} color="var(--success)" /> : <Copy size={14} />}
                  </button>
                </div>
              </div>

              {intent.init_calldata_hex && !deployResult.initTxHash && (
                <button
                  className="hp-btn-secondary"
                  disabled={initBusy}
                  onClick={() => void handleRunConstructorInit()}
                >
                  <Fingerprint size={15} />
                  {initBusy ? "Running Constructor Init..." : "Run Creator Constructor Init (0x00000000)"}
                </button>
              )}

              {deployResult.initTxHash && (
                <div className="hp-alert success" style={{ fontSize: "0.8rem" }}>
                  Constructor <code>init</code> confirmed! Tx:{" "}
                  <a
                    href={`${sourceOrigin}/tx/${deployResult.initTxHash.replace(/^0x/i, "")}`}
                    target="_blank"
                    rel="noreferrer"
                    style={{ textDecoration: "underline" }}
                  >
                    {deployResult.initTxHash.slice(0, 14)}…
                  </a>
                </div>
              )}

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                <a
                  className="hp-btn-primary"
                  href={`${sourceOrigin}/tx/${deployResult.txHash.replace(/^0x/i, "")}`}
                  target="_blank"
                  rel="noreferrer"
                  style={{ textDecoration: "none" }}
                >
                  View Transaction <ExternalLink size={14} />
                </a>
                <a
                  className="hp-btn-secondary"
                  href={`${sourceOrigin}/contract/${deployResult.contractAddress}`}
                  target="_blank"
                  rel="noreferrer"
                  style={{ textDecoration: "none" }}
                >
                  View Contract <ExternalLink size={14} />
                </a>
              </div>
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="hp-alert">
                Review this contract deployment requested via link. Your private keys stay inside
                Honeypot and gas is paid anonymously from your shielded FORT notes.
              </div>

              <div className="hp-card-box" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <div className="hp-row">
                  <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Contract</span>
                  <span style={{ fontWeight: 700 }}>
                    {intent.name}
                    {intent.symbol ? ` (${intent.symbol})` : ""}
                  </span>
                </div>
                {intent.description && (
                  <div className="hp-muted" style={{ fontSize: "0.8rem" }}>{intent.description}</div>
                )}
                <div className="hp-row">
                  <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Network</span>
                  <span className="hp-mono" style={{ fontSize: "0.82rem" }}>
                    {targetNetwork ? `${targetNetwork.name} (${intent.chain_id})` : `Chain ${intent.chain_id}`}
                  </span>
                </div>
                <div className="hp-row">
                  <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Bytecode Size</span>
                  <span className="hp-mono" style={{ fontSize: "0.82rem" }}>
                    {intent.code_size.toLocaleString()} bytes
                  </span>
                </div>
                <div className="hp-row">
                  <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Estimated Deploy Fee</span>
                  <span className="hp-mono" style={{ fontSize: "0.82rem" }}>
                    {formatTokenBalance(BigInt(intent.estimated_fee_base_units || "0"), 18, 6)} FORT
                  </span>
                </div>
                <div>
                  <div className="hp-muted" style={{ fontSize: "0.74rem" }}>
                    Verified SHA3-256 Bytecode Hash
                  </div>
                  <div className="hp-mono" style={{ fontSize: "0.72rem", wordBreak: "break-all", marginTop: 2 }}>
                    0x{intent.code_hash}
                  </div>
                </div>
                {intent.creator_only_init && (
                  <span className="hp-badge green">FORTDEP1 Creator-Locked Init Protected</span>
                )}
              </div>

              <div>
                <label className="hp-label">Deployer Honeypot Account</label>
                <select
                  className="hp-input"
                  value={activeAccount?.id || ""}
                  onChange={(e) => onSelectAccount(e.target.value)}
                  disabled={busy}
                >
                  {fortAccounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.label} ({a.fortitude?.address.slice(0, 12)}…{a.fortitude?.address.slice(-6)})
                    </option>
                  ))}
                </select>
              </div>

              {stepMsg && (
                <div className="hp-muted" style={{ fontSize: "0.8rem", textAlign: "center" }}>
                  {stepMsg}
                </div>
              )}

              <button
                className="hp-btn-primary"
                disabled={busy || !bytecode || !activeAccount?.fortitude}
                onClick={() => void handleDeploy()}
              >
                <Fingerprint size={16} />
                {busy ? "Deploying Contract..." : "Authorize & Deploy with Passkey"}
              </button>
            </div>
          )}
        </div>
      </main>
    </div>
  );
};
